"""
NeuroLock - Module M06: STDAT Core Engine (stdat.py)
====================================================

The Spatio-Temporal Dual Attention Transformer -- the primary behavioural model
and the central novel contribution of the IEEE submission. Replaces the M05
one-class baseline as the production detector; M05 remains the ablation floor and
the warm-up fallback.

Architecture (dual attention)
-----------------------------
    Input : a sequence of T M02 feature windows, shape (B, T, F=106).
    1. Modality tokenisation -- the 106 features are split into the 6 sensor
       groups (M02's FEATURE_GROUPS) and each group is linearly projected to a
       common model dimension D, becoming one token per modality: (B, T, M=6, D).
    2. Spatial attention -- multi-head self-attention ACROSS the M modality tokens
       at each timestep (cross-modal fusion).
    3. Temporal attention -- multi-head self-attention ACROSS the T timesteps
       (sequential behavioural dynamics), with sinusoidal positional encoding.
    4. n_layers stacked dual blocks -> pool over (T, M) -> projection head ->
       L2-normalised embedding.

Training / enrollment / inference (the one-class resolution)
-----------------------------------------------------------
    * train_population(sequences, user_labels) -- learn a discriminative embedding
      with BATCH-HARD triplet loss + PK sampling (P users x K sequences). Negatives
      come from other users, so no impostor data is needed at enrollment.
    * enroll(user_sequences) -- compute the user's embedding centroid (template) and
      calibrate a distance threshold from the spread of their own embeddings.
    * score(sequence) -> normality in [0,1] (1 = looks like the enrolled user). This
      is the SAME contract M05.BaselineScore.normality exposes, so M07 (the trust
      engine) can consume either model interchangeably.

Edge deployment
---------------
    export_onnx() writes an ONNX graph for sub-50ms inference; an optional
    onnxruntime scorer is provided to measure / serve it.

Persistence
-----------
    torch bundle (weights + template + arch) -> bytes, stored as a file or, preferably,
    through M03's encrypted vault (save_to_vault / load_from_vault).

Dependencies
------------
    pip install torch            # required
    pip install onnxruntime      # optional, for ONNX inference / latency checks
    pip install torchinfo        # optional, model summary

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import io
import math
import time
import logging
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Sequence, Tuple

# --------------------------------------------------------------------------- #
# Dependencies                                                                #
# --------------------------------------------------------------------------- #
try:
    import numpy as np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    _HAS_TORCH = True
except Exception:  # pragma: no cover
    _HAS_TORCH = False

try:
    import onnxruntime as _ort
    _HAS_ORT = True
except Exception:  # pragma: no cover
    _HAS_ORT = False

# --------------------------------------------------------------------------- #
# Sibling modules (graceful standalone fallbacks)                             #
# --------------------------------------------------------------------------- #
try:
    from config import get_config  # type: ignore
except Exception:  # pragma: no cover
    get_config = None  # type: ignore

try:
    from logger import get_logger  # type: ignore
except Exception:  # pragma: no cover
    def get_logger(name: str = "neurolock.stdat") -> logging.Logger:
        lg = logging.getLogger(name)
        if not lg.handlers:
            h = logging.StreamHandler()
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            lg.addHandler(h)
            lg.setLevel(logging.INFO)
        return lg

try:
    from feature_extractor import FEATURE_DIM, FEATURE_GROUPS  # type: ignore
except Exception:  # pragma: no cover
    FEATURE_DIM = None  # type: ignore
    FEATURE_GROUPS = None  # type: ignore

_ARTIFACT_VERSION = 1


# --------------------------------------------------------------------------- #
# Score / template objects                                                    #
# --------------------------------------------------------------------------- #
@dataclass
class STDATScore:
    """Calibrated STDAT output. `normality` in [0,1] mirrors M05.BaselineScore."""
    normality: float
    anomaly: float
    is_anomaly: bool
    distance: float
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> Dict[str, Any]:
        return {"normality": self.normality, "anomaly": self.anomaly,
                "is_anomaly": self.is_anomaly, "distance": self.distance, "ts": self.ts}


@dataclass
class EnrollmentTemplate:
    centroid: List[float]
    threshold: float
    scale: float
    n_enroll: int


# --------------------------------------------------------------------------- #
# Model definition (only if torch present)                                     #
# --------------------------------------------------------------------------- #
if _HAS_TORCH:

    def _sinusoidal_pe(max_len: int, d_model: int) -> "torch.Tensor":
        pe = torch.zeros(max_len, d_model)
        pos = torch.arange(max_len, dtype=torch.float32).unsqueeze(1)
        div = torch.exp(torch.arange(0, d_model, 2, dtype=torch.float32)
                        * (-math.log(10000.0) / d_model))
        pe[:, 0::2] = torch.sin(pos * div)
        pe[:, 1::2] = torch.cos(pos * div[: pe[:, 1::2].shape[1]])
        return pe  # (max_len, d_model)

    class _ModalityEmbedding(nn.Module):
        """Project each sensor-modality group to a common dimension -> tokens."""

        def __init__(self, groups: List[Tuple[str, Tuple[int, int]]], d_model: int) -> None:
            super().__init__()
            self.groups = groups
            self.projs = nn.ModuleList([nn.Linear(e - s, d_model) for _, (s, e) in groups])

        def forward(self, x: "torch.Tensor") -> "torch.Tensor":  # (B,T,F)->(B,T,M,D)
            toks = []
            for proj, (_, (s, e)) in zip(self.projs, self.groups):
                toks.append(proj(x[..., s:e]))
            return torch.stack(toks, dim=2)

    class _STDATLayer(nn.Module):
        """One dual-attention block: spatial (over modalities) then temporal
        (over time), then a feed-forward, each with residual + LayerNorm."""

        def __init__(self, d_model: int, n_heads: int, dropout: float, ff_mult: int = 4) -> None:
            super().__init__()
            self.spatial = nn.MultiheadAttention(d_model, n_heads, dropout=dropout, batch_first=True)
            self.norm_s = nn.LayerNorm(d_model)
            self.temporal = nn.MultiheadAttention(d_model, n_heads, dropout=dropout, batch_first=True)
            self.norm_t = nn.LayerNorm(d_model)
            self.ff = nn.Sequential(
                nn.Linear(d_model, ff_mult * d_model), nn.GELU(),
                nn.Dropout(dropout), nn.Linear(ff_mult * d_model, d_model),
            )
            self.norm_f = nn.LayerNorm(d_model)

        def forward(self, x: "torch.Tensor", pe: "torch.Tensor") -> "torch.Tensor":
            b, t, m, d = x.shape
            # spatial: attend across the M modality tokens, per (b,t)
            hs = x.reshape(b * t, m, d)
            a, _ = self.spatial(hs, hs, hs)
            hs = self.norm_s(hs + a).reshape(b, t, m, d)
            # temporal: attend across the T timesteps, per (b,m), with positions
            ht = hs.permute(0, 2, 1, 3).reshape(b * m, t, d) + pe[:t].unsqueeze(0)
            a, _ = self.temporal(ht, ht, ht)
            ht = self.norm_t(ht + a).reshape(b, m, t, d).permute(0, 2, 1, 3)
            # feed-forward
            return self.norm_f(ht + self.ff(ht))

    class STDAT(nn.Module):
        """Spatio-Temporal Dual Attention Transformer -> L2-normalised embedding."""

        def __init__(self, groups: List[Tuple[str, Tuple[int, int]]],
                     d_model: int = 64, n_heads: int = 4, n_layers: int = 2,
                     embed_dim: int = 64, dropout: float = 0.1, max_seq: int = 64) -> None:
            super().__init__()
            if d_model % n_heads != 0:
                raise ValueError("d_model must be divisible by n_heads")
            self.embed = _ModalityEmbedding(groups, d_model)
            self.register_buffer("pe", _sinusoidal_pe(max_seq, d_model), persistent=False)
            self.layers = nn.ModuleList(
                [_STDATLayer(d_model, n_heads, dropout) for _ in range(n_layers)]
            )
            self.head = nn.Sequential(nn.LayerNorm(d_model), nn.Linear(d_model, embed_dim))

        def forward(self, x: "torch.Tensor") -> "torch.Tensor":  # (B,T,F)->(B,E)
            h = self.embed(x)
            for layer in self.layers:
                h = layer(h, self.pe)
            pooled = h.mean(dim=(1, 2))            # pool over time and modality
            emb = self.head(pooled)
            return F.normalize(emb, p=2, dim=-1)

    # -- triplet loss (batch-hard) -------------------------------------------
    def _pairwise_dist(emb: "torch.Tensor") -> "torch.Tensor":
        prod = emb @ emb.t()
        sq = (emb * emb).sum(1)
        d2 = (sq.unsqueeze(1) + sq.unsqueeze(0) - 2 * prod).clamp(min=0.0)
        return torch.sqrt(d2 + 1e-12)

    def batch_hard_triplet_loss(emb: "torch.Tensor", labels: "torch.Tensor",
                                margin: float) -> "torch.Tensor":
        d = _pairwise_dist(emb)
        same = labels.unsqueeze(1) == labels.unsqueeze(0)
        eye = torch.eye(labels.size(0), dtype=torch.bool, device=labels.device)
        pos_mask = same & ~eye
        neg_mask = ~same
        d_pos = d.clone()
        d_pos[~pos_mask] = -1.0                 # distances >=0, so -1 < any real
        hardest_pos = d_pos.max(dim=1).values
        d_neg = d.clone()
        d_neg[~neg_mask] = float("inf")
        hardest_neg = d_neg.min(dim=1).values
        valid = pos_mask.any(dim=1) & neg_mask.any(dim=1)
        loss = F.relu(hardest_pos - hardest_neg + margin)
        return loss[valid].mean() if valid.any() else loss.mean()


# --------------------------------------------------------------------------- #
# Sequence helpers                                                            #
# --------------------------------------------------------------------------- #
def windows_to_sequences(window_vectors: Sequence[Any], seq_len: int,
                         stride: int = 1) -> "np.ndarray":
    """Slide a length-`seq_len` window over a stream of M02 feature vectors."""
    vecs = np.asarray([v.vector if hasattr(v, "vector") else v for v in window_vectors],
                      dtype=np.float32)
    if vecs.shape[0] < seq_len:
        return np.empty((0, seq_len, vecs.shape[1] if vecs.ndim == 2 else 0), dtype=np.float32)
    out = [vecs[i:i + seq_len] for i in range(0, vecs.shape[0] - seq_len + 1, stride)]
    return np.asarray(out, dtype=np.float32)


class SequenceBuffer:
    """Rolling buffer the trust engine feeds windows into; yields the latest
    length-`seq_len` sequence once enough windows have arrived."""

    def __init__(self, seq_len: int) -> None:
        self.seq_len = seq_len
        self._buf: List["np.ndarray"] = []

    def push(self, window_vector: Any) -> Optional["np.ndarray"]:
        v = window_vector.vector if hasattr(window_vector, "vector") else window_vector
        self._buf.append(np.asarray(v, dtype=np.float32))
        if len(self._buf) > self.seq_len:
            self._buf.pop(0)
        if len(self._buf) == self.seq_len:
            return np.stack(self._buf, axis=0)
        return None

    @property
    def ready(self) -> bool:
        return len(self._buf) == self.seq_len


# --------------------------------------------------------------------------- #
# Engine                                                                      #
# --------------------------------------------------------------------------- #
class STDATEngine:
    """Owns the STDAT model, the enrolled template, calibration, and scoring."""

    def __init__(self, feature_groups: Optional[Dict[str, Tuple[int, int]]] = None,
                 feature_dim: Optional[int] = None,
                 d_model: Optional[int] = None, n_heads: Optional[int] = None,
                 n_layers: Optional[int] = None, embed_dim: Optional[int] = None,
                 dropout: Optional[float] = None, seq_len: Optional[int] = None,
                 margin: Optional[float] = None, lr: Optional[float] = None,
                 device: Optional[str] = None, threshold_k: float = 2.0,
                 logger: Optional[logging.Logger] = None) -> None:
        if not (_HAS_TORCH and _HAS_NUMPY):
            raise RuntimeError("STDATEngine requires torch and numpy (pip install torch numpy)")
        self._log = logger or get_logger("neurolock.stdat")

        cfg = None
        if get_config is not None:
            try:
                cfg = get_config().model
            except Exception:
                cfg = None

        groups_src = feature_groups or FEATURE_GROUPS
        if groups_src is None:
            raise ValueError("feature_groups required (import FEATURE_GROUPS from M02 or pass it)")
        self._groups: List[Tuple[str, Tuple[int, int]]] = [
            (name, (int(s), int(e))) for name, (s, e) in groups_src.items()
        ]
        self._feature_dim = int(feature_dim or FEATURE_DIM or max(e for _, (_, e) in self._groups))

        self._d_model = int(d_model or (cfg.stdat_embed_dim if cfg else 64))
        self._n_heads = int(n_heads or (cfg.stdat_n_heads if cfg else 4))
        self._n_layers = int(n_layers or (cfg.stdat_n_layers if cfg else 2))
        self._embed_dim = int(embed_dim or self._d_model)
        self._dropout = float(dropout if dropout is not None else (cfg.stdat_dropout if cfg else 0.1))
        self._seq_len = int(seq_len or (cfg.stdat_sequence_length if cfg else 20))
        self._margin = float(margin if margin is not None else (cfg.triplet_margin if cfg else 1.0))
        self._lr = float(lr or (cfg.stdat_learning_rate if cfg else 1e-3))
        self._threshold_k = float(threshold_k)

        dev = device or (cfg.device if cfg else "auto")
        self._device = ("cuda" if (dev == "auto" and torch.cuda.is_available())
                        else ("cpu" if dev == "auto" else dev))

        self.model = STDAT(
            self._groups, d_model=self._d_model, n_heads=self._n_heads,
            n_layers=self._n_layers, embed_dim=self._embed_dim, dropout=self._dropout,
            max_seq=max(64, self._seq_len),
        ).to(self._device)

        self._centroid: Optional["torch.Tensor"] = None
        self._threshold = 1.0
        self._scale = 1.0
        self._n_enroll = 0
        self._trained = False

    # -- properties -----------------------------------------------------------
    @property
    def is_enrolled(self) -> bool:
        return self._centroid is not None

    @property
    def seq_len(self) -> int:
        return self._seq_len

    @property
    def metadata(self) -> Dict[str, Any]:
        return {
            "version": _ARTIFACT_VERSION, "trained": self._trained,
            "enrolled": self.is_enrolled, "feature_dim": self._feature_dim,
            "seq_len": self._seq_len, "d_model": self._d_model,
            "n_heads": self._n_heads, "n_layers": self._n_layers,
            "embed_dim": self._embed_dim, "device": self._device,
            "n_params": sum(p.numel() for p in self.model.parameters()),
        }

    # -- tensors --------------------------------------------------------------
    def _to_tensor(self, seq: Any) -> "torch.Tensor":
        arr = np.asarray(seq, dtype=np.float32)
        if arr.ndim == 2:
            arr = arr[None, ...]
        return torch.from_numpy(arr).to(self._device)

    # -- training (population) ------------------------------------------------
    def train_population(self, sequences: "np.ndarray", labels: Sequence[int],
                         epochs: int = 30, batch_p: int = 8, batch_k: int = 4,
                         verbose: bool = True) -> List[float]:
        """Train the embedding with batch-hard triplet loss + PK sampling.
        `sequences`: (N, T, F); `labels`: (N,) user ids."""
        X = torch.from_numpy(np.asarray(sequences, dtype=np.float32)).to(self._device)
        y = np.asarray(labels)
        by_label: Dict[int, List[int]] = {}
        for i, lab in enumerate(y):
            by_label.setdefault(int(lab), []).append(i)
        users = [u for u, idx in by_label.items() if len(idx) >= 1]
        if len(users) < 2:
            raise ValueError("triplet training needs >= 2 users")

        opt = torch.optim.Adam(self.model.parameters(), lr=self._lr)
        rng = np.random.default_rng(0)
        steps = max(1, len(y) // (batch_p * batch_k))
        history: List[float] = []

        self.model.train()
        for epoch in range(epochs):
            epoch_loss = 0.0
            for _ in range(steps):
                chosen = rng.choice(users, size=min(batch_p, len(users)), replace=False)
                idxs: List[int] = []
                for u in chosen:
                    pool = by_label[int(u)]
                    k = min(batch_k, len(pool))
                    idxs.extend(rng.choice(pool, size=k, replace=len(pool) < batch_k).tolist())
                batch = X[idxs]
                blab = torch.tensor([int(y[i]) for i in idxs], device=self._device)
                emb = self.model(batch)
                loss = batch_hard_triplet_loss(emb, blab, self._margin)
                opt.zero_grad()
                loss.backward()
                opt.step()
                epoch_loss += float(loss.item())
            mean_loss = epoch_loss / steps
            history.append(mean_loss)
            if verbose and (epoch % max(1, epochs // 6) == 0 or epoch == epochs - 1):
                self._log.info("epoch %3d/%d  triplet_loss=%.4f", epoch + 1, epochs, mean_loss)
        self._trained = True
        return history

    # -- enrollment -----------------------------------------------------------
    def enroll(self, user_sequences: "np.ndarray") -> EnrollmentTemplate:
        """Compute the user's embedding centroid and calibrate the distance band."""
        X = self._to_tensor(user_sequences)
        if X.shape[0] == 0:
            raise ValueError("no enrollment sequences provided")
        self.model.eval()
        with torch.no_grad():
            emb = self.model(X)                                 # (n, E), L2-normed
            centroid = F.normalize(emb.mean(dim=0), p=2, dim=0)  # (E,)
            dists = torch.sqrt(((emb - centroid) ** 2).sum(dim=1) + 1e-12)
            mean_d = float(dists.mean())
            std_d = float(dists.std()) if dists.numel() > 1 else 0.0
        self._centroid = centroid
        self._scale = max(std_d, 1e-3)
        self._threshold = mean_d + self._threshold_k * self._scale
        self._n_enroll = int(X.shape[0])
        self._log.info("enrolled on %d sequences (mean_d=%.3f, threshold=%.3f)",
                       self._n_enroll, mean_d, self._threshold)
        return EnrollmentTemplate(self._centroid.cpu().tolist(), self._threshold,
                                  self._scale, self._n_enroll)

    # -- scoring --------------------------------------------------------------
    def _normality_from_distance(self, d: float) -> float:
        z = (self._threshold - d) / self._scale
        return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, z))))

    def score(self, sequence: Any) -> STDATScore:
        if self._centroid is None:
            raise RuntimeError("STDATEngine is not enrolled - call enroll() first")
        self.model.eval()
        with torch.no_grad():
            emb = self.model(self._to_tensor(sequence))[0]
            d = float(torch.sqrt(((emb - self._centroid) ** 2).sum() + 1e-12))
        norm = self._normality_from_distance(d)
        return STDATScore(norm, 1.0 - norm, norm < 0.5, d)

    def score_batch(self, sequences: Sequence[Any]) -> List[STDATScore]:
        if self._centroid is None:
            raise RuntimeError("STDATEngine is not enrolled - call enroll() first")
        X = self._to_tensor(np.asarray(sequences, dtype=np.float32))
        self.model.eval()
        with torch.no_grad():
            emb = self.model(X)
            dists = torch.sqrt(((emb - self._centroid.unsqueeze(0)) ** 2).sum(dim=1) + 1e-12)
        out = []
        for d in dists.cpu().tolist():
            norm = self._normality_from_distance(float(d))
            out.append(STDATScore(norm, 1.0 - norm, norm < 0.5, float(d)))
        return out

    def score_values(self, sequences: Sequence[Any]) -> "np.ndarray":
        return np.asarray([s.normality for s in self.score_batch(sequences)], dtype=float)

    # -- ONNX -----------------------------------------------------------------
    def export_onnx(self, path: str, seq_len: Optional[int] = None, opset: int = 17) -> str:
        t = int(seq_len or self._seq_len)
        self.model.eval()
        dummy = torch.randn(1, t, self._feature_dim, device=self._device)
        torch.onnx.export(
            self.model, dummy, path,
            input_names=["sequence"], output_names=["embedding"],
            dynamic_axes={"sequence": {0: "batch"}, "embedding": {0: "batch"}},
            opset_version=opset,
        )
        self._log.info("exported ONNX graph to %s (seq_len=%d)", path, t)
        return path

    def onnx_scorer(self, onnx_path: str) -> "OnnxScorer":
        if self._centroid is None:
            raise RuntimeError("enroll before building an ONNX scorer")
        return OnnxScorer(onnx_path, np.asarray(self._centroid.cpu().tolist(), dtype=np.float32),
                          self._threshold, self._scale)

    # -- persistence ----------------------------------------------------------
    def _bundle(self) -> Dict[str, Any]:
        return {
            "version": _ARTIFACT_VERSION,
            "state_dict": self.model.state_dict(),
            "arch": {
                "groups": [[n, [s, e]] for n, (s, e) in self._groups],
                "feature_dim": self._feature_dim, "d_model": self._d_model,
                "n_heads": self._n_heads, "n_layers": self._n_layers,
                "embed_dim": self._embed_dim, "dropout": self._dropout,
                "seq_len": self._seq_len,
            },
            "template": (None if self._centroid is None else {
                "centroid": self._centroid.cpu().tolist(),
                "threshold": self._threshold, "scale": self._scale,
                "n_enroll": self._n_enroll,
            }),
            "trained": self._trained,
        }

    def to_bytes(self) -> bytes:
        buf = io.BytesIO()
        torch.save(self._bundle(), buf)
        return buf.getvalue()

    @classmethod
    def from_bytes(cls, data: bytes, device: Optional[str] = None,
                   logger: Optional[logging.Logger] = None) -> "STDATEngine":
        # weights_only=True blocks arbitrary-code execution during unpickling.
        # The bundle is only tensors + standard containers/primitives, all of
        # which torch's safe unpickler allows; anything else is a tampered blob.
        bundle = torch.load(io.BytesIO(data), map_location="cpu", weights_only=True)
        arch = bundle["arch"]
        groups = {n: (s, e) for n, (s, e) in arch["groups"]}
        eng = cls(feature_groups=groups, feature_dim=arch["feature_dim"],
                  d_model=arch["d_model"], n_heads=arch["n_heads"],
                  n_layers=arch["n_layers"], embed_dim=arch["embed_dim"],
                  dropout=arch["dropout"], seq_len=arch["seq_len"],
                  device=device, logger=logger)
        eng.model.load_state_dict(bundle["state_dict"])
        eng.model.to(eng._device)
        eng._trained = bundle.get("trained", False)
        tmpl = bundle.get("template")
        if tmpl is not None:
            eng._centroid = torch.tensor(tmpl["centroid"], dtype=torch.float32,
                                         device=eng._device)
            eng._threshold = float(tmpl["threshold"])
            eng._scale = float(tmpl["scale"])
            eng._n_enroll = int(tmpl["n_enroll"])
        return eng

    def save(self, path: str) -> None:
        with open(path, "wb") as fh:
            fh.write(self.to_bytes())

    @classmethod
    def load(cls, path: str, device: Optional[str] = None,
             logger: Optional[logging.Logger] = None) -> "STDATEngine":
        with open(path, "rb") as fh:
            return cls.from_bytes(fh.read(), device=device, logger=logger)

    def save_to_vault(self, vault: Any, name: str = "stdat_model") -> None:
        vault.put_bytes(name, self.to_bytes(), content_type="torch")

    @classmethod
    def load_from_vault(cls, vault: Any, name: str = "stdat_model",
                        device: Optional[str] = None,
                        logger: Optional[logging.Logger] = None) -> "STDATEngine":
        return cls.from_bytes(vault.get_bytes(name), device=device, logger=logger)


# --------------------------------------------------------------------------- #
# ONNX scorer (optional, for fast edge inference)                              #
# --------------------------------------------------------------------------- #
class OnnxScorer:
    """Runs the exported STDAT graph via onnxruntime and applies the enrolled
    template + calibration in numpy. For the <50ms edge-inference claim (M18)."""

    def __init__(self, onnx_path: str, centroid: "np.ndarray",
                 threshold: float, scale: float) -> None:
        if not _HAS_ORT:
            raise RuntimeError("onnxruntime not installed (pip install onnxruntime)")
        self._sess = _ort.InferenceSession(onnx_path, providers=["CPUExecutionProvider"])
        self._input = self._sess.get_inputs()[0].name
        self._centroid = np.asarray(centroid, dtype=np.float32)
        self._threshold = float(threshold)
        self._scale = float(scale)

    def score(self, sequence: "np.ndarray") -> STDATScore:
        arr = np.asarray(sequence, dtype=np.float32)
        if arr.ndim == 2:
            arr = arr[None, ...]
        emb = self._sess.run(None, {self._input: arr})[0][0]
        d = float(np.sqrt(((emb - self._centroid) ** 2).sum() + 1e-12))
        z = (self._threshold - d) / self._scale
        norm = 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, z))))
        return STDATScore(norm, 1.0 - norm, norm < 0.5, d)


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
# --------------------------------------------------------------------------- #
def _make_users(n_users: int, dim: int, seed: int = 0) -> "np.ndarray":
    rng = np.random.default_rng(seed)
    return (rng.standard_normal((n_users, dim)) * 0.6).astype(np.float32)


def _sample(user_means: "np.ndarray", seqs_per_user: int, seq_len: int, seed: int):
    rng = np.random.default_rng(seed)
    dim = user_means.shape[1]
    X, y = [], []
    for u in range(user_means.shape[0]):
        n = seqs_per_user * seq_len
        w = user_means[u] + rng.standard_normal((n, dim)).astype(np.float32)
        for i in range(seqs_per_user):
            X.append(w[i * seq_len:(i + 1) * seq_len])
            y.append(u)
    return np.asarray(X, dtype=np.float32), np.asarray(y)


def _selftest() -> None:
    import tempfile
    import os

    passed = failed = 0

    def check(label: str, cond: bool) -> None:
        nonlocal passed, failed
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        passed += cond
        failed += (not cond)

    print("\n" + "=" * 70)
    print(" NeuroLock M06 - STDAT Core Engine  (self-test)")
    print(f" torch={'yes' if _HAS_TORCH else 'MISSING'}  onnxruntime={'yes' if _HAS_ORT else 'no'}")
    print("=" * 70 + "\n")

    torch.manual_seed(0)
    dim = FEATURE_DIM or 106
    T = 6  # small sequence length for a fast self-test

    means = _make_users(8, dim, seed=0)
    trX, trY = _sample(means, 40, T, seed=1)         # population training set
    exX, exY = _sample(means, 30, T, seed=2)         # enrollment pool
    teX, teY = _sample(means, 30, T, seed=3)         # held-out test

    eng = STDATEngine(feature_dim=dim, d_model=32, n_heads=4, n_layers=2,
                      embed_dim=32, dropout=0.0, seq_len=T, margin=0.5)
    print(f"  model params: {eng.metadata['n_params']:,}\n")

    hist = eng.train_population(trX, trY, epochs=24, batch_p=8, batch_k=4, verbose=True)
    check("triplet loss decreased during training", hist[-1] < hist[0])

    eng.enroll(exX[exY == 0])
    check("engine reports enrolled", eng.is_enrolled)

    g = eng.score_values(teX[teY == 0])
    im = eng.score_values(teX[teY == 1])
    print(f"\n     genuine mean normality  = {float(g.mean()):.3f}")
    print(f"     impostor mean normality = {float(im.mean()):.3f}")
    check("genuine scores higher than impostor", float(g.mean()) > float(im.mean()) + 0.1)

    # EER via M05's utility if available, else inline
    try:
        from ml_baseline import BaselineEngine
        eer = BaselineEngine.compute_eer(g, im)["eer"]
    except Exception:
        thr = np.linspace(0, 1, 501)
        eer = min(abs(np.mean(im >= t) - np.mean(g < t)) for t in thr)
    print(f"     STDAT EER ~ {eer * 100:.2f}%")
    check("STDAT EER reasonable (< 25%)", eer < 0.25)

    # same [0,1] contract as M05
    s = eng.score(teX[teY == 0][0])
    check("score has M05-compatible fields",
          hasattr(s, "normality") and hasattr(s, "is_anomaly") and 0.0 <= s.normality <= 1.0)

    with tempfile.TemporaryDirectory() as tmp:
        # serialisation round-trip
        path = os.path.join(tmp, "stdat.pt")
        eng.save(path)
        reloaded = STDATEngine.load(path)
        s1 = eng.score(teX[teY == 0][0]).normality
        s2 = reloaded.score(teX[teY == 0][0]).normality
        check("save/load reproduces identical score", abs(s1 - s2) < 1e-5)

        # vault round-trip (optional)
        try:
            from vault import SecureVault, VaultConfig, DeviceKeyProvider
            vcfg = VaultConfig(vault_dir=os.path.join(tmp, "vault"), iterations=50_000)
            with SecureVault(vcfg, DeviceKeyProvider()) as v:
                eng.save_to_vault(v, "stdat_model")
                fv = STDATEngine.load_from_vault(v, "stdat_model")
                check("vault round-trip reproduces score",
                      abs(fv.score(teX[teY == 0][0]).normality - s1) < 1e-5)
        except Exception as exc:
            print(f"     (vault round-trip skipped: {exc})")

        # ONNX export (+ optional runtime)
        try:
            onnx_path = os.path.join(tmp, "stdat.onnx")
            eng.export_onnx(onnx_path, seq_len=T)
            check("ONNX export produced a file", os.path.exists(onnx_path))
            if _HAS_ORT:
                scorer = eng.onnx_scorer(onnx_path)
                t0 = time.perf_counter()
                os_score = scorer.score(teX[teY == 0][0])
                dt_ms = (time.perf_counter() - t0) * 1000.0
                print(f"     ONNX inference: {dt_ms:.1f} ms, normality={os_score.normality:.3f}")
                check("ONNX score matches torch within tolerance",
                      abs(os_score.normality - s1) < 0.05)
        except Exception as exc:
            print(f"     (ONNX step skipped: {exc})")

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    if not (_HAS_TORCH and _HAS_NUMPY):
        print("Install torch and numpy to run the STDAT engine: pip install torch numpy")
    else:
        _selftest()
