"""
NeuroLock - Module M10: Acoustic Triplet Defense (acoustic_defense.py)
======================================================================

Defends against keystroke REPLAY and synthetic INJECTION attacks by binding
keystroke timing to the sound the typing produces. A timing-only authenticator
is defeated by replaying a captured timing pattern; this module catches that,
because the coupling between timing and acoustics is exactly what an attack
breaks:

    genuine live typing : timing + acoustics coherent, both match the profile.
    replay (recorded/foreign audio) : timing right, acoustic signature wrong.
    programmatic injection : perfect timing, NO acoustic correlate.

Method
------
    A triplet network embeds the joint (timing, acoustic) representation of a
    window. To force the model to actually use the acoustic channel (instead of
    cheating on timing alone, which would let a replay through), training
    synthesises spoofing negatives from genuine data:
        * mismatched  : the user's timing paired with another sample's acoustics
                        (simulated replay / different keyboard).
        * injection   : the user's timing paired with zeroed acoustics
                        (simulated programmatic injection).
    These are labelled "spoof" and pushed away from every genuine cluster, so a
    genuine sample of a user requires BOTH their timing AND their coherent
    acoustic signature.

    Enrollment  = centroid of the user's coherent embeddings.
    Score       = distance to the centroid -> binding in [0,1] (1 = coherent
                  genuine, 0 = spoofed). `is_spoofed` flips below the liveness
                  threshold. `normality` aliases `binding` so the score can also
                  feed M07 if desired.

MFCC enrichment
---------------
    `compute_acoustic_signature()` is the per-window MFCC path M01 calls to fill
    M02's reserved MFCC slots, which this module then consumes.

Dependencies
------------
    torch + numpy (required). librosa optional (only for compute_acoustic_signature).

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import io
import math
import time
import logging
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Tuple, Sequence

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
    import librosa
    _HAS_LIBROSA = True
except Exception:  # pragma: no cover
    _HAS_LIBROSA = False

# --------------------------------------------------------------------------- #
# Sibling modules                                                             #
# --------------------------------------------------------------------------- #
try:
    from config import get_config  # type: ignore
except Exception:  # pragma: no cover
    get_config = None  # type: ignore

try:
    from logger import get_logger, audit  # type: ignore
except Exception:  # pragma: no cover
    def get_logger(name: str = "neurolock.acoustic") -> logging.Logger:
        lg = logging.getLogger(name)
        if not lg.handlers:
            h = logging.StreamHandler()
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            lg.addHandler(h)
            lg.setLevel(logging.INFO)
        return lg

    def audit(event: str, level: int = logging.INFO, **fields: Any) -> None:
        pass

try:
    from stdat import batch_hard_triplet_loss as _triplet_loss  # type: ignore
    _HAS_TRIPLET = True
except Exception:  # pragma: no cover
    _HAS_TRIPLET = False

_ARTIFACT_VERSION = 1
_SPOOF_LABEL = -1


# --------------------------------------------------------------------------- #
# MFCC signature (the per-window acoustic feature that fills M02's slots)      #
# --------------------------------------------------------------------------- #
def compute_acoustic_signature(audio: "np.ndarray", sr: int = 16000,
                               n_mfcc: int = 13) -> "np.ndarray":
    """Window-level acoustic signature: per-coefficient mean+std of the MFCCs.
    Returns a 2*n_mfcc vector. This is what M01 computes per window (then
    discards the audio) to light up M02's reserved MFCC slots.

    Falls back to a silence signature (zeros) if librosa is unavailable or the
    audio is empty -- which itself reads as an injection (no acoustic correlate).
    """
    if not _HAS_NUMPY:
        raise RuntimeError("numpy required")
    audio = np.asarray(audio, dtype=np.float32).flatten()
    if audio.size < sr // 100 or not _HAS_LIBROSA:
        return np.zeros(2 * n_mfcc, dtype=np.float32)
    mfcc = librosa.feature.mfcc(y=audio, sr=sr, n_mfcc=n_mfcc)
    return np.concatenate([mfcc.mean(axis=1), mfcc.std(axis=1)]).astype(np.float32)


# --------------------------------------------------------------------------- #
# Score object                                                                #
# --------------------------------------------------------------------------- #
@dataclass
class AcousticScore:
    binding: float          # [0,1], 1 = coherent genuine typing
    is_spoofed: bool        # binding < liveness_threshold
    distance: float
    ts: float = field(default_factory=time.time)

    @property
    def normality(self) -> float:   # contract alias so M07 can consume it
        return self.binding

    def as_dict(self) -> Dict[str, Any]:
        return {"binding": self.binding, "is_spoofed": self.is_spoofed,
                "distance": self.distance, "ts": self.ts}


# --------------------------------------------------------------------------- #
# Network                                                                     #
# --------------------------------------------------------------------------- #
if _HAS_TORCH:

    class _AcousticNet(nn.Module):
        """Two-branch encoder (timing, acoustic) fused into an L2-normalised
        joint embedding."""

        def __init__(self, timing_dim: int, acoustic_dim: int,
                     hidden: int = 32, embed_dim: int = 32) -> None:
            super().__init__()
            self.t_enc = nn.Sequential(
                nn.Linear(timing_dim, hidden), nn.ReLU(), nn.Linear(hidden, hidden))
            self.a_enc = nn.Sequential(
                nn.Linear(acoustic_dim, hidden), nn.ReLU(), nn.Linear(hidden, hidden))
            self.fuse = nn.Sequential(
                nn.ReLU(), nn.Linear(2 * hidden, embed_dim))

        def forward(self, timing: "torch.Tensor", acoustic: "torch.Tensor") -> "torch.Tensor":
            t = self.t_enc(timing)
            a = self.a_enc(acoustic)
            e = self.fuse(torch.cat([t, a], dim=-1))
            return F.normalize(e, p=2, dim=-1)

    def _fallback_triplet(emb, labels, margin):
        prod = emb @ emb.t()
        sq = (emb * emb).sum(1)
        d = torch.sqrt((sq.unsqueeze(1) + sq.unsqueeze(0) - 2 * prod).clamp(min=0) + 1e-12)
        same = labels.unsqueeze(1) == labels.unsqueeze(0)
        eye = torch.eye(labels.size(0), dtype=torch.bool, device=labels.device)
        pos = same & ~eye
        neg = ~same
        dp = d.clone(); dp[~pos] = -1.0
        dn = d.clone(); dn[~neg] = float("inf")
        hp = dp.max(1).values
        hn = dn.min(1).values
        valid = pos.any(1) & neg.any(1)
        loss = F.relu(hp - hn + margin)
        return loss[valid].mean() if valid.any() else loss.mean()


# --------------------------------------------------------------------------- #
# Engine                                                                      #
# --------------------------------------------------------------------------- #
class AcousticDefenseEngine:
    """Triplet defense over the joint keystroke-timing / acoustic representation."""

    def __init__(self, timing_dim: int = 24, acoustic_dim: int = 26,
                 hidden: int = 32, embed_dim: int = 32,
                 margin: Optional[float] = None, lr: float = 1e-3,
                 liveness_threshold: Optional[float] = None,
                 threshold_k: float = 2.0, device: Optional[str] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        if not (_HAS_TORCH and _HAS_NUMPY):
            raise RuntimeError("AcousticDefenseEngine requires torch and numpy")
        self._log = logger or get_logger("neurolock.acoustic")

        cfg = None
        if get_config is not None:
            try:
                cfg = get_config().acoustic_defense
            except Exception:
                cfg = None
        self._margin = float(margin if margin is not None
                             else (cfg.triplet_margin if cfg else 1.0))
        self._liveness = float(liveness_threshold if liveness_threshold is not None
                               else (cfg.liveness_threshold if cfg else 0.5))
        self._threshold_k = float(threshold_k)
        self._lr = float(lr)

        self._timing_dim = int(timing_dim)
        self._acoustic_dim = int(acoustic_dim)
        self._hidden = int(hidden)
        self._embed_dim = int(embed_dim)
        self._device = device or ("cuda" if torch.cuda.is_available() else "cpu")

        self.model = _AcousticNet(self._timing_dim, self._acoustic_dim,
                                  self._hidden, self._embed_dim).to(self._device)
        self._triplet = _triplet_loss if _HAS_TRIPLET else _fallback_triplet

        self._centroid: Optional["torch.Tensor"] = None
        self._threshold = 1.0
        self._scale = 1.0
        self._trained = False

    @property
    def is_enrolled(self) -> bool:
        return self._centroid is not None

    @property
    def metadata(self) -> Dict[str, Any]:
        return {"version": _ARTIFACT_VERSION, "trained": self._trained,
                "enrolled": self.is_enrolled, "timing_dim": self._timing_dim,
                "acoustic_dim": self._acoustic_dim, "embed_dim": self._embed_dim,
                "device": self._device,
                "n_params": sum(p.numel() for p in self.model.parameters())}

    # -- tensors --------------------------------------------------------------
    def _t(self, arr: Any) -> "torch.Tensor":
        a = np.asarray(arr, dtype=np.float32)
        if a.ndim == 1:
            a = a[None, :]
        return torch.from_numpy(a).to(self._device)

    # -- spoof synthesis ------------------------------------------------------
    def _synthesize_spoofs(self, timing: "np.ndarray", acoustic: "np.ndarray",
                           labels: "np.ndarray", rng: "np.random.Generator"
                           ) -> Tuple["np.ndarray", "np.ndarray"]:
        """From genuine pairs, build incoherent negatives: mismatched acoustics
        (replay) and zeroed acoustics (injection)."""
        n = timing.shape[0]
        st, sa = [], []
        for i in range(n):
            # replay: same timing, acoustic from a different-identity sample
            others = np.where(labels != labels[i])[0]
            if others.size:
                j = int(rng.choice(others))
                st.append(timing[i]); sa.append(acoustic[j])
            # injection: same timing, no acoustic
            st.append(timing[i]); sa.append(np.zeros(self._acoustic_dim, dtype=np.float32))
        return np.asarray(st, dtype=np.float32), np.asarray(sa, dtype=np.float32)

    # -- training -------------------------------------------------------------
    def train_population(self, timing: "np.ndarray", acoustic: "np.ndarray",
                         labels: Sequence[int], epochs: int = 30,
                         batch_p: int = 8, batch_k: int = 4,
                         verbose: bool = True) -> List[float]:
        timing = np.asarray(timing, dtype=np.float32)
        acoustic = np.asarray(acoustic, dtype=np.float32)
        labels = np.asarray(labels)
        rng = np.random.default_rng(0)

        spoof_t, spoof_a = self._synthesize_spoofs(timing, acoustic, labels, rng)
        T = np.concatenate([timing, spoof_t], axis=0)
        A = np.concatenate([acoustic, spoof_a], axis=0)
        Y = np.concatenate([labels, np.full(spoof_t.shape[0], _SPOOF_LABEL)], axis=0)

        Tt = torch.from_numpy(T).to(self._device)
        At = torch.from_numpy(A).to(self._device)
        by: Dict[int, List[int]] = {}
        for i, l in enumerate(Y):
            by.setdefault(int(l), []).append(i)
        users = list(by)

        opt = torch.optim.Adam(self.model.parameters(), lr=self._lr)
        steps = max(1, len(Y) // (batch_p * batch_k))
        history: List[float] = []
        self.model.train()
        for epoch in range(epochs):
            ep = 0.0
            for _ in range(steps):
                chosen = rng.choice(users, size=min(batch_p, len(users)), replace=False)
                idx: List[int] = []
                for u in chosen:
                    pool = by[int(u)]
                    k = min(batch_k, len(pool))
                    idx.extend(rng.choice(pool, size=k, replace=len(pool) < batch_k).tolist())
                emb = self.model(Tt[idx], At[idx])
                lab = torch.tensor([int(Y[i]) for i in idx], device=self._device)
                loss = self._triplet(emb, lab, self._margin)
                opt.zero_grad()
                loss.backward()
                opt.step()
                ep += float(loss.item())
            history.append(ep / steps)
            if verbose and (epoch % max(1, epochs // 6) == 0 or epoch == epochs - 1):
                self._log.info("epoch %3d/%d  triplet_loss=%.4f", epoch + 1, epochs, ep / steps)
        self._trained = True
        return history

    # -- enrollment -----------------------------------------------------------
    def enroll(self, timing: "np.ndarray", acoustic: "np.ndarray") -> None:
        self.model.eval()
        with torch.no_grad():
            emb = self.model(self._t(timing), self._t(acoustic))
            centroid = F.normalize(emb.mean(dim=0), p=2, dim=0)
            dists = torch.sqrt(((emb - centroid) ** 2).sum(dim=1) + 1e-12)
            mean_d = float(dists.mean())
            std_d = float(dists.std()) if dists.numel() > 1 else 0.0
        self._centroid = centroid
        self._scale = max(std_d, 1e-3)
        self._threshold = mean_d + self._threshold_k * self._scale
        self._log.info("acoustic profile enrolled (mean_d=%.3f, threshold=%.3f)",
                       mean_d, self._threshold)

    # -- scoring --------------------------------------------------------------
    def _binding(self, d: float) -> float:
        z = (self._threshold - d) / self._scale
        return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, z))))

    def score(self, timing_vec: Any, acoustic_vec: Any) -> AcousticScore:
        if self._centroid is None:
            raise RuntimeError("not enrolled - call enroll() first")
        self.model.eval()
        with torch.no_grad():
            emb = self.model(self._t(timing_vec), self._t(acoustic_vec))[0]
            d = float(torch.sqrt(((emb - self._centroid) ** 2).sum() + 1e-12))
        b = self._binding(d)
        return AcousticScore(binding=b, is_spoofed=b < self._liveness, distance=d)

    def score_batch(self, timing: "np.ndarray", acoustic: "np.ndarray") -> List[AcousticScore]:
        if self._centroid is None:
            raise RuntimeError("not enrolled - call enroll() first")
        self.model.eval()
        with torch.no_grad():
            emb = self.model(self._t(timing), self._t(acoustic))
            dists = torch.sqrt(((emb - self._centroid.unsqueeze(0)) ** 2).sum(dim=1) + 1e-12)
        out = []
        for d in dists.cpu().tolist():
            b = self._binding(float(d))
            out.append(AcousticScore(binding=b, is_spoofed=b < self._liveness, distance=float(d)))
        return out

    def binding_values(self, timing: "np.ndarray", acoustic: "np.ndarray") -> "np.ndarray":
        return np.asarray([s.binding for s in self.score_batch(timing, acoustic)], dtype=float)

    # -- persistence ----------------------------------------------------------
    def to_bytes(self) -> bytes:
        bundle = {
            "version": _ARTIFACT_VERSION,
            "state_dict": self.model.state_dict(),
            "arch": {"timing_dim": self._timing_dim, "acoustic_dim": self._acoustic_dim,
                     "hidden": self._hidden, "embed_dim": self._embed_dim},
            "template": (None if self._centroid is None else {
                "centroid": self._centroid.cpu().tolist(),
                "threshold": self._threshold, "scale": self._scale}),
            "liveness": self._liveness, "trained": self._trained,
        }
        buf = io.BytesIO()
        torch.save(bundle, buf)
        return buf.getvalue()

    @classmethod
    def from_bytes(cls, data: bytes, device: Optional[str] = None,
                   logger: Optional[logging.Logger] = None) -> "AcousticDefenseEngine":
        # weights_only=True blocks arbitrary-code execution during unpickling
        # (the bundle is only tensors + standard containers/primitives).
        bundle = torch.load(io.BytesIO(data), map_location="cpu", weights_only=True)
        a = bundle["arch"]
        eng = cls(timing_dim=a["timing_dim"], acoustic_dim=a["acoustic_dim"],
                  hidden=a["hidden"], embed_dim=a["embed_dim"],
                  liveness_threshold=bundle.get("liveness", 0.5),
                  device=device, logger=logger)
        eng.model.load_state_dict(bundle["state_dict"])
        eng.model.to(eng._device)
        eng._trained = bundle.get("trained", False)
        t = bundle.get("template")
        if t is not None:
            eng._centroid = torch.tensor(t["centroid"], dtype=torch.float32, device=eng._device)
            eng._threshold = float(t["threshold"])
            eng._scale = float(t["scale"])
        return eng

    def save(self, path: str) -> None:
        with open(path, "wb") as fh:
            fh.write(self.to_bytes())

    @classmethod
    def load(cls, path: str, **kw) -> "AcousticDefenseEngine":
        with open(path, "rb") as fh:
            return cls.from_bytes(fh.read(), **kw)

    def save_to_vault(self, vault: Any, name: str = "acoustic_model") -> None:
        vault.put_bytes(name, self.to_bytes(), content_type="torch")

    @classmethod
    def load_from_vault(cls, vault: Any, name: str = "acoustic_model", **kw) -> "AcousticDefenseEngine":
        return cls.from_bytes(vault.get_bytes(name), **kw)


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
# --------------------------------------------------------------------------- #
def _make_identities(n: int, dt: int, da: int, latent: int = 8, seed: int = 0):
    rng = np.random.default_rng(seed)
    Z = rng.standard_normal((n, latent))
    Wt = rng.standard_normal((latent, dt))
    Wa = rng.standard_normal((latent, da))
    return (Z @ Wt).astype(np.float32), (Z @ Wa).astype(np.float32)


def _sample_genuine(t_mean, a_mean, per_user: int, seed: int):
    rng = np.random.default_rng(seed)
    dt, da = t_mean.shape[1], a_mean.shape[1]
    T, A, y = [], [], []
    for u in range(t_mean.shape[0]):
        for _ in range(per_user):
            T.append(t_mean[u] + 0.5 * rng.standard_normal(dt).astype(np.float32))
            A.append(a_mean[u] + 0.5 * rng.standard_normal(da).astype(np.float32))
            y.append(u)
    return np.asarray(T, dtype=np.float32), np.asarray(A, dtype=np.float32), np.asarray(y)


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
    print(" NeuroLock M10 - Acoustic Triplet Defense  (self-test)")
    print(f" torch={'yes' if _HAS_TORCH else 'MISSING'}  librosa={'yes' if _HAS_LIBROSA else 'no'}")
    print("=" * 70 + "\n")

    torch.manual_seed(0)
    dt, da = 24, 26
    t_mean, a_mean = _make_identities(8, dt, da, seed=0)
    trT, trA, trY = _sample_genuine(t_mean, a_mean, 40, seed=1)

    eng = AcousticDefenseEngine(timing_dim=dt, acoustic_dim=da, hidden=32,
                                embed_dim=32, margin=0.5, liveness_threshold=0.5)
    print(f"  model params: {eng.metadata['n_params']:,}\n")
    hist = eng.train_population(trT, trA, trY, epochs=30, batch_p=8, batch_k=4, verbose=True)
    check("triplet loss decreased", hist[-1] < hist[0])

    # enroll user 0 on coherent samples
    exT, exA, exY = _sample_genuine(t_mean, a_mean, 30, seed=2)
    eng.enroll(exT[exY == 0], exA[exY == 0])
    check("acoustic profile enrolled", eng.is_enrolled)

    # test sets (held out)
    teT, teA, teY = _sample_genuine(t_mean, a_mean, 30, seed=3)
    g_t, g_a = teT[teY == 0], teA[teY == 0]                       # genuine coherent
    # replay: user-0 timing + user-1 acoustics
    rp_t, rp_a = teT[teY == 0], teA[teY == 1][: (teY == 0).sum()]
    # injection: user-0 timing + silence
    inj_t = teT[teY == 0]
    inj_a = np.zeros_like(g_a)

    g_bind = float(eng.binding_values(g_t, g_a).mean())
    rp_bind = float(eng.binding_values(rp_t, rp_a).mean())
    inj_bind = float(eng.binding_values(inj_t, inj_a).mean())
    print(f"\n     genuine binding   = {g_bind:.3f}")
    print(f"     replay binding    = {rp_bind:.3f}")
    print(f"     injection binding = {inj_bind:.3f}")

    check("genuine typing accepted (high binding)", g_bind > 0.6)
    check("replay flagged (timing ok, acoustic wrong)", rp_bind < g_bind - 0.2)
    check("injection flagged (timing ok, no acoustic)", inj_bind < g_bind - 0.2)

    g_flags = [s.is_spoofed for s in eng.score_batch(g_t, g_a)]
    rp_flags = [s.is_spoofed for s in eng.score_batch(rp_t, rp_a)]
    inj_flags = [s.is_spoofed for s in eng.score_batch(inj_t, inj_a)]
    check("most genuine NOT flagged as spoofed", sum(not f for f in g_flags) / len(g_flags) > 0.7)
    check("most replay flagged as spoofed", sum(rp_flags) / len(rp_flags) > 0.6)
    check("most injection flagged as spoofed", sum(inj_flags) / len(inj_flags) > 0.6)

    # MFCC signature path (lights up M02's slots)
    sig = compute_acoustic_signature(np.random.randn(16000).astype(np.float32), sr=16000)
    check("acoustic signature has 2*n_mfcc dims", sig.shape == (2 * 13,))
    silent = compute_acoustic_signature(np.zeros(16000, dtype=np.float32), sr=16000)
    check("silence -> zero signature (reads as injection)",
          float(np.abs(silent).sum()) < 1e-3 or not _HAS_LIBROSA)

    # persistence round-trip
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "acoustic.pt")
        eng.save(path)
        reloaded = AcousticDefenseEngine.load(path)
        s1 = eng.score(g_t[0], g_a[0]).binding
        s2 = reloaded.score(g_t[0], g_a[0]).binding
        check("save/load reproduces identical score", abs(s1 - s2) < 1e-5)
        try:
            from vault import SecureVault, VaultConfig, DeviceKeyProvider
            vcfg = VaultConfig(vault_dir=os.path.join(tmp, "vault"), iterations=50_000)
            with SecureVault(vcfg, DeviceKeyProvider()) as v:
                eng.save_to_vault(v, "acoustic_model")
                fv = AcousticDefenseEngine.load_from_vault(v, "acoustic_model")
                check("vault round-trip reproduces score",
                      abs(fv.score(g_t[0], g_a[0]).binding - s1) < 1e-5)
        except Exception as exc:
            print(f"     (vault round-trip skipped: {exc})")

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    if not (_HAS_TORCH and _HAS_NUMPY):
        print("Install torch and numpy to run the acoustic defense: pip install torch numpy")
    else:
        _selftest()
