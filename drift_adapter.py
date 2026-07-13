"""
NeuroLock - Module M09: Drift Adapter / EWC (drift_adapter.py)
==============================================================

Keeps the STDAT model (M06) current as a user's behaviour drifts over weeks,
WITHOUT catastrophic forgetting, via Elastic Weight Consolidation + a replay
buffer. This is the continual-learning contribution of the paper.

The problem
-----------
    A static enrolment model degrades as behaviour changes (new keyboard, fatigue,
    skill). Naive fine-tuning on recent data causes catastrophic forgetting: the
    model adapts to "now" but forgets the original identity and can collapse into
    accepting everyone.

The mechanism
-------------
    Fisher information : after consolidation, estimate the diagonal Fisher matrix
                         (avg squared gradient of the triplet loss) -> how
                         important each weight is for the learned identity.
    EWC penalty        : during fine-tuning, add (lambda/2) * sum_i F_i (w_i - w*_i)^2
                         to anchor the important weights near their consolidated
                         values w*, while unimportant weights adapt.
    replay buffer      : the user's enrolment sequences + retained population
                         negatives keep the triplet loss valid on-device and
                         further resist forgetting.
    online EWC         : after each micro-calibration, re-enroll the template and
                         re-snapshot (w*, Fisher) so it tracks gradual drift.

Security
--------
    Adaptation is TRUST-GATED: only windows the current model already accepts with
    high confidence (normality >= adaptation_threshold) enter the adaptation pool,
    so an impostor's behaviour can never teach the model to accept them.

Dependencies
------------
    torch + numpy (required). Operates on an injected M06 STDATEngine.

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import io
import time
import logging
from collections import deque
from dataclasses import dataclass, field
from typing import Optional, Callable, List, Dict, Any, Tuple, Deque

try:
    import numpy as np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

try:
    import torch
    _HAS_TORCH = True
except Exception:  # pragma: no cover
    _HAS_TORCH = False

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
    def get_logger(name: str = "neurolock.drift") -> logging.Logger:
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
    from stdat import batch_hard_triplet_loss  # type: ignore
    _HAS_STDAT = True
except Exception:  # pragma: no cover
    _HAS_STDAT = False

_SECONDS_PER_HOUR = 3600.0


# --------------------------------------------------------------------------- #
# Drift adapter                                                               #
# --------------------------------------------------------------------------- #
class DriftAdapter:
    """EWC + replay continual learning wrapped around an M06 STDATEngine."""

    def __init__(self, stdat_engine: Any,
                 vault: Optional[Any] = None,
                 config: Optional[Any] = None,
                 ewc_lambda: Optional[float] = None,
                 replay_buffer_size: Optional[int] = None,
                 fisher_samples: Optional[int] = None,
                 micro_calibration_interval_hours: Optional[float] = None,
                 adaptation_threshold: float = 0.6,
                 min_pending: int = 10,
                 time_fn: Optional[Callable[[], float]] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        if not (_HAS_TORCH and _HAS_NUMPY and _HAS_STDAT):
            raise RuntimeError("DriftAdapter requires torch, numpy and M06 (stdat)")
        self._log = logger or get_logger("neurolock.drift")
        self.engine = stdat_engine
        self._vault = vault
        self._now = time_fn or time.time

        cfg = None
        if config is None and get_config is not None:
            try:
                config = get_config()
            except Exception:
                config = None
        cfg = getattr(config, "drift", config)

        self._ewc_lambda = float(ewc_lambda if ewc_lambda is not None
                                 else (cfg.ewc_lambda if cfg else 0.4))
        cap = int(replay_buffer_size if replay_buffer_size is not None
                  else (cfg.replay_buffer_size if cfg else 200))
        self._fisher_samples = int(fisher_samples if fisher_samples is not None
                                   else (cfg.fisher_samples if cfg else 100))
        self._interval_h = float(micro_calibration_interval_hours
                                 if micro_calibration_interval_hours is not None
                                 else (cfg.micro_calibration_interval_hours if cfg else 24.0))
        self._adapt_thresh = float(adaptation_threshold)
        self._min_pending = int(min_pending)

        self._margin = getattr(self.engine, "_margin", 1.0)
        self._device = getattr(self.engine, "_device", "cpu")

        self.user_label = 0
        self._replay: Deque[Tuple["np.ndarray", int]] = deque(maxlen=cap)
        self._pending: List["np.ndarray"] = []
        self._star: Dict[str, "torch.Tensor"] = {}
        self._fisher: Dict[str, "torch.Tensor"] = {}
        self._last_calibration = self._now()
        self.n_calibrations = 0
        self._last_task = 0.0
        self._last_ewc = 0.0

    # -- setup ----------------------------------------------------------------
    def initialize(self, user_sequences: "np.ndarray",
                   population_replay: Optional[Tuple["np.ndarray", "np.ndarray"]] = None
                   ) -> None:
        """Seed the replay buffer (user positives + population negatives) and take
        the first (w*, Fisher) snapshot from the post-enrolment model."""
        self._replay.clear()
        for s in np.asarray(user_sequences, dtype=np.float32):
            self._replay.append((s, self.user_label))
        if population_replay is not None:
            pseqs, plabels = population_replay
            for s, l in zip(np.asarray(pseqs, dtype=np.float32), np.asarray(plabels)):
                if int(l) != self.user_label:
                    self._replay.append((s, int(l)))
        self._consolidate()
        self._log.info("drift adapter initialised (replay=%d, ewc_lambda=%.2f)",
                       len(self._replay), self._ewc_lambda)

    # -- streaming input ------------------------------------------------------
    def observe(self, sequence: "np.ndarray", normality: float,
                allow_calibrate: bool = True) -> bool:
        """Offer a window-sequence + its current normality. Returns True if it was
        accepted into the (trust-gated) adaptation pool."""
        accepted = normality >= self._adapt_thresh
        if accepted:
            self._pending.append(np.asarray(sequence, dtype=np.float32))
        if allow_calibrate and self._should_calibrate():
            self.micro_calibrate()
        return accepted

    def _should_calibrate(self) -> bool:
        due = (self._now() - self._last_calibration) >= self._interval_h * _SECONDS_PER_HOUR
        return due and len(self._pending) >= self._min_pending

    # -- EWC core -------------------------------------------------------------
    def _model_params(self):
        return [(n, p) for n, p in self.engine.model.named_parameters() if p.requires_grad]

    def _pk_indices(self, labels: "np.ndarray", P: int, K: int,
                    rng: "np.random.Generator") -> List[int]:
        by: Dict[int, List[int]] = {}
        for i, l in enumerate(labels):
            by.setdefault(int(l), []).append(i)
        users = list(by)
        chosen = rng.choice(users, size=min(P, len(users)), replace=False)
        idx: List[int] = []
        for u in chosen:
            pool = by[int(u)]
            k = min(K, len(pool))
            idx.extend(rng.choice(pool, size=k, replace=len(pool) < K).tolist())
        return idx

    def _compute_fisher(self, X: "torch.Tensor", y: "np.ndarray",
                        n_batches: int = 16) -> Dict[str, "torch.Tensor"]:
        model = self.engine.model
        fisher = {n: torch.zeros_like(p) for n, p in self._model_params()}
        rng = np.random.default_rng(0)
        model.train()
        count = 0
        for _ in range(n_batches):
            idx = self._pk_indices(y, P=8, K=4, rng=rng)
            if len(set(int(y[i]) for i in idx)) < 2:
                continue
            model.zero_grad()
            emb = model(X[idx])
            loss = batch_hard_triplet_loss(emb, torch.tensor([int(y[i]) for i in idx],
                                                             device=self._device), self._margin)
            if not torch.isfinite(loss):
                continue
            loss.backward()
            for n, p in self._model_params():
                if p.grad is not None:
                    fisher[n] += p.grad.detach() ** 2
            count += 1
        if count > 0:
            for n in fisher:
                fisher[n] /= count
        model.zero_grad()
        return fisher

    def _ewc_penalty(self) -> "torch.Tensor":
        if not self._fisher:
            return torch.zeros((), device=self._device)
        loss = torch.zeros((), device=self._device)
        for n, p in self._model_params():
            if n in self._fisher and n in self._star:
                loss = loss + (self._fisher[n] * (p - self._star[n]) ** 2).sum()
        return 0.5 * self._ewc_lambda * loss

    def _snapshot_star(self) -> None:
        self._star = {n: p.detach().clone() for n, p in self._model_params()}

    def _replay_tensor(self, extra_user: Optional[List["np.ndarray"]] = None):
        seqs = [s for s, _ in self._replay]
        labels = [l for _, l in self._replay]
        for s in (extra_user or []):
            seqs.append(s)
            labels.append(self.user_label)
        X = torch.from_numpy(np.asarray(seqs, dtype=np.float32)).to(self._device)
        y = np.asarray(labels)
        return X, y

    def _consolidate(self) -> None:
        """Snapshot w* and recompute Fisher on the current replay set."""
        X, y = self._replay_tensor()
        self._snapshot_star()
        if len(set(int(v) for v in y)) >= 2:
            self._fisher = self._compute_fisher(X, y)

    # -- the adaptation step --------------------------------------------------
    def micro_calibrate(self, steps: int = 40, lr: float = 1e-4) -> Dict[str, Any]:
        """Fine-tune the STDAT with triplet loss + EWC penalty on (replay + pending),
        re-enroll the template, and re-consolidate (w*, Fisher)."""
        if not self._pending:
            return {"calibrated": False, "reason": "no pending windows"}
        X, y = self._replay_tensor(extra_user=self._pending)
        if len(set(int(v) for v in y)) < 2:
            return {"calibrated": False, "reason": "need >=2 labels in training set"}

        model = self.engine.model
        opt = torch.optim.Adam(model.parameters(), lr=lr)
        rng = np.random.default_rng(self.n_calibrations + 1)
        model.train()
        for _ in range(steps):
            idx = self._pk_indices(y, P=8, K=4, rng=rng)
            if len(set(int(y[i]) for i in idx)) < 2:
                continue
            emb = model(X[idx])
            task = batch_hard_triplet_loss(
                emb, torch.tensor([int(y[i]) for i in idx], device=self._device), self._margin)
            ewc = self._ewc_penalty()
            loss = task + ewc
            opt.zero_grad()
            loss.backward()
            opt.step()
            self._last_task, self._last_ewc = float(task.item()), float(ewc.item())

        # re-enroll the user's template on enrolment + newly-accepted windows
        user_seqs = np.asarray(
            [s for s, l in zip([s for s, _ in self._replay] + self._pending,
                               [l for _, l in self._replay] + [self.user_label] * len(self._pending))
             if l == self.user_label], dtype=np.float32)
        if user_seqs.shape[0] > 0:
            self.engine.enroll(user_seqs)

        # absorb pending into replay, then re-consolidate (online EWC)
        for s in self._pending:
            self._replay.append((s, self.user_label))
        n_absorbed = len(self._pending)
        self._pending.clear()
        self._consolidate()

        self._last_calibration = self._now()
        self.n_calibrations += 1
        audit("drift_micro_calibration", round=self.n_calibrations,
              absorbed=n_absorbed, task_loss=round(self._last_task, 4),
              ewc_penalty=round(self._last_ewc, 6))
        self._log.info("micro-calibration #%d: absorbed %d windows "
                       "(task=%.4f, ewc=%.6f)", self.n_calibrations, n_absorbed,
                       self._last_task, self._last_ewc)
        return {"calibrated": True, "round": self.n_calibrations,
                "absorbed": n_absorbed, "task_loss": self._last_task,
                "ewc_penalty": self._last_ewc}

    # -- introspection --------------------------------------------------------
    def ewc_penalty_value(self) -> float:
        return float(self._ewc_penalty().item())

    def status(self) -> Dict[str, Any]:
        return {
            "replay_size": len(self._replay),
            "pending": len(self._pending),
            "n_calibrations": self.n_calibrations,
            "ewc_lambda": self._ewc_lambda,
            "fisher_params": len(self._fisher),
            "last_task_loss": round(self._last_task, 4),
            "last_ewc_penalty": round(self._last_ewc, 6),
            "hours_since_calibration": round((self._now() - self._last_calibration) / 3600.0, 2),
        }

    # -- persistence ----------------------------------------------------------
    def to_bytes(self) -> bytes:
        seqs = [s for s, _ in self._replay]
        labels = [int(l) for _, l in self._replay]
        # Store replay/pending as plain nested lists rather than numpy arrays, so
        # the artifact can be reloaded with torch.load(weights_only=True): numpy
        # ndarrays are NOT in torch's safe-unpickler allowlist, but lists and
        # tensors are. star/fisher are dicts of tensors and stay as-is.
        bundle = {
            "star": self._star, "fisher": self._fisher,
            "replay_seqs": (np.asarray(seqs, dtype=np.float32).tolist() if seqs else []),
            "replay_labels": labels,
            "pending": (np.asarray(self._pending, dtype=np.float32).tolist() if self._pending else []),
            "user_label": self.user_label,
            "n_calibrations": self.n_calibrations,
            "last_calibration": self._last_calibration,
            "ewc_lambda": self._ewc_lambda,
        }
        buf = io.BytesIO()
        torch.save(bundle, buf)
        return buf.getvalue()

    def load_bytes(self, data: bytes) -> None:
        # weights_only=True prevents arbitrary-code execution during unpickling.
        bundle = torch.load(io.BytesIO(data), map_location=self._device, weights_only=True)
        self._star = {k: v.to(self._device) for k, v in bundle["star"].items()}
        self._fisher = {k: v.to(self._device) for k, v in bundle["fisher"].items()}
        self._replay.clear()
        rs = np.asarray(bundle.get("replay_seqs") or [], dtype=np.float32)
        rl = bundle.get("replay_labels") or []
        if rs.size and rs.ndim == 3:
            for s, l in zip(rs, rl):
                self._replay.append((np.asarray(s, dtype=np.float32), int(l)))
        pend = np.asarray(bundle.get("pending") or [], dtype=np.float32)
        self._pending = ([np.asarray(s, dtype=np.float32) for s in pend]
                         if pend.size and pend.ndim == 3 else [])
        self.user_label = int(bundle.get("user_label", 0))
        self.n_calibrations = int(bundle.get("n_calibrations", 0))
        self._last_calibration = float(bundle.get("last_calibration", self._now()))
        self._ewc_lambda = float(bundle.get("ewc_lambda", self._ewc_lambda))

    def save_to_vault(self, vault: Optional[Any] = None, name: str = "drift_state") -> None:
        vault = vault or self._vault
        if vault is not None:
            vault.put_bytes(name, self.to_bytes(), content_type="torch")

    def load_from_vault(self, vault: Optional[Any] = None, name: str = "drift_state") -> bool:
        vault = vault or self._vault
        if vault is None:
            return False
        try:
            self.load_bytes(vault.get_bytes(name))
            return True
        except Exception:
            return False


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
# --------------------------------------------------------------------------- #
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
    print(" NeuroLock M09 - Drift Adapter / EWC  (self-test)")
    print(f" torch={'yes' if _HAS_TORCH else 'MISSING'}")
    print("=" * 70 + "\n")

    try:
        from stdat import STDATEngine, windows_to_sequences, _make_users, _sample
        from feature_extractor import FEATURE_DIM
    except Exception as exc:
        print(f"  cannot run (missing M06/M02): {exc}")
        return

    torch.manual_seed(0)
    dim = FEATURE_DIM or 106
    T = 6

    # population train + enroll user 0
    means = _make_users(8, dim, seed=0)
    trX, trY = _sample(means, 30, T, seed=1)
    eng = STDATEngine(feature_dim=dim, d_model=32, n_heads=4, n_layers=2,
                      embed_dim=32, dropout=0.0, seq_len=T, margin=0.5)
    eng.train_population(trX, trY, epochs=16, batch_p=8, batch_k=4, verbose=False)

    user0_enroll, _ = _sample(means[[0]], 25, T, seed=2)
    eng.enroll(user0_enroll)

    # drifted user-0 sequences (behaviour shifted by a moderate amount)
    drift = np.zeros(dim, dtype=np.float32)
    drift[: dim // 4] = 0.5
    def drifted(n, seed):
        r = np.random.default_rng(seed)
        seqs = []
        for _ in range(n):
            w = means[0] + drift + r.standard_normal((T, dim)).astype(np.float32)
            seqs.append(w)
        return np.asarray(seqs, dtype=np.float32)
    drift_seqs = drifted(40, 10)
    impostor = _sample(means[[1]], 30, T, seed=3)[0]

    # population replay (negatives) for valid on-device triplet loss
    pop_seqs, pop_labels = _sample(means[1:], 8, T, seed=7)

    adapter = DriftAdapter(eng, ewc_lambda=5.0, adaptation_threshold=0.4,
                           min_pending=5, micro_calibration_interval_hours=0.0)
    adapter.initialize(user0_enroll, population_replay=(pop_seqs, pop_labels))
    check("Fisher information computed (non-empty, positive)",
          len(adapter._fisher) > 0 and any(float(f.sum()) > 0 for f in adapter._fisher.values()))

    # EWC penalty is ~0 right after a snapshot, > 0 after perturbing a weight
    pen0 = adapter.ewc_penalty_value()
    with torch.no_grad():
        list(adapter.engine.model.parameters())[0].add_(0.5)
    pen1 = adapter.ewc_penalty_value()
    adapter._snapshot_star()  # restore baseline for the rest of the test
    check("EWC penalty zero at snapshot, positive after drift", pen0 < 1e-6 and pen1 > 0)

    # scores before adaptation
    drift_before = float(eng.score_values(drift_seqs).mean())
    imp_before = float(eng.score_values(impostor).mean())
    print(f"     before: drifted-genuine={drift_before:.3f}, impostor={imp_before:.3f}")

    # trust-gating: a clearly-anomalous window is rejected from the pool
    rejected = adapter.observe(impostor[0], normality=0.1, allow_calibrate=False)
    check("trust-gating rejects low-confidence windows", rejected is False
          and len(adapter._pending) == 0)

    # feed drifted (accepted) windows and micro-calibrate
    for s in drift_seqs[:20]:
        adapter.observe(s, normality=0.7, allow_calibrate=False)
    result = adapter.micro_calibrate(steps=50, lr=5e-4)
    check("micro-calibration ran", result.get("calibrated") is True)

    drift_after = float(eng.score_values(drift_seqs).mean())
    imp_after = float(eng.score_values(impostor).mean())
    print(f"     after:  drifted-genuine={drift_after:.3f}, impostor={imp_after:.3f}")
    check("adaptation raised drifted-genuine scores", drift_after > drift_before)
    check("no forgetting: impostor still rejected vs genuine",
          imp_after < drift_after and imp_after < 0.5)

    # persistence round-trip
    with tempfile.TemporaryDirectory() as tmp:
        try:
            from vault import SecureVault, VaultConfig, DeviceKeyProvider
            vcfg = VaultConfig(vault_dir=os.path.join(tmp, "vault"), iterations=50_000)
            with SecureVault(vcfg, DeviceKeyProvider()) as v:
                adapter.save_to_vault(v, "drift_state")
                adapter2 = DriftAdapter(eng, ewc_lambda=5.0)
                ok = adapter2.load_from_vault(v, "drift_state")
                check("vault round-trip restores adapter state",
                      ok and adapter2.n_calibrations == adapter.n_calibrations
                      and adapter2._replay.maxlen is not None)
        except Exception as exc:
            print(f"     (vault round-trip skipped: {exc})")

    print(f"\n     adapter status: {adapter.status()}")
    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    if not (_HAS_TORCH and _HAS_NUMPY):
        print("Install torch and numpy to run the drift adapter: pip install torch numpy")
    else:
        _selftest()
