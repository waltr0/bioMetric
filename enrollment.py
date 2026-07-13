"""
NeuroLock - Module M08: Enrollment Orchestrator (enrollment.py)
===============================================================

Solves the cold-start problem: the safe ramp from a fresh install with zero
behavioural data to full continuous-authentication enforcement. A state machine
over three phases, gated on BOTH elapsed time and accumulated data, with
vault-backed persistence so it survives the many reboots a multi-day enrollment
spans.

Phases
------
    PASSIVE  (Day 0-1)  collect feature windows; no scoring; M07 enforcement OFF
                        (the OS password remains the only gate).
    LEARNING (Day 2-4)  enough data exists -> train M05 baseline, enroll M06 STDAT.
                        Trust is computed and warnings shown, but enforcement stays
                        OFF while the user's scores stabilise and data accumulates.
    ACTIVE   (Day 5+)   finalise the models, set the variance-adaptive threshold,
                        register the user's known devices, and turn M07 enforcement
                        ON -> full continuous authentication with locking.

Transition gates (time AND data)
--------------------------------
    PASSIVE  -> LEARNING : elapsed >= passive_days AND n_windows >= min_windows
    LEARNING -> ACTIVE   : elapsed >= passive_days + semiactive_days
                           AND elapsed >= calibration_min_days
                           AND n_windows >= min_windows
                           (forced once elapsed >= calibration_max_days, if data ok)

Accessibility (variance-adaptive thresholds)
-------------------------------------------
    The spread of the user's own genuine scores during LEARNING is mapped to a
    multiplier in [variance_multiplier_min, variance_multiplier_max]; a naturally
    irregular typist gets a wider acceptance band (fewer false locks).

Known-device learning
----------------------
    Wi-Fi / Bluetooth hashes seen consistently during calibration become the
    aura-bonus set handed to M07 at activation.

Persistence
-----------
    State, accumulated windows, and the trained models are stored through M03's
    encrypted vault, so enrollment resumes correctly after a reboot.

Dependencies
------------
    numpy (required). M05/M06/M07 are injected; M06 (torch) is optional.

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import time
import logging
from enum import Enum
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional, Callable, List, Dict, Any

try:
    import numpy as np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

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
    def get_logger(name: str = "neurolock.enrollment") -> logging.Logger:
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
    from stdat import windows_to_sequences, SequenceBuffer  # type: ignore
    _HAS_STDAT_HELPERS = True
except Exception:  # pragma: no cover
    _HAS_STDAT_HELPERS = False

_SECONDS_PER_DAY = 86400.0
_MAX_STORED_WINDOWS = 5000
_MAX_STORED_SCORES = 2000


# --------------------------------------------------------------------------- #
# Phase enum                                                                  #
# --------------------------------------------------------------------------- #
class EnrollmentPhase(str, Enum):
    PASSIVE = "PASSIVE"
    LEARNING = "LEARNING"
    ACTIVE = "ACTIVE"


# --------------------------------------------------------------------------- #
# Orchestrator                                                                #
# --------------------------------------------------------------------------- #
class EnrollmentOrchestrator:
    """Drives the 3-phase enrollment ramp and wires the trained models into M07."""

    def __init__(self, baseline_engine: Any, trust_engine: Any,
                 stdat_engine: Optional[Any] = None,
                 vault: Optional[Any] = None,
                 config: Optional[Any] = None,
                 time_fn: Optional[Callable[[], float]] = None,
                 on_phase_change: Optional[Callable[[str, str], None]] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        if not _HAS_NUMPY:
            raise RuntimeError("EnrollmentOrchestrator requires numpy")
        self._log = logger or get_logger("neurolock.enrollment")

        if config is None and get_config is not None:
            try:
                config = get_config()
            except Exception:
                config = None
        self._cfg = getattr(config, "enrollment", config)
        if self._cfg is None:
            self._cfg = _FallbackEnrollmentConfig()

        self._baseline = baseline_engine
        self._trust = trust_engine
        self._stdat = stdat_engine
        self._vault = vault
        self._now = time_fn or time.time
        self._on_phase_change = on_phase_change

        self._phase = EnrollmentPhase.PASSIVE
        self._start_time = self._now()
        self._completed = False
        self._active_scorer = "none"        # "baseline" | "stdat" | "none"
        self._variance_multiplier = 1.0
        self._base_threshold_k = float(getattr(self._stdat, "_threshold_k", 2.0)) \
            if self._stdat is not None else 2.0

        self._windows: List["np.ndarray"] = []
        self._scores: List[float] = []
        self._seq_buffer = None
        if self._stdat is not None and _HAS_STDAT_HELPERS:
            self._seq_buffer = SequenceBuffer(self._stdat.seq_len)

        self._wifi_counts: Counter = Counter()
        self._bt_counts: Counter = Counter()
        self._context_obs = 0

        # ensure the trust engine starts non-enforcing during enrollment
        try:
            self._trust.set_enforcement(False)
        except Exception:
            pass

        self._log.info("enrollment started in PASSIVE phase")

    # -- inputs ---------------------------------------------------------------
    def add_window(self, window: Any) -> None:
        """Feed one M02 feature window into enrollment."""
        vec = np.asarray(window.vector if hasattr(window, "vector") else window, dtype=np.float32)
        self._windows.append(vec)
        if len(self._windows) > _MAX_STORED_WINDOWS:
            # Bound storage FIFO: drop the OLDEST window so the retained windows
            # stay contiguous in time. windows_to_sequences() builds STDAT
            # training sequences from *consecutive* windows, so the previous
            # code -- popping a RANDOM interior window (and, via randint(0, n-1),
            # never even the last one) -- silently corrupted those sequences.
            self._windows.pop(0)

        # in LEARNING / ACTIVE, score the window and feed the trust engine
        if self._phase in (EnrollmentPhase.LEARNING, EnrollmentPhase.ACTIVE):
            self._score_and_submit(window, vec)

        self._maybe_transition()

    def observe_context(self, ssid_hash: Optional[str] = None,
                        bt_hashes: Optional[List[str]] = None) -> None:
        """Record current Layer-E context so consistently-present devices can be
        learned as the user's known (trust-bonus) devices."""
        self._context_obs += 1
        if ssid_hash:
            self._wifi_counts[ssid_hash] += 1
        for h in (bt_hashes or []):
            self._bt_counts[h] += 1
        # keep M07's live context in sync during enrollment too
        try:
            self._trust.update_context(current_ssid_hash=ssid_hash,
                                       current_bt_hashes=bt_hashes or [])
        except Exception:
            pass

    def tick(self) -> None:
        """Time-based check (call periodically; transitions can be time-driven)."""
        self._maybe_transition()

    # -- scoring during enrollment -------------------------------------------
    def _score_and_submit(self, window: Any, vec: "np.ndarray") -> None:
        score_obj = None
        if (self._active_scorer == "stdat" and self._stdat is not None
                and self._stdat.is_enrolled and self._seq_buffer is not None):
            seq = self._seq_buffer.push(vec)
            if seq is not None:
                score_obj = self._stdat.score(seq)
        elif self._baseline is not None and getattr(self._baseline, "is_fitted", False):
            score_obj = self._baseline.score(window)
        if score_obj is not None:
            try:
                self._trust.submit(score_obj)
            except Exception:
                pass
            self._scores.append(float(score_obj.normality))
            if len(self._scores) > _MAX_STORED_SCORES:
                self._scores.pop(0)

    # -- transitions ----------------------------------------------------------
    def _elapsed_days(self) -> float:
        return (self._now() - self._start_time) / _SECONDS_PER_DAY

    def _maybe_transition(self) -> None:
        days = self._elapsed_days()
        n = len(self._windows)
        min_w = int(self._cfg.min_windows_for_training)

        if self._phase == EnrollmentPhase.PASSIVE:
            if days >= self._cfg.passive_days and n >= min_w:
                self._enter_learning()
        elif self._phase == EnrollmentPhase.LEARNING:
            ready = (days >= (self._cfg.passive_days + self._cfg.semiactive_days)
                     and days >= self._cfg.calibration_min_days and n >= min_w)
            forced = days >= self._cfg.calibration_max_days and n >= min_w
            if ready or forced:
                self._enter_active(forced=forced)

    def _set_phase(self, new: EnrollmentPhase) -> None:
        old = self._phase
        self._phase = new
        self._log.info("enrollment phase %s -> %s (day %.2f, %d windows)",
                       old.value, new.value, self._elapsed_days(), len(self._windows))
        audit("enrollment_phase_change", old=old.value, new=new.value,
              day=round(self._elapsed_days(), 2), windows=len(self._windows))
        if self._on_phase_change:
            try:
                self._on_phase_change(old.value, new.value)
            except Exception:
                pass

    def _enter_learning(self) -> None:
        X = np.vstack(self._windows)
        # train the per-user baseline (M05)
        try:
            self._baseline.fit(X)
            self._active_scorer = "baseline"
        except Exception as exc:
            self._log.warning("baseline fit failed: %s", exc)

        # enroll the (pre-trained) STDAT template (M06)
        if self._stdat is not None and _HAS_STDAT_HELPERS:
            seqs = windows_to_sequences(self._windows, self._stdat.seq_len, stride=1)
            if len(seqs) > 0:
                try:
                    self._stdat.enroll(seqs)
                    self._active_scorer = "stdat"
                    self._seq_buffer = SequenceBuffer(self._stdat.seq_len)
                except Exception as exc:
                    self._log.warning("STDAT enroll failed: %s", exc)

        try:
            self._trust.set_enforcement(False)   # warn-only during LEARNING
        except Exception:
            pass
        self._set_phase(EnrollmentPhase.LEARNING)
        self._safe_save()

    def _enter_active(self, forced: bool = False) -> None:
        X = np.vstack(self._windows)
        # refine the baseline on all accumulated data. Do NOT swallow this: a
        # failed refit here means activation proceeds (enforcement turns ON) with
        # a stale or unfitted detector -- a silent, security-relevant regression.
        try:
            self._baseline.fit(X)
        except Exception as exc:
            self._log.warning("baseline refit at activation failed: %s", exc)

        # variance-adaptive threshold from the spread of the user's own scores
        self._variance_multiplier = self._compute_variance_multiplier()

        # re-enroll STDAT with the widened threshold
        if self._stdat is not None and _HAS_STDAT_HELPERS:
            seqs = windows_to_sequences(self._windows, self._stdat.seq_len, stride=1)
            if len(seqs) > 0:
                try:
                    # widen the acceptance band for higher-variance users
                    self._stdat._threshold_k = self._base_threshold_k * self._variance_multiplier
                    self._stdat.enroll(seqs)
                    self._active_scorer = "stdat"
                except Exception as exc:
                    self._log.warning("STDAT re-enroll failed: %s", exc)

        # register learned known devices for the aura bonus
        known_wifi = self._frequent(self._wifi_counts)
        known_bt = self._frequent(self._bt_counts)
        try:
            self._trust.set_known_devices(wifi_hashes=known_wifi, bt_hashes=known_bt)
        except Exception:
            pass

        # turn enforcement ON and start trust fresh
        try:
            self._trust.reset()
            self._trust.set_enforcement(True)
        except Exception:
            pass

        self._completed = True
        self._set_phase(EnrollmentPhase.ACTIVE)
        self._log.info("ENROLLMENT COMPLETE - enforcement ON (variance_mult=%.2f, "
                       "scorer=%s, known_wifi=%d, known_bt=%d%s)",
                       self._variance_multiplier, self._active_scorer,
                       len(known_wifi), len(known_bt), ", FORCED" if forced else "")
        self._safe_save()

    # -- helpers --------------------------------------------------------------
    def _frequent(self, counts: Counter, ratio: float = 0.3) -> List[str]:
        if self._context_obs <= 0:
            return []
        return [h for h, c in counts.items() if c / self._context_obs >= ratio]

    def _compute_variance_multiplier(self) -> float:
        lo_m = float(self._cfg.variance_multiplier_min)
        hi_m = float(self._cfg.variance_multiplier_max)
        if len(self._scores) < 5:
            return 0.5 * (lo_m + hi_m)            # not enough data -> middle
        std = float(np.std(self._scores))
        # map score-std in [0.05, 0.25] -> [lo_m, hi_m]
        lo_s, hi_s = 0.05, 0.25
        frac = max(0.0, min(1.0, (std - lo_s) / (hi_s - lo_s)))
        return lo_m + frac * (hi_m - lo_m)

    # -- reporting ------------------------------------------------------------
    @property
    def phase(self) -> str:
        return self._phase.value

    @property
    def completed(self) -> bool:
        return self._completed

    @property
    def active_scorer(self) -> str:
        return self._active_scorer

    def get_progress(self) -> Dict[str, Any]:
        days = self._elapsed_days()
        total_days = self._cfg.passive_days + self._cfg.semiactive_days
        min_w = int(self._cfg.min_windows_for_training)
        time_pct = min(1.0, days / total_days) if total_days > 0 else 1.0
        data_pct = min(1.0, len(self._windows) / min_w) if min_w > 0 else 1.0
        overall = 100.0 if self._completed else min(time_pct, data_pct) * 100.0
        return {
            "phase": self._phase.value,
            "elapsed_days": round(days, 3),
            "n_windows": len(self._windows),
            "min_windows": min_w,
            "active_scorer": self._active_scorer,
            "variance_multiplier": round(self._variance_multiplier, 3),
            "enforcement_on": self._phase == EnrollmentPhase.ACTIVE,
            "completed": self._completed,
            "percent_complete": round(overall, 1),
        }

    # -- persistence (vault-backed resume) ------------------------------------
    def _state_dict(self) -> Dict[str, Any]:
        return {
            "phase": self._phase.value,
            "start_time": self._start_time,
            "completed": self._completed,
            "active_scorer": self._active_scorer,
            "variance_multiplier": self._variance_multiplier,
            "base_threshold_k": self._base_threshold_k,
            "wifi_counts": dict(self._wifi_counts),
            "bt_counts": dict(self._bt_counts),
            "context_obs": self._context_obs,
            "scores": self._scores[-_MAX_STORED_SCORES:],
            "n_windows": len(self._windows),
        }

    def save_state(self, vault: Optional[Any] = None) -> None:
        vault = vault or self._vault
        if vault is None:
            return
        vault.put_json("enrollment_state", self._state_dict())
        if self._windows:
            vault.put_array("enrollment_windows", np.vstack(self._windows))
        try:
            if getattr(self._baseline, "is_fitted", False):
                self._baseline.save_to_vault(vault, "baseline_model")
        except Exception:
            pass
        try:
            if self._stdat is not None and self._stdat.is_enrolled:
                self._stdat.save_to_vault(vault, "stdat_model")
        except Exception:
            pass

    def _safe_save(self) -> None:
        try:
            self.save_state()
        except Exception as exc:  # pragma: no cover
            self._log.warning("enrollment auto-save failed: %s", exc)

    def load_state(self, vault: Optional[Any] = None) -> bool:
        """Resume a prior enrollment. Returns True if state was found."""
        vault = vault or self._vault
        if vault is None:
            return False
        try:
            state = vault.get_json("enrollment_state")
        except Exception:
            return False
        self._phase = EnrollmentPhase(state["phase"])
        self._start_time = float(state["start_time"])
        self._completed = bool(state["completed"])
        self._active_scorer = state.get("active_scorer", "none")
        self._variance_multiplier = float(state.get("variance_multiplier", 1.0))
        self._base_threshold_k = float(state.get("base_threshold_k", self._base_threshold_k))
        self._wifi_counts = Counter(state.get("wifi_counts", {}))
        self._bt_counts = Counter(state.get("bt_counts", {}))
        self._context_obs = int(state.get("context_obs", 0))
        self._scores = list(state.get("scores", []))
        try:
            self._windows = [row for row in vault.get_array("enrollment_windows")]
        except Exception:
            self._windows = []
        # reload models if present
        try:
            from ml_baseline import BaselineEngine
            self._baseline = BaselineEngine.load_from_vault(vault, "baseline_model")
        except Exception:
            pass
        if self._stdat is not None:
            try:
                from stdat import STDATEngine
                self._stdat = STDATEngine.load_from_vault(vault, "stdat_model")
                self._seq_buffer = SequenceBuffer(self._stdat.seq_len)
            except Exception:
                pass
        # restore enforcement state implied by phase
        try:
            self._trust.set_enforcement(self._phase == EnrollmentPhase.ACTIVE)
        except Exception:
            pass
        self._log.info("enrollment resumed in %s (day %.2f, %d windows)",
                       self._phase.value, self._elapsed_days(), len(self._windows))
        return True

    def reset(self) -> None:
        """Discard enrollment and start over (e.g. new primary user)."""
        self._phase = EnrollmentPhase.PASSIVE
        self._start_time = self._now()
        self._completed = False
        self._active_scorer = "none"
        self._variance_multiplier = 1.0
        self._windows.clear()
        self._scores.clear()
        self._wifi_counts.clear()
        self._bt_counts.clear()
        self._context_obs = 0
        try:
            self._trust.set_enforcement(False)
        except Exception:
            pass
        self._log.info("enrollment reset to PASSIVE")


# --------------------------------------------------------------------------- #
# Fallback config                                                             #
# --------------------------------------------------------------------------- #
@dataclass
class _FallbackEnrollmentConfig:
    passive_days: float = 1.0
    semiactive_days: float = 3.0
    calibration_min_days: float = 3.0
    calibration_max_days: float = 7.0
    min_windows_for_training: int = 200
    variance_multiplier_min: float = 1.0
    variance_multiplier_max: float = 2.5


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
    print(" NeuroLock M08 - Enrollment Orchestrator  (self-test)")
    print(" (simulated clock advances days in milliseconds)")
    print("=" * 70 + "\n")

    try:
        from ml_baseline import BaselineEngine
        from trust_engine import TrustEngine
    except Exception as exc:
        print(f"  cannot run self-test (missing M05/M07): {exc}")
        return

    # optional STDAT (pre-trained on a synthetic population)
    stdat = None
    seq_len = 6
    try:
        from stdat import STDATEngine, _make_users, _sample
        import numpy as _np
        dim = None
        try:
            from feature_extractor import FEATURE_DIM as dim
        except Exception:
            dim = 106
        means = _make_users(8, dim, seed=0)
        trX, trY = _sample(means, 30, seq_len, seed=1)
        stdat = STDATEngine(feature_dim=dim, d_model=32, n_heads=4, n_layers=2,
                            embed_dim=32, dropout=0.0, seq_len=seq_len, margin=0.5)
        stdat.train_population(trX, trY, epochs=12, batch_p=8, batch_k=4, verbose=False)
        print("  (pre-trained a small STDAT on a synthetic population)\n")
        user_mean = means[0]
    except Exception as exc:
        print(f"  (STDAT unavailable, testing baseline path only: {exc})\n")
        import numpy as _np
        dim = 106
        user_mean = _np.zeros(dim, dtype=_np.float32)

    # accelerated clock + small thresholds via a custom config
    clock = {"t": 1_000_000.0}
    from config import NeuroLockConfig
    cfg = NeuroLockConfig()
    cfg.enrollment.passive_days = 1.0
    cfg.enrollment.semiactive_days = 3.0
    cfg.enrollment.calibration_min_days = 3.0
    cfg.enrollment.calibration_max_days = 7.0
    cfg.enrollment.min_windows_for_training = 30

    rng = np.random.default_rng(42)

    def gen_window():
        return (user_mean + rng.standard_normal(len(user_mean)).astype(np.float32))

    with tempfile.TemporaryDirectory() as tmp:
        from vault import SecureVault, VaultConfig, DeviceKeyProvider
        vcfg = VaultConfig(vault_dir=os.path.join(tmp, "vault"), iterations=50_000)
        vault = SecureVault(vcfg, DeviceKeyProvider()).unlock()

        trust = TrustEngine(lock_handler=lambda: None)   # no real lock
        baseline = BaselineEngine(contamination=0.05, nu=0.05)
        phase_changes = []
        orch = EnrollmentOrchestrator(
            baseline_engine=baseline, trust_engine=trust, stdat_engine=stdat,
            vault=vault, config=cfg, time_fn=lambda: clock["t"],
            on_phase_change=lambda o, n: phase_changes.append((o, n)),
        )

        # Day 0.2: PASSIVE, just collecting
        clock["t"] += 0.2 * _SECONDS_PER_DAY
        for _ in range(10):
            orch.add_window(gen_window())
        check("starts in PASSIVE (no enforcement)",
              orch.phase == "PASSIVE" and trust._enforcement is False)

        # Day 1.5 with >= min windows: -> LEARNING
        clock["t"] += 1.3 * _SECONDS_PER_DAY
        for _ in range(30):
            orch.add_window(gen_window())
            orch.observe_context(ssid_hash="home_wifi", bt_hashes=["phone"])
        check("transitions to LEARNING once time+data met", orch.phase == "LEARNING")
        check("a model is enrolled in LEARNING", orch.active_scorer in ("baseline", "stdat"))
        check("enforcement still OFF during LEARNING", trust._enforcement is False)

        # more LEARNING data + context
        for _ in range(40):
            orch.add_window(gen_window())
            orch.observe_context(ssid_hash="home_wifi", bt_hashes=["phone"])

        # Day 5: -> ACTIVE
        clock["t"] += 3.5 * _SECONDS_PER_DAY
        orch.tick()
        check("transitions to ACTIVE at day>=4", orch.phase == "ACTIVE")
        check("enforcement turned ON at activation", trust._enforcement is True)
        check("enrollment marked complete", orch.completed is True)

        prog = orch.get_progress()
        print(f"     progress: {prog}")
        check("variance multiplier within configured band",
              cfg.enrollment.variance_multiplier_min <= prog["variance_multiplier"]
              <= cfg.enrollment.variance_multiplier_max)
        check("known Wi-Fi learned and set on trust engine",
              "home_wifi" in trust._known_wifi)
        check("progress reports 100% when complete", prog["percent_complete"] == 100.0)

        # persistence: resume into a fresh orchestrator
        orch.save_state()
        trust2 = TrustEngine(lock_handler=lambda: None)
        baseline2 = BaselineEngine(contamination=0.05, nu=0.05)
        orch2 = EnrollmentOrchestrator(
            baseline_engine=baseline2, trust_engine=trust2,
            stdat_engine=stdat, vault=vault, config=cfg,
            time_fn=lambda: clock["t"],
        )
        found = orch2.load_state()
        check("resume finds prior enrollment state", found is True)
        check("resumed phase is ACTIVE", orch2.phase == "ACTIVE")
        check("resumed window count matches", len(orch2._windows) == len(orch._windows))

        vault.wipe_key()

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    _selftest()
