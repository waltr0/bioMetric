"""
NeuroLock - Module M11: Behavioral Liveness Defense (liveness.py)
=================================================================

Detects input that was never human: bots, automation tools, and synthetic event
injection. Complements M10 -- the acoustic defense catches REPLAY of human timing
(right rhythm, wrong/absent sound); this catches input whose motion and rhythm no
hand produced.

Unlike the other intelligence modules this is a STATISTICAL detector, not a
trained network, because non-human input betrays itself by being too perfect:

    mouse straightness   geometrically straight line  (chord / path-length -> 1)
    micro-jitter         humans have hand tremor; bots have ~0 deviation
    velocity profile     humans accelerate/decelerate; bots move at constant speed
    keystroke rate       sustained > ~18 keys/s is physically implausible
    timing regularity    identical, zero-variance intervals are synthetic
    impossible moves     zero / negative key flight times

Each check yields a sub-score in [0,1] (low = synthetic). Critical violations
(superhuman rate, impossible transitions, the straight-and-jitterless mouse
signature) force a synthetic verdict regardless of the soft scores.

Output
------
    LivenessResult(liveness, is_synthetic, checks, reasons). `liveness` in [0,1]
    (1 = clearly live human). `normality` aliases `liveness` so a flagged session
    can feed M07 and drag trust down.

Dependencies
------------
    numpy (required). scipy optional (not required; numpy covers the stats).

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import math
import logging
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Sequence, Mapping, Union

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
    def get_logger(name: str = "neurolock.liveness") -> logging.Logger:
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
    from feature_extractor import FEATURE_NAMES  # type: ignore
except Exception:  # pragma: no cover
    FEATURE_NAMES = None  # type: ignore


# --------------------------------------------------------------------------- #
# Result object                                                               #
# --------------------------------------------------------------------------- #
@dataclass
class LivenessResult:
    liveness: float                 # [0,1], 1 = clearly live human
    is_synthetic: bool
    checks: Dict[str, float] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)

    @property
    def normality(self) -> float:   # contract alias for M07
        return self.liveness

    def as_dict(self) -> Dict[str, Any]:
        return {"liveness": self.liveness, "is_synthetic": self.is_synthetic,
                "checks": self.checks, "reasons": self.reasons}


def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def _normalized_entropy(values: "np.ndarray", bins: int = 10) -> float:
    """Shannon entropy of a value distribution, normalised to [0,1]. Identical
    values -> 0 (single bin); spread values -> toward 1."""
    if values.size < 2:
        return 1.0
    rng = float(values.max() - values.min())
    if rng < 1e-12:
        return 0.0
    nb = max(2, min(bins, values.size // 2))
    hist, _ = np.histogram(values, bins=nb)
    p = hist[hist > 0] / hist.sum()
    ent = -(p * np.log(p)).sum()
    return float(ent / math.log(nb))


# --------------------------------------------------------------------------- #
# Detector                                                                    #
# --------------------------------------------------------------------------- #
class LivenessDetector:
    """Statistical bot / synthetic-input detector."""

    def __init__(self, linearity_threshold: Optional[float] = None,
                 min_jitter: Optional[float] = None,
                 max_superhuman_rate_hz: Optional[float] = None,
                 flag_threshold: float = 0.5,
                 min_path_px: float = 30.0,
                 expected_velocity_cov: float = 0.3,
                 expected_iki_cov: float = 0.3,
                 logger: Optional[logging.Logger] = None) -> None:
        if not _HAS_NUMPY:
            raise RuntimeError("LivenessDetector requires numpy")
        self._log = logger or get_logger("neurolock.liveness")
        cfg = None
        if get_config is not None:
            try:
                cfg = get_config().liveness
            except Exception:
                cfg = None
        self.linearity_threshold = float(linearity_threshold if linearity_threshold is not None
                                         else (cfg.linearity_threshold if cfg else 0.85))
        self.min_jitter = float(min_jitter if min_jitter is not None
                                else (cfg.min_jitter if cfg else 2.0))
        self.max_rate = float(max_superhuman_rate_hz if max_superhuman_rate_hz is not None
                              else (cfg.max_superhuman_rate_hz if cfg else 18.0))
        self.flag_threshold = float(flag_threshold)
        self.min_path_px = float(min_path_px)
        self.exp_vel_cov = float(expected_velocity_cov)
        self.exp_iki_cov = float(expected_iki_cov)

    # -- mouse ---------------------------------------------------------------
    def check_mouse_trajectory(self, xs: Sequence[float], ys: Sequence[float],
                               ts: Sequence[float]) -> Optional[Dict[str, Any]]:
        xs = np.asarray(xs, dtype=float)
        ys = np.asarray(ys, dtype=float)
        ts = np.asarray(ts, dtype=float)
        if xs.size < 3:
            return None
        seg = np.sqrt(np.diff(xs) ** 2 + np.diff(ys) ** 2)
        path_len = float(seg.sum())
        if path_len < self.min_path_px:
            return None                          # movement too small to judge
        chord = float(math.hypot(xs[-1] - xs[0], ys[-1] - ys[0]))
        straightness = chord / path_len if path_len > 0 else 0.0

        # perpendicular deviation from the chord (curvature + micro-jitter)
        dx, dy = xs[-1] - xs[0], ys[-1] - ys[0]
        L = math.hypot(dx, dy)
        if L > 1e-9:
            dev = np.abs(dx * (ys - ys[0]) - dy * (xs - xs[0])) / L
        else:
            dev = np.sqrt((xs - xs[0]) ** 2 + (ys - ys[0]) ** 2)
        jitter = float(dev.std())

        # velocity variability
        dt = np.diff(ts)
        valid = dt > 1e-9
        vel_cov = 0.0
        if valid.sum() >= 2:
            v = seg[valid] / dt[valid]
            if v.mean() > 1e-9:
                vel_cov = float(v.std() / v.mean())

        linearity_score = 1.0 - _clamp01((straightness - self.linearity_threshold) /
                                         max(1e-6, 1.0 - self.linearity_threshold))
        jitter_score = _clamp01(jitter / self.min_jitter)
        velocity_score = _clamp01(vel_cov / self.exp_vel_cov)
        bot_signature = straightness > 0.97 and jitter < 0.5

        combined = 0.30 * linearity_score + 0.45 * jitter_score + 0.25 * velocity_score
        return {"score": combined, "linearity": linearity_score, "jitter": jitter_score,
                "velocity": velocity_score, "straightness": straightness,
                "jitter_px": jitter, "velocity_cov": vel_cov,
                "bot_signature": bot_signature, "path_len": path_len}

    # -- keystrokes ----------------------------------------------------------
    def check_keystrokes(self, press_ts: Sequence[float],
                         release_ts: Optional[Sequence[float]] = None) -> Optional[Dict[str, Any]]:
        ts = np.sort(np.asarray(press_ts, dtype=float))
        if ts.size < 4:
            return None
        iki = np.diff(ts)
        duration = float(ts[-1] - ts[0])
        rate = (ts.size - 1) / duration if duration > 0 else float("inf")

        mean_iki = float(iki.mean())
        cov = float(iki.std() / mean_iki) if mean_iki > 1e-9 else 0.0
        entropy = _normalized_entropy(iki)

        superhuman = rate > self.max_rate
        impossible = bool(np.any(iki <= 1e-3))     # zero / negative flight times
        if release_ts is not None:
            rel = np.asarray(release_ts, dtype=float)
            if rel.size == ts.size:
                dwell = rel - ts
                if np.any(dwell < 0):
                    impossible = True

        rate_score = 1.0 if rate <= self.max_rate else _clamp01(1.0 - (rate - self.max_rate) / self.max_rate)
        regularity_score = _clamp01(cov / self.exp_iki_cov)
        entropy_score = _clamp01(entropy / 0.5)

        combined = 0.40 * regularity_score + 0.20 * entropy_score + 0.40 * rate_score
        return {"score": combined, "regularity": regularity_score, "entropy": entropy_score,
                "rate_score": rate_score, "rate_hz": rate, "iki_cov": cov,
                "superhuman": superhuman, "impossible": impossible}

    # -- combined analysis ----------------------------------------------------
    def analyze(self, mouse_trajectories: Optional[Sequence] = None,
                keystroke_press_ts: Optional[Sequence[float]] = None,
                keystroke_release_ts: Optional[Sequence[float]] = None) -> LivenessResult:
        checks: Dict[str, float] = {}
        reasons: List[str] = []
        hard_fail = False
        parts: List[float] = []

        if mouse_trajectories:
            mscores = []
            for traj in mouse_trajectories:
                r = self.check_mouse_trajectory(*traj)
                if r is None:
                    continue
                mscores.append(r["score"])
                if r["bot_signature"]:
                    hard_fail = True
                    reasons.append("mouse_bot_signature(straight+jitterless)")
                if r["jitter"] < 0.3:
                    reasons.append("mouse_no_microjitter")
            if mscores:
                checks["mouse"] = float(np.mean(mscores))
                parts.append(checks["mouse"])

        if keystroke_press_ts is not None:
            k = self.check_keystrokes(keystroke_press_ts, keystroke_release_ts)
            if k is not None:
                checks["keystroke"] = k["score"]
                parts.append(k["score"])
                checks["keystroke_rate_hz"] = k["rate_hz"]
                if k["superhuman"]:
                    hard_fail = True
                    reasons.append(f"superhuman_typing_rate({k['rate_hz']:.1f}Hz)")
                if k["impossible"]:
                    hard_fail = True
                    reasons.append("impossible_key_transitions")
                if k["regularity"] < 0.2:
                    reasons.append("keystroke_zero_variance")

        overall = float(np.mean(parts)) if parts else 1.0
        if hard_fail:
            overall = min(overall, 0.1)
        is_synthetic = hard_fail or overall < self.flag_threshold
        if is_synthetic and not reasons:
            reasons.append("low_liveness_score")
        if is_synthetic:
            audit("liveness_synthetic_input", liveness=round(overall, 3), reasons=reasons)
        return LivenessResult(liveness=overall, is_synthetic=is_synthetic,
                              checks=checks, reasons=reasons)

    # -- M02 feature-window path (lighter; uses aggregated features) ----------
    def check_feature_window(self, features: Union[Mapping[str, float], Any]) -> LivenessResult:
        """Best-effort liveness from M02's aggregated features (no raw trajectory).
        Accepts a {name: value} mapping or an object with a `.vector` (zipped with
        M02's FEATURE_NAMES)."""
        def get(name: str) -> Optional[float]:
            if isinstance(features, Mapping):
                v = features.get(name)
                return float(v) if v is not None else None
            if hasattr(features, "vector") and FEATURE_NAMES is not None:
                try:
                    return float(np.asarray(features.vector)[FEATURE_NAMES.index(name)])
                except Exception:
                    return None
            return None

        checks: Dict[str, float] = {}
        reasons: List[str] = []
        parts: List[float] = []

        ml = get("mouse_linearity")
        if ml is not None:
            lin = 1.0 - _clamp01((ml - self.linearity_threshold) /
                                 max(1e-6, 1.0 - self.linearity_threshold))
            checks["mouse_linearity"] = lin
            parts.append(lin)
            if ml > 0.97:
                reasons.append("mouse_linearity_near_perfect")

        for cv_name in ("ks_flight_cv", "flight_cv", "ks_iki_cv"):
            cv = get(cv_name)
            if cv is not None:
                reg = _clamp01(cv / self.exp_iki_cov)
                checks["keystroke_regularity"] = reg
                parts.append(reg)
                if cv < 0.05:
                    reasons.append("keystroke_zero_variance")
                break

        overall = float(np.mean(parts)) if parts else 1.0
        is_synthetic = overall < self.flag_threshold or "mouse_linearity_near_perfect" in reasons
        if is_synthetic and not reasons:
            reasons.append("low_liveness_score")
        return LivenessResult(liveness=overall, is_synthetic=is_synthetic,
                              checks=checks, reasons=reasons)


# --------------------------------------------------------------------------- #
# Synthetic generators for the self-test                                      #
# --------------------------------------------------------------------------- #
def _human_mouse(seed: int = 1):
    rng = np.random.default_rng(seed)
    n = 45
    t = np.linspace(0, 1, n)
    A, B = (100.0, 100.0), (500.0, 400.0)
    x = A[0] + (B[0] - A[0]) * t
    y = A[1] + (B[1] - A[1]) * t
    dx, dy = B[0] - A[0], B[1] - A[1]
    L = math.hypot(dx, dy)
    px, py = -dy / L, dx / L
    bow = 70.0 * np.sin(np.pi * t)                       # natural curved arc
    x = x + bow * px + rng.normal(0, 3.0, n)             # + micro-jitter
    y = y + bow * py + rng.normal(0, 3.0, n)
    gaps = 0.012 + 0.012 * np.abs(rng.normal(0, 1, n - 1))  # variable, bell-ish
    ts = np.concatenate([[0.0], np.cumsum(gaps)])
    return x, y, ts


def _bot_mouse():
    n = 45
    t = np.linspace(0, 1, n)
    A, B = (100.0, 100.0), (500.0, 400.0)
    x = A[0] + (B[0] - A[0]) * t                         # perfectly straight
    y = A[1] + (B[1] - A[1]) * t
    ts = np.linspace(0, 0.45, n)                         # constant velocity, uniform dt
    return x, y, ts


def _human_keys(seed: int = 2):
    rng = np.random.default_rng(seed)
    iki = np.clip(rng.lognormal(mean=math.log(0.15), sigma=0.45, size=30), 0.04, None)
    return np.cumsum(iki)


def _bot_keys_constant():
    return np.cumsum(np.full(30, 0.12))                  # zero variance, plausible rate


def _bot_keys_superhuman():
    return np.cumsum(np.full(30, 0.02))                  # 50 Hz -> impossible


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
# --------------------------------------------------------------------------- #
def _selftest() -> None:
    passed = failed = 0

    def check(label: str, cond: bool) -> None:
        nonlocal passed, failed
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        passed += cond
        failed += (not cond)

    print("\n" + "=" * 70)
    print(" NeuroLock M11 - Behavioral Liveness Defense  (self-test)")
    print("=" * 70 + "\n")

    det = LivenessDetector()

    # mouse: human vs bot
    hm = det.check_mouse_trajectory(*_human_mouse())
    bm = det.check_mouse_trajectory(*_bot_mouse())
    print(f"     human mouse:  straightness={hm['straightness']:.3f}, "
          f"jitter={hm['jitter_px']:.2f}px, vel_cov={hm['velocity_cov']:.2f} -> score {hm['score']:.3f}")
    print(f"     bot   mouse:  straightness={bm['straightness']:.3f}, "
          f"jitter={bm['jitter_px']:.2f}px, vel_cov={bm['velocity_cov']:.2f} -> score {bm['score']:.3f}")
    check("human mouse scores live", hm["score"] > 0.5)
    check("bot mouse scores synthetic", bm["score"] < 0.3 and bm["bot_signature"])

    # keystrokes
    hk = det.check_keystrokes(_human_keys())
    bk = det.check_keystrokes(_bot_keys_constant())
    sk = det.check_keystrokes(_bot_keys_superhuman())
    print(f"\n     human keys:       rate={hk['rate_hz']:.1f}Hz, iki_cov={hk['iki_cov']:.2f} -> {hk['score']:.3f}")
    print(f"     bot keys (const): rate={bk['rate_hz']:.1f}Hz, iki_cov={bk['iki_cov']:.2f} -> {bk['score']:.3f}")
    print(f"     injection keys:   rate={sk['rate_hz']:.1f}Hz (superhuman={sk['superhuman']})")
    check("human keystrokes score live", hk["score"] > 0.5)
    check("constant-interval bot flagged (zero variance)", bk["regularity"] < 0.2)
    check("superhuman rate detected", sk["superhuman"] is True)

    # combined analyze()
    human = det.analyze(mouse_trajectories=[_human_mouse(3)], keystroke_press_ts=_human_keys(4))
    bot = det.analyze(mouse_trajectories=[_bot_mouse()], keystroke_press_ts=_bot_keys_constant())
    inj = det.analyze(keystroke_press_ts=_bot_keys_superhuman())
    print(f"\n     human session:  liveness={human.liveness:.3f}, synthetic={human.is_synthetic}")
    print(f"     bot session:    liveness={bot.liveness:.3f}, synthetic={bot.is_synthetic}, reasons={bot.reasons}")
    print(f"     injection:      liveness={inj.liveness:.3f}, synthetic={inj.is_synthetic}, reasons={inj.reasons}")
    check("human session judged live", human.is_synthetic is False and human.liveness > 0.5)
    check("bot session judged synthetic", bot.is_synthetic is True)
    check("injection judged synthetic (hard fail)", inj.is_synthetic is True and inj.liveness <= 0.1)
    check("normality alias mirrors liveness", abs(human.normality - human.liveness) < 1e-9)

    # M02 feature-window path
    fw_bot = det.check_feature_window({"mouse_linearity": 0.99, "ks_flight_cv": 0.01})
    fw_human = det.check_feature_window({"mouse_linearity": 0.78, "ks_flight_cv": 0.45})
    check("feature-window: near-perfect linearity flagged", fw_bot.is_synthetic is True)
    check("feature-window: natural values pass", fw_human.is_synthetic is False)

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    if not _HAS_NUMPY:
        print("Install numpy to run the liveness detector: pip install numpy")
    else:
        _selftest()
