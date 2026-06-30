"""
NeuroLock - Module M07: Trust Engine / DPTM (trust_engine.py)
=============================================================

Turns the per-window `normality` produced by M05 (baseline) or M06 (STDAT) into a
single, continuously-evaluated trust score, and locks the workstation when that
score falls through the floor. Implements the Dynamic Probability Trust Model:

        T(t) = T_inst * e^(-lambda * dt) + alpha(C_Aura)

realised as a state machine with four behaviours:

    decay         base trust erodes over time (e^(-lambda*dt)); inactivity ->
                  trust slides toward the lock threshold on its own.
    reinforcement each biometric window shifts base trust by
                  reinforce_on_match * (2*score - 1): a good match pushes UP, an
                  anomalous window pushes DOWN (so impostors lock out quickly).
    dynamic lambda the decay rate is multiplied up in high-risk apps, demanding
                  more frequent reverification in sensitive contexts.
    aura bonus    known Wi-Fi / Bluetooth (Layer E) add alpha on top, preventing
                  nuisance locks when the legitimate environment is present.

Model-agnostic
--------------
    `submit()` accepts any object exposing `.normality` (BaselineScore from M05 or
    STDATScore from M06), so the detection layer is swappable without touching the
    trust logic.

Safety / testability
--------------------
    The OS lock is a pluggable callback (`lock_handler`). The default locks the
    workstation per-platform; tests inject a no-op. A separate `on_lock(trust)`
    notification fires for observers. An `enforcement` switch (default on) lets
    M08 keep the lock disabled during early enrollment while still recording trust.

Threading
---------
    `start()` runs a background thread that ticks every `poll_interval_s` to apply
    decay and re-evaluate even when no biometric windows are arriving (the
    walked-away case). `submit_score()` / `update_context()` are thread-safe.

Dependencies
------------
    stdlib only (math, time, threading). numpy optional.

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import math
import time
import platform
import subprocess
import threading
import logging
from enum import Enum
from collections import deque
from dataclasses import dataclass, field
from typing import Optional, Callable, List, Dict, Any, Deque

# --------------------------------------------------------------------------- #
# Sibling modules (graceful standalone fallbacks)                             #
# --------------------------------------------------------------------------- #
try:
    from config import get_config  # type: ignore
except Exception:  # pragma: no cover
    get_config = None  # type: ignore

try:
    from logger import get_logger, audit  # type: ignore
except Exception:  # pragma: no cover
    def get_logger(name: str = "neurolock.trust") -> logging.Logger:
        lg = logging.getLogger(name)
        if not lg.handlers:
            h = logging.StreamHandler()
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            lg.addHandler(h)
            lg.setLevel(logging.INFO)
        return lg

    def audit(event: str, level: int = logging.INFO, **fields: Any) -> None:  # no-op
        pass


# --------------------------------------------------------------------------- #
# Default OS lock handler (overridable / mockable)                            #
# --------------------------------------------------------------------------- #
def default_lock_handler() -> None:
    """Lock the workstation on the current platform. Best-effort off Windows."""
    sysname = platform.system()
    try:
        if sysname == "Windows":
            import ctypes
            ctypes.windll.user32.LockWorkStation()
        elif sysname == "Darwin":
            subprocess.run(
                ["/System/Library/CoreServices/Menu Extras/User.menu/Contents/"
                 "Resources/CGSession", "-suspend"],
                check=False,
            )
        else:  # Linux (systemd)
            subprocess.run(["loginctl", "lock-session"], check=False)
    except Exception:
        logging.getLogger("neurolock.trust").warning("lock handler failed on %s", sysname)


# --------------------------------------------------------------------------- #
# Types                                                                       #
# --------------------------------------------------------------------------- #
class TrustStatus(str, Enum):
    SAFE = "SAFE"
    WARN = "WARN"
    LOCKED = "LOCKED"


@dataclass
class TrustContext:
    """Current situational context fed to the engine."""
    app_category: Optional[str] = None
    current_ssid_hash: Optional[str] = None
    current_bt_hashes: List[str] = field(default_factory=list)


@dataclass
class TrustState:
    trust: float
    base: float
    aura: float
    status: str
    lambda_eff: float
    high_risk: bool
    ts: float


# --------------------------------------------------------------------------- #
# Trust engine                                                                #
# --------------------------------------------------------------------------- #
class TrustEngine:
    """Dynamic Probability Trust Model with a background decay loop."""

    def __init__(self, config: Optional[Any] = None,
                 lock_handler: Optional[Callable[[], None]] = None,
                 on_lock: Optional[Callable[[float], None]] = None,
                 on_warn: Optional[Callable[[float], None]] = None,
                 on_change: Optional[Callable[[str, str, float], None]] = None,
                 history_size: int = 10000,
                 logger: Optional[logging.Logger] = None) -> None:
        self._log = logger or get_logger("neurolock.trust")
        # config: accept a master cfg, a TrustConfig section, or None
        if config is None and get_config is not None:
            try:
                config = get_config()
            except Exception:
                config = None
        self._cfg = getattr(config, "trust", config)
        if self._cfg is None:
            self._cfg = _FallbackTrustConfig()

        self._lock_handler = lock_handler or default_lock_handler
        self._on_lock = on_lock
        self._on_warn = on_warn
        self._on_change = on_change

        self._state_lock = threading.RLock()
        self._base = float(self._cfg.initial_trust)
        self._aura = 0.0
        self._trust = self._base
        self._status = TrustStatus.SAFE
        self._locked_latch = False
        self._enforcement = True
        self._last_update = time.monotonic()

        self._ctx = TrustContext()
        self._known_wifi: set = set()
        self._known_bt: set = set()

        self.history: Deque[Dict[str, Any]] = deque(maxlen=history_size)

        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    # -- configuration --------------------------------------------------------
    def set_known_devices(self, wifi_hashes: Optional[List[str]] = None,
                          bt_hashes: Optional[List[str]] = None) -> None:
        """Register the user's known Wi-Fi / Bluetooth hashes (from enrollment)."""
        with self._state_lock:
            if wifi_hashes is not None:
                self._known_wifi = set(wifi_hashes)
            if bt_hashes is not None:
                self._known_bt = set(bt_hashes)

    def set_enforcement(self, enabled: bool) -> None:
        """Enable/disable actual locking (M08 disables it during early enrollment)."""
        with self._state_lock:
            self._enforcement = bool(enabled)
        self._log.info("trust enforcement %s", "ENABLED" if enabled else "DISABLED")

    def update_context(self, app_category: Optional[str] = None,
                       current_ssid_hash: Optional[str] = ...,
                       current_bt_hashes: Optional[List[str]] = None) -> None:
        with self._state_lock:
            if app_category is not None:
                self._ctx.app_category = app_category
            if current_ssid_hash is not ...:
                self._ctx.current_ssid_hash = current_ssid_hash
            if current_bt_hashes is not None:
                self._ctx.current_bt_hashes = list(current_bt_hashes)

    # -- core update ----------------------------------------------------------
    def _clamp(self, v: float) -> float:
        return max(self._cfg.trust_min, min(self._cfg.trust_max, v))

    def _is_high_risk(self) -> bool:
        cat = self._ctx.app_category
        return cat is not None and cat in set(self._cfg.high_risk_app_categories)

    def _compute_aura(self) -> float:
        a = 0.0
        if self._ctx.current_ssid_hash and self._ctx.current_ssid_hash in self._known_wifi:
            a += self._cfg.alpha_wifi
        known_bt = sum(1 for h in self._ctx.current_bt_hashes if h in self._known_bt)
        a += min(known_bt, 3) * self._cfg.alpha_bluetooth
        return min(a, self._cfg.alpha_max)

    def _tier(self, trust: float) -> str:
        if trust < self._cfg.lock_threshold:
            return "CRITICAL"
        if trust < self._cfg.warn_threshold:
            return "WARN"
        return "SAFE"

    def _update(self, now: float, score: Optional[float]) -> float:
        with self._state_lock:
            dt = max(0.0, now - self._last_update)
            high_risk = self._is_high_risk()
            lam = self._cfg.lambda_base * (self._cfg.lambda_highrisk_multiplier
                                           if high_risk else 1.0)
            # 1. time decay
            self._base *= math.exp(-lam * dt)
            # 2. biometric reinforcement (up for a match, down for an anomaly)
            if score is not None:
                self._base = self._clamp(self._base + self._cfg.reinforce_on_match
                                         * (2.0 * float(score) - 1.0))
            self._base = self._clamp(self._base)
            # 3. aura bonus
            self._aura = self._compute_aura()
            trust = self._clamp(self._base + self._aura)
            self._trust = trust
            self._last_update = now

            # 4. status + transitions
            tier = self._tier(trust)
            do_lock = False
            if self._locked_latch:
                new_status = TrustStatus.LOCKED
            elif tier == "CRITICAL":
                if self._enforcement:
                    new_status = TrustStatus.LOCKED
                    self._locked_latch = True
                    do_lock = True
                else:
                    new_status = TrustStatus.WARN  # would-lock, but enforcement off
            else:
                new_status = TrustStatus.SAFE if tier == "SAFE" else TrustStatus.WARN

            old_status = self._status
            self._status = new_status
            self._record(now, score, lam, high_risk)

            if new_status != old_status:
                if do_lock:
                    self._trigger_lock(trust)
                elif new_status == TrustStatus.WARN and self._on_warn:
                    try:
                        self._on_warn(trust)
                    except Exception:
                        pass
                    audit("trust_warn", trust=round(trust, 3))
                if self._on_change:
                    try:
                        self._on_change(old_status.value, new_status.value, trust)
                    except Exception:
                        pass
            return trust

    def _trigger_lock(self, trust: float) -> None:
        self._log.warning("LOCKING workstation (trust=%.3f)", trust)
        audit("workstation_locked", trust=round(trust, 3),
              high_risk=self._is_high_risk())
        try:
            self._lock_handler()
        except Exception as exc:  # pragma: no cover
            self._log.error("lock handler raised: %s", exc)
        if self._on_lock:
            try:
                self._on_lock(trust)
            except Exception:
                pass

    def _record(self, now: float, score: Optional[float],
                lam: float, high_risk: bool) -> None:
        self.history.append({
            "ts": time.time(), "mono": now, "trust": round(self._trust, 4),
            "base": round(self._base, 4), "aura": round(self._aura, 4),
            "status": self._status.value, "score": (None if score is None else round(float(score), 4)),
            "lambda_eff": round(lam, 4), "high_risk": high_risk,
        })

    # -- public inputs --------------------------------------------------------
    def submit_score(self, score: float, now: Optional[float] = None) -> float:
        """Push a biometric normality reading and re-evaluate trust."""
        return self._update(now if now is not None else time.monotonic(), float(score))

    def submit(self, score_obj: Any, now: Optional[float] = None) -> float:
        """Accept a BaselineScore (M05) or STDATScore (M06) via its `.normality`."""
        s = getattr(score_obj, "normality", None)
        if s is None:
            s = float(score_obj)
        return self.submit_score(float(s), now=now)

    def tick(self, now: Optional[float] = None) -> float:
        """Apply decay + re-evaluate with no new biometric reading."""
        return self._update(now if now is not None else time.monotonic(), None)

    def reset(self, now: Optional[float] = None) -> None:
        """Restore full trust after a successful re-authentication / session resume."""
        with self._state_lock:
            self._base = float(self._cfg.initial_trust)
            self._aura = self._compute_aura()
            self._trust = self._clamp(self._base + self._aura)
            self._locked_latch = False
            old = self._status
            self._status = TrustStatus.SAFE
            self._last_update = now if now is not None else time.monotonic()
            self._record(self._last_update, None, self._cfg.lambda_base, self._is_high_risk())
        self._log.info("trust reset to %.3f", self._trust)
        if self._on_change and old != TrustStatus.SAFE:
            try:
                self._on_change(old.value, TrustStatus.SAFE.value, self._trust)
            except Exception:
                pass

    # -- background loop ------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="neurolock-trust", daemon=True)
        self._thread.start()
        self._log.info("trust engine started (poll=%.1fs, lock<%.2f, warn<%.2f)",
                       self._cfg.poll_interval_s, self._cfg.lock_threshold,
                       self._cfg.warn_threshold)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # pragma: no cover
                self._log.error("trust tick error: %s", exc)
            self._stop.wait(self._cfg.poll_interval_s)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    # -- accessors ------------------------------------------------------------
    @property
    def trust(self) -> float:
        with self._state_lock:
            return self._trust

    @property
    def status(self) -> str:
        with self._state_lock:
            return self._status.value

    def get_state(self) -> TrustState:
        with self._state_lock:
            return TrustState(
                trust=self._trust, base=self._base, aura=self._aura,
                status=self._status.value,
                lambda_eff=self._cfg.lambda_base * (self._cfg.lambda_highrisk_multiplier
                                                    if self._is_high_risk() else 1.0),
                high_risk=self._is_high_risk(), ts=time.time(),
            )

    def __enter__(self) -> "TrustEngine":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


# --------------------------------------------------------------------------- #
# Fallback config (only if M04 is unavailable)                                 #
# --------------------------------------------------------------------------- #
@dataclass
class _FallbackTrustConfig:
    initial_trust: float = 1.0
    trust_min: float = 0.0
    trust_max: float = 1.0
    lock_threshold: float = 0.35
    warn_threshold: float = 0.55
    lambda_base: float = 0.05
    lambda_highrisk_multiplier: float = 3.0
    alpha_wifi: float = 0.10
    alpha_bluetooth: float = 0.08
    alpha_max: float = 0.20
    reinforce_on_match: float = 0.15
    poll_interval_s: float = 1.0
    high_risk_app_categories: List[str] = field(default_factory=lambda: ["terminal", "office"])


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
    print(" NeuroLock M07 - Trust Engine / DPTM  (self-test)")
    print(" (OS lock is mocked; this machine will NOT lock)")
    print("=" * 70 + "\n")

    def make_engine():
        locks = {"count": 0, "trust": None}
        eng = TrustEngine(
            lock_handler=lambda: None,                      # NO real lock
            on_lock=lambda t: locks.__setitem__("count", locks["count"] + 1) or
                              locks.__setitem__("trust", t),
        )
        return eng, locks

    # A. inactivity decays to a lock
    eng, locks = make_engine()
    eng.reset(now=0.0)
    locked_at = None
    for t in range(1, 40):
        eng.tick(now=float(t))
        if eng.status == "LOCKED":
            locked_at = t
            break
    print(f"     inactivity lock at t={locked_at}s, trust={eng.trust:.3f}")
    check("inactivity eventually locks", eng.status == "LOCKED" and locks["count"] == 1)
    check("lock fires exactly once", locks["count"] == 1)

    # B. impostor (low scores) locks fast -> time-to-detect
    eng, locks = make_engine()
    eng.reset(now=0.0)
    windows = 0
    for t in range(1, 30):
        eng.submit_score(0.1, now=float(t))   # anomalous windows
        windows += 1
        if eng.status == "LOCKED":
            break
    print(f"     impostor detected after {windows} windows (trust={eng.trust:.3f})")
    check("impostor locks within a few windows", eng.status == "LOCKED" and windows <= 8)

    # C. legitimate activity (high scores) stays safe despite decay
    eng, locks = make_engine()
    eng.reset(now=0.0)
    for t in range(1, 60):
        eng.submit_score(0.9, now=float(t))
    check("continuous legitimate use stays SAFE",
          eng.status == "SAFE" and locks["count"] == 0)

    # D. aura bonus prevents a false lock that would otherwise happen
    eng_aura, _ = make_engine()
    eng_aura.set_known_devices(wifi_hashes=["home_net"])
    eng_aura.update_context(current_ssid_hash="home_net")
    eng_aura.reset(now=0.0)
    eng_plain, _ = make_engine()
    eng_plain.reset(now=0.0)
    # decay both to a point where base ~ 0.30 (below lock 0.35)
    for t in range(1, 25):
        eng_aura.tick(now=float(t))
        eng_plain.tick(now=float(t))
    print(f"     with aura: trust={eng_aura.trust:.3f} ({eng_aura.status}) | "
          f"without: trust={eng_plain.trust:.3f} ({eng_plain.status})")
    check("aura bonus keeps the at-home user unlocked while plain locks",
          eng_aura.status != "LOCKED" and eng_plain.status == "LOCKED")

    # E. high-risk app decays faster than a normal app over the same interval
    eng_hr, _ = make_engine()
    eng_hr.update_context(app_category="terminal")   # high-risk
    eng_hr.reset(now=0.0)
    eng_nr, _ = make_engine()
    eng_nr.update_context(app_category="browser")     # normal
    eng_nr.reset(now=0.0)
    eng_hr.tick(now=10.0)
    eng_nr.tick(now=10.0)
    print(f"     after 10s: high-risk trust={eng_hr.trust:.3f}, normal trust={eng_nr.trust:.3f}")
    check("high-risk context decays faster", eng_hr.trust < eng_nr.trust)

    # F. enforcement off: never locks, but still records trust
    eng, locks = make_engine()
    eng.set_enforcement(False)
    eng.reset(now=0.0)
    for t in range(1, 30):
        eng.submit_score(0.05, now=float(t))
    check("enforcement off never locks", locks["count"] == 0 and eng.status != "LOCKED")
    check("enforcement off still tracks trust", eng.trust <= eng._cfg.lock_threshold)

    # G. reset restores trust after a lock
    eng, locks = make_engine()
    eng.reset(now=0.0)
    for t in range(1, 30):
        eng.submit_score(0.1, now=float(t))
        if eng.status == "LOCKED":
            break
    eng.reset(now=100.0)
    check("reset restores SAFE after a lock",
          eng.status == "SAFE" and eng.trust > eng._cfg.warn_threshold)

    # H. model-agnostic submit() via .normality
    eng, locks = make_engine()
    eng.reset(now=0.0)

    class _MockScore:
        normality = 0.9
    eng.submit(_MockScore(), now=1.0)
    check("submit() accepts an object with .normality", eng.trust > 0.5)

    # history captured for the paper's trust-over-time plots
    check("history recorded for analysis", len(eng.history) > 0
          and "trust" in eng.history[-1])

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    _selftest()
