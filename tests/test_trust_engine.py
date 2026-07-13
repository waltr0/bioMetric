"""Deterministic pytest coverage for M07 TrustEngine (was trust_engine._selftest).

The OS lock is always mocked, so the host machine never locks.
"""
from __future__ import annotations

from trust_engine import TrustEngine


def _engine():
    locks = {"count": 0}
    eng = TrustEngine(lock_handler=lambda: None,
                      on_lock=lambda t: locks.__setitem__("count", locks["count"] + 1))
    return eng, locks


def test_inactivity_eventually_locks():
    eng, locks = _engine()
    eng.reset(now=0.0)
    for t in range(1, 60):
        eng.tick(now=float(t))
        if eng.status == "LOCKED":
            break
    assert eng.status == "LOCKED"
    assert locks["count"] == 1  # lock fires exactly once


def test_impostor_locks_quickly():
    eng, _ = _engine()
    eng.reset(now=0.0)
    windows = 0
    for t in range(1, 30):
        eng.submit_score(0.1, now=float(t))
        windows += 1
        if eng.status == "LOCKED":
            break
    assert eng.status == "LOCKED" and windows <= 8


def test_legitimate_use_stays_safe():
    eng, locks = _engine()
    eng.reset(now=0.0)
    for t in range(1, 60):
        eng.submit_score(0.9, now=float(t))
    assert eng.status == "SAFE" and locks["count"] == 0


def test_aura_bonus_prevents_false_lock():
    eng_aura, _ = _engine()
    eng_aura.set_known_devices(wifi_hashes=["home_net"])
    eng_aura.update_context(current_ssid_hash="home_net")
    eng_aura.reset(now=0.0)
    eng_plain, _ = _engine()
    eng_plain.reset(now=0.0)
    for t in range(1, 25):
        eng_aura.tick(now=float(t))
        eng_plain.tick(now=float(t))
    assert eng_aura.status != "LOCKED"
    assert eng_plain.status == "LOCKED"


def test_enforcement_off_never_locks():
    eng, locks = _engine()
    eng.set_enforcement(False)
    eng.reset(now=0.0)
    for t in range(1, 30):
        eng.submit_score(0.05, now=float(t))
    assert locks["count"] == 0 and eng.status != "LOCKED"
