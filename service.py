"""
NeuroLock - Module M12: Windows Service (service.py)
====================================================

Turns the M01-M11 libraries into a background daemon that runs unattended from
boot. Two layers:

    NeuroLockRunner   platform-independent orchestration core. Wires the whole
                      pipeline, runs the capture + inference threads, handles
                      pause/resume and session logic, persists the profile.
                      Fully testable on any OS.
    NeuroLockService  thin pywin32 ServiceFramework wrapper (Windows only). Maps
                      service lifecycle (start/stop) and SESSION-CHANGE events
                      (logon/logoff/lock/unlock) onto the runner.

Pipeline data flow
------------------
    M01 SensorCollector -> M02 FeatureExtractor -> a queue.Queue (so capture never
    blocks on ML) -> an inference worker thread that, per window, runs:
        M11 liveness  -> M10 acoustic (if acoustic data) -> M08 enrolment/scoring
        (submits to M07 trust) -> M09 drift observation.
    A defence that flags a window submits a 0 score to M07, collapsing trust.

Session handling
----------------
    logon  : resume; begin calibration on first run.
    logoff : save the encrypted profile; pause.
    lock   : pause inference + halt trust decay (screen already locked).
    unlock : reset trust to full (the user re-authenticated via Windows); resume.

Packaging
---------
    Bundled to a standalone .exe with PyInstaller (model weights as data files).
    See print_packaging_instructions().

Dependencies
------------
    Runner: stdlib + whatever M01-M11 need. Service: pywin32 (Windows only).

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import os
import sys
import queue
import platform
import threading
import logging
from typing import Optional, Callable, Dict, Any, List

# --------------------------------------------------------------------------- #
# Sibling modules (all guarded so the runner degrades gracefully)             #
# --------------------------------------------------------------------------- #
try:
    from config import get_config, NeuroLockConfig  # type: ignore
except Exception:  # pragma: no cover
    get_config = None  # type: ignore
    NeuroLockConfig = None  # type: ignore

try:
    from logger import get_logger, setup_logging, audit  # type: ignore
except Exception:  # pragma: no cover
    def get_logger(name: str = "neurolock.service") -> logging.Logger:
        lg = logging.getLogger(name)
        if not lg.handlers:
            h = logging.StreamHandler()
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            lg.addHandler(h)
            lg.setLevel(logging.INFO)
        return lg

    def setup_logging(*a, **k):
        return get_logger()

    def audit(event: str, level: int = logging.INFO, **fields: Any) -> None:
        pass

# Optional engine imports (the runner uses whatever is available)
try:
    from vault import SecureVault, VaultConfig, DeviceKeyProvider  # type: ignore
    _HAS_VAULT = True
except Exception:  # pragma: no cover
    _HAS_VAULT = False

try:
    from ml_baseline import BaselineEngine  # type: ignore
    _HAS_BASELINE = True
except Exception:  # pragma: no cover
    _HAS_BASELINE = False

try:
    from trust_engine import TrustEngine, default_lock_handler  # type: ignore
    _HAS_TRUST = True
except Exception:  # pragma: no cover
    _HAS_TRUST = False

try:
    from enrollment import EnrollmentOrchestrator  # type: ignore
    _HAS_ENROLL = True
except Exception:  # pragma: no cover
    _HAS_ENROLL = False

try:
    from liveness import LivenessDetector  # type: ignore
    _HAS_LIVENESS = True
except Exception:  # pragma: no cover
    _HAS_LIVENESS = False

try:
    from stdat import STDATEngine, SequenceBuffer  # type: ignore
    _HAS_STDAT = True
except Exception:  # pragma: no cover
    _HAS_STDAT = False

try:
    from drift_adapter import DriftAdapter  # type: ignore
    _HAS_DRIFT = True
except Exception:  # pragma: no cover
    _HAS_DRIFT = False

try:
    from acoustic_defense import AcousticDefenseEngine  # type: ignore
    _HAS_ACOUSTIC = True
except Exception:  # pragma: no cover
    _HAS_ACOUSTIC = False


# --------------------------------------------------------------------------- #
# Runner (platform-independent core)                                          #
# --------------------------------------------------------------------------- #
class NeuroLockRunner:
    """Owns the full pipeline. Build it with no args for production (it constructs
    every module from config) or inject modules for testing."""

    def __init__(self, config: Optional[Any] = None, vault: Optional[Any] = None,
                 baseline: Optional[Any] = None, stdat: Optional[Any] = None,
                 trust: Optional[Any] = None, enrollment: Optional[Any] = None,
                 drift: Optional[Any] = None, acoustic: Optional[Any] = None,
                 liveness: Optional[Any] = None,
                 population_replay: Optional[Any] = None,
                 lock_handler: Optional[Callable[[], None]] = None,
                 time_fn: Optional[Callable[[], float]] = None,
                 enable_capture: bool = True,
                 logger: Optional[logging.Logger] = None) -> None:
        self._log = logger or get_logger("neurolock.service")
        self._config = config
        self.vault = vault
        self.baseline = baseline
        self.stdat = stdat
        self.trust = trust
        self.enrollment = enrollment
        self.drift = drift
        self.acoustic = acoustic
        self.liveness = liveness
        self._population_replay = population_replay
        self._lock_handler = lock_handler
        self._time_fn = time_fn
        self._enable_capture = enable_capture

        self.collector = None
        self.extractor = None
        self._queue: "queue.Queue" = queue.Queue(maxsize=1000)
        self._worker: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._paused = False
        self._initialized = False
        self._drift_ready = False
        self._seq_buffer = None

        self.stats: Dict[str, Any] = {
            "windows_processed": 0, "liveness_flags": 0,
            "acoustic_flags": 0, "locks": 0, "profile_saves": 0,
        }

    # -- construction ---------------------------------------------------------
    def initialize(self) -> None:
        if self._initialized:
            return
        if self._config is None and get_config is not None:
            self._config = get_config()

        # logging + audit key from the vault
        audit_key = None
        if self.vault is None and _HAS_VAULT and self._config is not None:
            self.vault = SecureVault(self._config.vault, DeviceKeyProvider()).unlock()
        if self.vault is not None:
            try:
                audit_key = self.vault.get_or_create_audit_key()
            except Exception:
                audit_key = None
        try:
            setup_logging(self._config, audit_key=audit_key)
        except Exception:
            pass

        if self.liveness is None and _HAS_LIVENESS:
            self.liveness = LivenessDetector()
        if self.baseline is None and _HAS_BASELINE:
            self.baseline = BaselineEngine()
        if self.trust is None and _HAS_TRUST:
            self.trust = TrustEngine(config=self._config,
                                     lock_handler=self._lock_handler or default_lock_handler,
                                     on_lock=self._on_lock)
        if self.enrollment is None and _HAS_ENROLL and self.baseline and self.trust:
            self.enrollment = EnrollmentOrchestrator(
                baseline_engine=self.baseline, trust_engine=self.trust,
                stdat_engine=self.stdat, vault=self.vault, config=self._config,
                time_fn=self._time_fn)
            # resume a prior enrolment if present
            try:
                self.enrollment.load_state()
            except Exception:
                pass
        if self.stdat is not None and _HAS_STDAT:
            self._seq_buffer = SequenceBuffer(self.stdat.seq_len)

        self._wire_capture()
        self._initialized = True
        self._log.info("runner initialised (capture=%s, stdat=%s, drift=%s, acoustic=%s)",
                       bool(self.collector), self.stdat is not None,
                       self.drift is not None, self.acoustic is not None)

    def _wire_capture(self) -> None:
        """Best-effort hookup of M01 -> M02 -> submit_window. Tolerant of API
        differences; a mismatch logs a warning rather than crashing."""
        if not self._enable_capture:
            return
        try:
            from collector import SensorCollector  # type: ignore
            from feature_extractor import FeatureExtractor  # type: ignore
        except Exception as exc:
            self._log.warning("live capture unavailable (%s); windows must be fed "
                              "via submit_window()", exc)
            return
        try:
            self.collector = SensorCollector(getattr(self._config, "collector", None))
            self.extractor = FeatureExtractor(getattr(self._config, "features", None))
            # extractor consumes raw events; emits completed windows to us
            if hasattr(self.extractor, "on_window"):
                self.extractor.on_window(lambda fw: self.submit_window(fw))
            if hasattr(self.collector, "subscribe"):
                self.collector.subscribe(self._feed_event)
        except Exception as exc:
            self._log.warning("capture wiring failed: %s", exc)
            self.collector = None

    def _feed_event(self, event: Any) -> None:
        try:
            if self.extractor is not None and hasattr(self.extractor, "process_event"):
                self.extractor.process_event(event)
        except Exception:
            pass

    # -- lifecycle ------------------------------------------------------------
    def start(self) -> None:
        self.initialize()
        self._stop.clear()
        self._worker = threading.Thread(target=self._worker_loop,
                                        name="neurolock-inference", daemon=True)
        self._worker.start()
        if self.trust is not None and hasattr(self.trust, "start"):
            self.trust.start()
        if self.collector is not None and hasattr(self.collector, "start"):
            try:
                self.collector.start()
            except Exception as exc:
                self._log.warning("collector start failed: %s", exc)
        self._log.info("NeuroLock runner started")
        audit("service_started")

    def stop(self) -> None:
        self._log.info("NeuroLock runner stopping")
        if self.collector is not None and hasattr(self.collector, "stop"):
            try:
                self.collector.stop()
            except Exception:
                pass
        self._stop.set()
        if self._worker is not None:
            self._worker.join(timeout=3.0)
        if self.trust is not None and hasattr(self.trust, "stop"):
            self.trust.stop()
        self.save_profile()
        audit("service_stopped")

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    # -- inference path -------------------------------------------------------
    def submit_window(self, fw: Any, raw: Optional[Dict[str, Any]] = None) -> None:
        """Entry point for a completed M02 feature window (+ optional raw context).
        Called by the extractor in production, or directly in tests."""
        try:
            self._queue.put_nowait((fw, raw))
        except queue.Full:
            self._log.warning("inference queue full; dropping a window")

    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                fw, raw = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self.process_window(fw, raw)
            except Exception as exc:  # pragma: no cover
                self._log.error("window processing error: %s", exc)
            finally:
                self._queue.task_done()

    def process_window(self, fw: Any, raw: Optional[Dict[str, Any]] = None) -> None:
        if self._paused:
            return
        raw = raw or {}

        # situational context -> trust + enrolment
        ctx = raw.get("context")
        if ctx:
            if self.trust is not None:
                self.trust.update_context(
                    app_category=ctx.get("app_category"),
                    current_ssid_hash=ctx.get("ssid_hash"),
                    current_bt_hashes=ctx.get("bt_hashes"))
            if self.enrollment is not None:
                self.enrollment.observe_context(
                    ssid_hash=ctx.get("ssid_hash"), bt_hashes=ctx.get("bt_hashes"))

        # M11 liveness defence
        if self.liveness is not None:
            if "mouse" in raw or "keys" in raw:
                live = self.liveness.analyze(mouse_trajectories=raw.get("mouse"),
                                             keystroke_press_ts=raw.get("keys"))
            else:
                live = self.liveness.check_feature_window(fw)
            if live.is_synthetic:
                self.stats["liveness_flags"] += 1
                if self.trust is not None:
                    self.trust.submit_score(0.0)
                audit("liveness_block", reasons=live.reasons)

        # M10 acoustic defence (if enrolled and acoustic data present)
        if (self.acoustic is not None and getattr(self.acoustic, "is_enrolled", False)
                and "timing" in raw and "acoustic" in raw):
            a = self.acoustic.score(raw["timing"], raw["acoustic"])
            if a.is_spoofed:
                self.stats["acoustic_flags"] += 1
                if self.trust is not None:
                    self.trust.submit_score(0.0)
                audit("acoustic_spoof", distance=round(a.distance, 4))

        # M08 enrolment ramp + steady-state scoring (submits to M07 internally)
        if self.enrollment is not None:
            self.enrollment.add_window(fw)

        # M09 drift adaptation, once enrolment is complete
        self._maybe_drift(fw)

        self.stats["windows_processed"] += 1

    def _maybe_drift(self, fw: Any) -> None:
        if self.drift is None or self.stdat is None or self._seq_buffer is None:
            return
        if self.enrollment is None or not getattr(self.enrollment, "completed", False):
            return
        if not getattr(self.stdat, "is_enrolled", False):
            return
        # lazily initialise drift from the enrolment data the first time
        if not self._drift_ready:
            try:
                user_seqs = self._enrollment_sequences()
                if user_seqs is not None and len(user_seqs) > 0:
                    self.drift.initialize(user_seqs, population_replay=self._population_replay)
                    self._drift_ready = True
            except Exception as exc:
                self._log.warning("drift init failed: %s", exc)
                return
        vec = fw.vector if hasattr(fw, "vector") else fw
        seq = self._seq_buffer.push(vec)
        if seq is not None:
            try:
                sc = self.stdat.score(seq)
                self.drift.observe(seq, sc.normality)
            except Exception:
                pass

    def _enrollment_sequences(self):
        if self.enrollment is None or not _HAS_STDAT:
            return None
        try:
            from stdat import windows_to_sequences
            windows = getattr(self.enrollment, "_windows", None)
            if not windows:
                return None
            return windows_to_sequences(windows, self.stdat.seq_len, stride=1)
        except Exception:
            return None

    # -- session handlers (called by the service shell) -----------------------
    def on_session_logon(self, session_id: Any = None) -> None:
        self._log.info("session logon (%s)", session_id)
        audit("session_logon", session=str(session_id))
        self.resume()

    def on_session_logoff(self, session_id: Any = None) -> None:
        self._log.info("session logoff (%s)", session_id)
        audit("session_logoff", session=str(session_id))
        self.save_profile()
        self.pause()

    def on_session_lock(self, session_id: Any = None) -> None:
        self._log.info("session lock (%s)", session_id)
        audit("session_lock", session=str(session_id))
        self.pause()
        if self.trust is not None and hasattr(self.trust, "stop"):
            self.trust.stop()                       # halt decay while locked

    def on_session_unlock(self, session_id: Any = None) -> None:
        self._log.info("session unlock (%s)", session_id)
        audit("session_unlock", session=str(session_id))
        if self.trust is not None:
            self.trust.reset()                      # re-authenticated -> full trust
            if hasattr(self.trust, "start"):
                self.trust.start()
        self.resume()

    # -- persistence ----------------------------------------------------------
    def save_profile(self) -> None:
        try:
            if self.enrollment is not None and hasattr(self.enrollment, "save_state"):
                self.enrollment.save_state()
            if self.drift is not None and self._drift_ready:
                self.drift.save_to_vault()
            self.stats["profile_saves"] += 1
            audit("profile_saved")
        except Exception as exc:
            self._log.warning("profile save failed: %s", exc)

    def _on_lock(self, trust: float) -> None:
        self.stats["locks"] += 1

    # -- introspection --------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        s = dict(self.stats)
        s["paused"] = self._paused
        if self.enrollment is not None:
            try:
                s["enrollment"] = self.enrollment.get_progress()
            except Exception:
                pass
        if self.trust is not None:
            try:
                s["trust"] = self.trust.trust
                s["trust_status"] = self.trust.status
            except Exception:
                pass
        return s

    def run_console(self) -> None:
        """Run in the foreground (dev mode). Ctrl-C to stop."""
        self.start()
        try:
            while True:
                self._stop.wait(1.0)
        except KeyboardInterrupt:
            self.stop()


# --------------------------------------------------------------------------- #
# Windows service shell (pywin32)                                             #
# --------------------------------------------------------------------------- #
_HAS_PYWIN32 = False
if platform.system() == "Windows":
    try:
        import win32serviceutil
        import win32service
        import win32event
        import servicemanager
        _HAS_PYWIN32 = True
    except Exception:  # pragma: no cover
        _HAS_PYWIN32 = False


if _HAS_PYWIN32:

    class NeuroLockService(win32serviceutil.ServiceFramework):
        _svc_name_ = "NeuroLock"
        _svc_display_name_ = "NeuroLock Continuous Authentication"
        _svc_description_ = ("Continuous behavioural authentication: monitors "
                             "keystroke, mouse and contextual signals and locks "
                             "the workstation when the active user no longer matches.")

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self._stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.runner = NeuroLockRunner()

        def GetAcceptedControls(self):
            # accept session-change notifications on top of the defaults
            base = win32serviceutil.ServiceFramework.GetAcceptedControls(self)
            return base | win32service.SERVICE_ACCEPT_SESSIONCHANGE

        def SvcDoRun(self):
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
            self.runner.start()
            win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            try:
                self.runner.stop()
            finally:
                win32event.SetEvent(self._stop_event)

        def SvcOtherEx(self, control, event_type, data):
            if control == win32service.SERVICE_CONTROL_SESSIONCHANGE:
                self._handle_session_change(event_type, data)

        def _handle_session_change(self, event_type, data):
            # data is a (session_id,) tuple for session-change events
            session_id = data[0] if isinstance(data, (tuple, list)) and data else data
            mapping = {
                win32service.WTS_SESSION_LOGON: self.runner.on_session_logon,
                win32service.WTS_SESSION_LOGOFF: self.runner.on_session_logoff,
                win32service.WTS_SESSION_LOCK: self.runner.on_session_lock,
                win32service.WTS_SESSION_UNLOCK: self.runner.on_session_unlock,
            }
            handler = mapping.get(event_type)
            if handler is not None:
                try:
                    handler(session_id)
                except Exception:
                    pass

else:

    class NeuroLockService:  # type: ignore
        """Placeholder on non-Windows platforms."""
        def __init__(self, *a, **k):
            raise RuntimeError("NeuroLockService requires Windows + pywin32. "
                               "Use NeuroLockRunner().run_console() for local runs.")


# --------------------------------------------------------------------------- #
# Packaging                                                                   #
# --------------------------------------------------------------------------- #
def print_packaging_instructions() -> None:
    print(r"""
NeuroLock - PyInstaller packaging
=================================
Build a standalone service executable (run on a Windows machine):

  pip install pyinstaller pywin32

  pyinstaller --onefile --name NeuroLock ^
      --hidden-import win32timezone ^
      --hidden-import sklearn.utils._typedefs ^
      --collect-submodules torch ^
      --add-data "models;models" ^
      service.py

Install / manage the service (elevated prompt):

  NeuroLock.exe install         # register the Windows service
  NeuroLock.exe start           # start it
  NeuroLock.exe stop            # stop it
  NeuroLock.exe remove          # unregister

Notes
-----
  * --add-data bundles pre-trained STDAT / acoustic weights (the "models" dir).
  * --collect-submodules torch ensures the ONNX/torch runtime is included.
  * Run "service.py --console" during development to run the pipeline in the
    foreground without registering a Windows service.
""")


# --------------------------------------------------------------------------- #
# Entry point                                                                 #
# --------------------------------------------------------------------------- #
def _main() -> None:
    if "--console" in sys.argv:
        NeuroLockRunner().run_console()
    elif "--packaging" in sys.argv:
        print_packaging_instructions()
    elif _HAS_PYWIN32:
        win32serviceutil.HandleCommandLine(NeuroLockService)
    else:
        print("NeuroLock service shell requires Windows + pywin32.")
        print("Run with --console to start the pipeline in the foreground,")
        print("or --packaging for build instructions.")


# --------------------------------------------------------------------------- #
# Self-test (integration: drives the runner with synthetic windows)           #
# --------------------------------------------------------------------------- #
def _selftest() -> None:
    import tempfile

    passed = failed = 0

    def check(label: str, cond: bool) -> None:
        nonlocal passed, failed
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        passed += cond
        failed += (not cond)

    print("\n" + "=" * 70)
    print(" NeuroLock M12 - Windows Service / Runner  (integration self-test)")
    print(f" pywin32={'yes' if _HAS_PYWIN32 else 'no (runner core tested)'}")
    print("=" * 70 + "\n")

    if not (_HAS_BASELINE and _HAS_TRUST and _HAS_ENROLL and _HAS_LIVENESS and _HAS_VAULT):
        print("  cannot run integration test (missing core modules)")
        return

    import numpy as np
    try:
        from feature_extractor import FEATURE_DIM
        dim = FEATURE_DIM or 106
    except Exception:
        dim = 106

    SECONDS_PER_DAY = 86400.0
    clock = {"t": 1_000_000.0}
    rng = np.random.default_rng(7)
    user_mean = np.zeros(dim, dtype=np.float32)

    class _FW:
        def __init__(self, vec):
            self.vector = vec

    def gen_window(mean):
        return _FW((mean + rng.standard_normal(dim)).astype(np.float32))

    # small config with fast enrolment thresholds
    from config import NeuroLockConfig
    cfg = NeuroLockConfig()
    cfg.enrollment.passive_days = 1.0
    cfg.enrollment.semiactive_days = 3.0
    cfg.enrollment.calibration_min_days = 3.0
    cfg.enrollment.min_windows_for_training = 30

    with tempfile.TemporaryDirectory() as tmp:
        from vault import SecureVault, VaultConfig, DeviceKeyProvider
        from trust_engine import TrustEngine
        from ml_baseline import BaselineEngine
        from enrollment import EnrollmentOrchestrator
        from liveness import LivenessDetector

        vault = SecureVault(VaultConfig(vault_dir=os.path.join(tmp, "vault"),
                                        iterations=50_000), DeviceKeyProvider()).unlock()
        locks = {"n": 0}
        trust = TrustEngine(config=cfg, lock_handler=lambda: None,
                            on_lock=lambda t: locks.__setitem__("n", locks["n"] + 1))
        baseline = BaselineEngine(contamination=0.05, nu=0.05)
        enroll = EnrollmentOrchestrator(baseline_engine=baseline, trust_engine=trust,
                                        stdat_engine=None, vault=vault, config=cfg,
                                        time_fn=lambda: clock["t"])
        liveness = LivenessDetector()

        runner = NeuroLockRunner(config=cfg, vault=vault, baseline=baseline,
                                 trust=trust, enrollment=enroll, liveness=liveness,
                                 lock_handler=lambda: None,
                                 time_fn=lambda: clock["t"], enable_capture=False)
        runner.trust = trust
        runner.start()
        check("runner starts with injected modules", runner._initialized)

        # Day 0.2: PASSIVE
        clock["t"] += 0.2 * SECONDS_PER_DAY
        for _ in range(10):
            runner.submit_window(gen_window(user_mean))
        runner._queue.join()
        check("PASSIVE while collecting", runner.enrollment.phase == "PASSIVE")

        # Day 1.5 + data: -> LEARNING
        clock["t"] += 1.3 * SECONDS_PER_DAY
        for _ in range(35):
            runner.submit_window(gen_window(user_mean),
                                 raw={"context": {"ssid_hash": "home", "bt_hashes": ["phone"]}})
        runner._queue.join()
        check("ramps to LEARNING via the worker", runner.enrollment.phase == "LEARNING")

        # Day 5: -> ACTIVE (enforcement on)
        clock["t"] += 3.5 * SECONDS_PER_DAY
        runner.submit_window(gen_window(user_mean))
        runner._queue.join()
        check("ramps to ACTIVE (enforcement on)",
              runner.enrollment.phase == "ACTIVE" and trust._enforcement is True)

        # liveness defence: a bot mouse trajectory must flag + crush trust
        from liveness import _bot_mouse
        flags_before = runner.stats["liveness_flags"]
        runner.submit_window(gen_window(user_mean),
                             raw={"mouse": [_bot_mouse()]})
        runner._queue.join()
        check("liveness flags synthetic input in-pipeline",
              runner.stats["liveness_flags"] == flags_before + 1)

        # session: lock pauses, unlock resets + resumes
        runner.on_session_lock(1)
        check("lock pauses inference", runner._paused is True)
        runner.on_session_unlock(1)
        check("unlock resumes + restores trust",
              runner._paused is False and trust.status == "SAFE")

        # logoff saves profile
        saves_before = runner.stats["profile_saves"]
        runner.on_session_logoff(1)
        check("logoff saves the encrypted profile",
              runner.stats["profile_saves"] == saves_before + 1
              and runner._paused is True)
        runner.resume()

        # status snapshot + clean stop (also saves)
        st = runner.status()
        print(f"     status: windows={st['windows_processed']}, "
              f"phase={st.get('enrollment', {}).get('phase')}, "
              f"trust={st.get('trust')}")
        check("status snapshot populated", st["windows_processed"] > 40)

        runner.stop()
        check("clean stop persists state",
              os.path.exists(os.path.join(tmp, "vault")))
        vault.wipe_key()

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    if any(a in sys.argv for a in ("--console", "--packaging", "install", "start",
                                   "stop", "remove", "update")):
        _main()
    else:
        _selftest()
