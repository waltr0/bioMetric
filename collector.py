"""
NeuroLock - Module M01: Sensor Collector (collector.py)
=======================================================

The data-ingestion foundation of the NeuroLock continuous behavioral
authentication system. Captures the five behavioral biometric layers defined in
the system specification and emits a unified, structured, *privacy-preserving*
event stream that downstream modules (M02 Feature Extractor, M06 STDAT, M07 DPTM)
consume.

Sensor layers
-------------
    Layer A  Physical Dynamics    keyboard + mouse timing/curvature
    Layer B  Visual Attention     head pose + gaze presence (MediaPipe)
    Layer C  Acoustic Fingerprint ambient dB level only
    Layer D  Cognitive Profiling  active app, switch style, clipboard frequency,
                                  multi-app ecosystem state
    Layer E  Digital Aura         known Wi-Fi SSID / Bluetooth device presence

Privacy boundary (read this before touching the keyboard code)
--------------------------------------------------------------
    * Keystrokes  -> only TIMING is captured (dwell, flight, digraph latency).
                     The ordered character stream is NEVER persisted. Events sit
                     in a bounded in-memory ring buffer that M02 turns into
                     aggregate statistics (per-key/per-digraph distributions),
                     which cannot reconstruct typed text. Keys are reduced to
                     category tokens by default.
    * Webcam      -> frames are processed in RAM and discarded immediately. No
                     frame is ever written to disk. Only booleans + a small pose
                     vector are emitted.
    * Audio       -> only a dB level (RMS) is emitted; samples are discarded the
                     instant the level is computed. No audio content is retained.
    * Clipboard   -> frequency only. On Windows the OS clipboard *sequence
                     number* is used, detecting change without reading content.
    * Apps        -> process name + coarse category. Window titles OFF by default
                     (they leak document names / URLs).
    * Wi-Fi / BT  -> SSIDs and MAC addresses are salted-hashed before emission.

Dependencies (all optional; the collector degrades gracefully if absent)
------------------------------------------------------------------------
    pip install pynput numpy sounddevice opencv-python mediapipe psutil bleak
    # Windows only, for Layer D active-window + clipboard and Layer E Wi-Fi:
    pip install pywin32

Notes
-----
    * Primary target is Windows (the NeuroLock service runs as a Windows
      background service). Core capture (pynput, MediaPipe, audio) is
      cross-platform; OS-specific bits (active window, clipboard sequence
      number, Wi-Fi SSID) are platform-guarded.
    * `sounddevice` is used for audio instead of the spec's PyAudio purely for
      installation reliability; the abstraction is identical (short window ->
      RMS -> dB -> discard samples).
    * `CollectorConfig` and the logger here are self-contained defaults; M04
      (Config & Logging Core) will later supply the centralized versions.

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import os
import math
import time
import string
import secrets
import hashlib
import logging
import platform
import threading
import subprocess
from enum import Enum
from collections import deque
from dataclasses import dataclass, field
from typing import Optional, Callable, Any, List, Dict, Tuple

# --------------------------------------------------------------------------- #
# Optional dependency probing                                                 #
# --------------------------------------------------------------------------- #
try:
    from pynput import keyboard as _pk, mouse as _pm
    _HAS_PYNPUT = True
except Exception:  # pragma: no cover
    _HAS_PYNPUT = False

try:
    import numpy as _np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

try:
    import sounddevice as _sd
    _HAS_SOUNDDEVICE = True
except Exception:  # pragma: no cover
    _HAS_SOUNDDEVICE = False

try:
    import cv2 as _cv2
    _HAS_CV2 = True
except Exception:  # pragma: no cover
    _HAS_CV2 = False

try:
    import mediapipe as _mp
    _HAS_MEDIAPIPE = True
except Exception:  # pragma: no cover
    _HAS_MEDIAPIPE = False

try:
    import psutil as _psutil
    _HAS_PSUTIL = True
except Exception:  # pragma: no cover
    _HAS_PSUTIL = False

try:
    from bleak import BleakScanner as _BleakScanner
    _HAS_BLEAK = True
except Exception:  # pragma: no cover
    _HAS_BLEAK = False

_IS_WINDOWS = platform.system() == "Windows"
if _IS_WINDOWS:
    try:
        import win32gui as _win32gui
        import win32process as _win32process
        import win32clipboard as _win32clipboard
        _HAS_PYWIN32 = True
    except Exception:  # pragma: no cover
        _HAS_PYWIN32 = False
else:
    _HAS_PYWIN32 = False


__all__ = [
    "SensorLayer",
    "KeyPrivacyMode",
    "SensorEvent",
    "CollectorConfig",
    "EventBuffer",
    "SensorCollector",
]

# --------------------------------------------------------------------------- #
# Logging (placeholder until M04 Config & Logging Core is built)              #
# --------------------------------------------------------------------------- #
def get_logger(name: str = "neurolock.collector") -> logging.Logger:
    """Return a module logger. M04 will replace this with the central logger."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


# --------------------------------------------------------------------------- #
# Constants                                                                   #
# --------------------------------------------------------------------------- #
_PUNCT = set(string.punctuation)

# MediaPipe FaceMesh landmark indices used for head-pose estimation (solvePnP).
_LM_NOSE_TIP = 1
_LM_CHIN = 152
_LM_LEFT_EYE_OUTER = 33
_LM_LEFT_EYE_INNER = 133
_LM_RIGHT_EYE_OUTER = 263
_LM_LEFT_MOUTH = 61
_LM_RIGHT_MOUTH = 291
_LM_LEFT_IRIS = 468  # available only with refine_landmarks=True

# Coarse application categories for Layer D (substring match on process name).
_APP_CATEGORIES: Dict[str, Tuple[str, ...]] = {
    "browser": ("chrome", "firefox", "msedge", "edge", "opera", "brave", "safari"),
    "editor": ("code", "pycharm", "sublime", "devenv", "idea", "atom", "notepad++"),
    "terminal": ("cmd", "powershell", "windowsterminal", "wt", "bash", "konsole", "iterm"),
    "office": ("winword", "excel", "powerpnt", "outlook", "onenote", "soffice"),
    "media": ("vlc", "spotify", "wmplayer", "groove", "musicbee", "foobar"),
    "comms": ("teams", "slack", "discord", "zoom", "skype", "telegram"),
}


def _app_category(proc_name: Optional[str]) -> str:
    if not proc_name:
        return "unknown"
    low = proc_name.lower()
    for category, needles in _APP_CATEGORIES.items():
        if any(n in low for n in needles):
            return category
    return "other"


def _default_state_dir() -> str:
    if _IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NeuroLock")
    return os.path.join(os.path.expanduser("~"), ".neurolock")


def _segment_turn_angle(v1: Tuple[float, float], v2: Tuple[float, float]) -> float:
    """Signed turning angle (deg) between two motion vectors; a curvature proxy."""
    x1, y1 = v1
    x2, y2 = v2
    dot = x1 * x2 + y1 * y2
    cross = x1 * y2 - y1 * x2
    return math.degrees(math.atan2(cross, dot))


def _get_current_ssid() -> Optional[str]:
    """Best-effort current Wi-Fi SSID across platforms. Returns None if unknown."""
    sysname = platform.system()
    try:
        if sysname == "Windows":
            out = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True, text=True, timeout=5,
            )
            for line in out.stdout.splitlines():
                line = line.strip()
                low = line.lower()
                if low.startswith("ssid") and "bssid" not in low:
                    val = line.split(":", 1)[1].strip() if ":" in line else ""
                    return val or None
        elif sysname == "Darwin":
            airport = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
                       "Versions/Current/Resources/airport")
            out = subprocess.run([airport, "-I"], capture_output=True, text=True, timeout=5)
            for line in out.stdout.splitlines():
                if " SSID:" in line:
                    return line.split(":", 1)[1].strip() or None
        else:  # Linux
            out = subprocess.run(["iwgetid", "-r"], capture_output=True, text=True, timeout=5)
            val = out.stdout.strip()
            return val or None
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------- #
# Privacy hasher (salted, device-bound)                                       #
# --------------------------------------------------------------------------- #
class PrivacyHasher:
    """Salted SHA-256 used to anonymise network/device identifiers and key tokens.

    The salt is random and persisted per device so identical values hash
    consistently across sessions (enabling 'known device' matching) without
    retaining identifiable names in clear. M03 (Secure Vault) will later manage
    this salt under encryption.
    """

    def __init__(self, salt_path: str, logger: logging.Logger) -> None:
        self._salt = self._load_or_create(salt_path, logger)

    @staticmethod
    def _load_or_create(path: str, logger: logging.Logger) -> bytes:
        try:
            if os.path.exists(path):
                with open(path, "rb") as fh:
                    data = fh.read()
                if len(data) >= 16:
                    return data
            os.makedirs(os.path.dirname(path), exist_ok=True)
            salt = secrets.token_bytes(32)
            with open(path, "wb") as fh:
                fh.write(salt)
            try:
                os.chmod(path, 0o600)
            except Exception:
                pass
            return salt
        except Exception as exc:  # pragma: no cover
            logger.warning("PrivacyHasher: using ephemeral salt (%s)", exc)
            return secrets.token_bytes(32)

    def hash_token(self, value: str) -> str:
        return hashlib.sha256(self._salt + value.encode("utf-8", "ignore")).hexdigest()


# --------------------------------------------------------------------------- #
# Enums                                                                       #
# --------------------------------------------------------------------------- #
class SensorLayer(str, Enum):
    KEYSTROKE = "A_keystroke"
    MOUSE = "A_mouse"
    GAZE = "B_gaze"
    ACOUSTIC = "C_acoustic"
    COGNITIVE = "D_cognitive"
    AURA = "E_aura"


class KeyPrivacyMode(str, Enum):
    CATEGORY = "category"  # alpha/digit/punct/nav/... (default, safest)
    HASHED = "hashed"      # salted hash per key (digraph-capable, no clear keys)
    KEYCODE = "keycode"    # raw virtual-key code (highest fidelity; research only)


# --------------------------------------------------------------------------- #
# Event schema                                                                #
# --------------------------------------------------------------------------- #
@dataclass
class SensorEvent:
    """A single unified sensor event.

    `ts_mono`  monotonic high-resolution timestamp (for precise intervals)
    `ts_wall`  wall-clock epoch seconds (for session correlation)
    `layer`    SensorLayer value
    `type`     event subtype, e.g. 'keystroke', 'mouse_move', 'gaze', ...
    `data`     numeric / categorical payload (privacy-preserving only)
    """

    ts_mono: float
    ts_wall: float
    layer: str
    type: str
    data: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ts_mono": self.ts_mono,
            "ts_wall": self.ts_wall,
            "layer": self.layer,
            "type": self.type,
            "data": self.data,
        }


# --------------------------------------------------------------------------- #
# Configuration (self-contained; superseded by M04 later)                     #
# --------------------------------------------------------------------------- #
@dataclass
class CollectorConfig:
    # buffer
    buffer_size: int = 20000

    # layer toggles
    enable_keystroke: bool = True
    enable_mouse: bool = True
    enable_gaze: bool = True
    enable_acoustic: bool = True
    enable_cognitive: bool = True
    enable_aura: bool = True

    # privacy
    key_privacy_mode: str = KeyPrivacyMode.CATEGORY.value
    capture_window_title: bool = False  # leaks document names/URLs -> OFF by default

    # mouse
    mouse_min_interval_s: float = 0.03  # throttle move sampling (~33 Hz max)

    # gaze
    gaze_fps: float = 4.0
    gaze_camera_index: int = 0
    head_yaw_threshold_deg: float = 25.0
    head_pitch_threshold_deg: float = 20.0

    # acoustic
    acoustic_interval_s: float = 3.0
    acoustic_window_s: float = 0.25
    acoustic_samplerate: int = 16000
    acoustic_relocation_delta_db: float = 12.0  # sudden jump => possible relocation

    # cognitive
    cognitive_poll_interval_s: float = 0.5
    ecosystem_snapshot_interval_s: float = 30.0
    switch_attribution_window_s: float = 0.6

    # aura
    aura_wifi_interval_s: float = 20.0
    aura_bt_interval_s: float = 60.0
    aura_bt_scan_timeout_s: float = 4.0

    # privacy salt location
    salt_path: str = field(
        default_factory=lambda: os.path.join(_default_state_dir(), "device_salt.bin")
    )


# --------------------------------------------------------------------------- #
# Thread-safe bounded event buffer                                            #
# --------------------------------------------------------------------------- #
class EventBuffer:
    """Bounded FIFO ring buffer. Old events are dropped when full (no disk spill)."""

    def __init__(self, maxlen: int) -> None:
        self._dq: deque = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._total = 0

    def append(self, event: SensorEvent) -> None:
        with self._lock:
            self._dq.append(event)
            self._total += 1

    def drain(self) -> List[SensorEvent]:
        """Return all buffered events and clear the buffer (consumer pattern)."""
        with self._lock:
            items = list(self._dq)
            self._dq.clear()
            return items

    def snapshot(self) -> List[SensorEvent]:
        """Return a copy of buffered events without clearing."""
        with self._lock:
            return list(self._dq)

    def __len__(self) -> int:
        with self._lock:
            return len(self._dq)

    @property
    def total_seen(self) -> int:
        with self._lock:
            return self._total


# --------------------------------------------------------------------------- #
# Shared input context (for app-switch attribution)                           #
# --------------------------------------------------------------------------- #
class _InputContext:
    """Tiny thread-safe shared state letting the cognitive collector attribute a
    window switch to Alt+Tab vs a mouse click."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.last_click_ts = 0.0
        self.last_alt_tab_ts = 0.0
        self.alt_down = False

    def note_click(self) -> None:
        with self._lock:
            self.last_click_ts = time.perf_counter()

    def note_alt_tab(self) -> None:
        with self._lock:
            self.last_alt_tab_ts = time.perf_counter()

    def set_alt(self, down: bool) -> None:
        with self._lock:
            self.alt_down = down

    def is_alt_down(self) -> bool:
        with self._lock:
            return self.alt_down

    def attribute_switch(self, window_s: float) -> str:
        now = time.perf_counter()
        with self._lock:
            since_click = now - self.last_click_ts
            since_alt = now - self.last_alt_tab_ts
        if since_alt <= window_s and since_alt <= since_click:
            return "alt_tab"
        if since_click <= window_s:
            return "click"
        return "other"


# --------------------------------------------------------------------------- #
# Base thread collector                                                       #
# --------------------------------------------------------------------------- #
class _ThreadCollector(threading.Thread):
    def __init__(self, name: str, emit: Callable[[SensorEvent], None],
                 logger: logging.Logger) -> None:
        super().__init__(name=name, daemon=True)
        self._emit = emit
        self._log = logger
        self._stop_evt = threading.Event()

    def stop(self) -> None:
        self._stop_evt.set()

    def _wait(self, secs: float) -> bool:
        return self._stop_evt.wait(secs)

    @property
    def _stopping(self) -> bool:
        return self._stop_evt.is_set()


# --------------------------------------------------------------------------- #
# Layer A - Keystroke dynamics                                                #
# --------------------------------------------------------------------------- #
class KeystrokeCollector:
    """Captures keystroke TIMING only (dwell, flight, digraph latency).

    Emits one event per key release. Never stores the ordered character stream.
    """

    _ALT_NAMES = {"alt", "alt_l", "alt_r", "alt_gr"}

    def __init__(self, config: CollectorConfig, emit: Callable[[SensorEvent], None],
                 hasher: PrivacyHasher, input_ctx: _InputContext,
                 logger: logging.Logger) -> None:
        self._cfg = config
        self._emit = emit
        self._hasher = hasher
        self._ctx = input_ctx
        self._log = logger
        self._listener: Optional[Any] = None

        self._pending_press: Dict[Any, float] = {}
        self._last_release_ts: Optional[float] = None
        self._last_token: Optional[str] = None

    # -- key handling ---------------------------------------------------------
    @staticmethod
    def _key_id(key: Any) -> Any:
        vk = getattr(key, "vk", None)
        if vk is not None:
            return ("vk", vk)
        return ("k", getattr(key, "name", str(key)))

    def _token(self, key: Any) -> str:
        mode = self._cfg.key_privacy_mode
        if mode == KeyPrivacyMode.KEYCODE.value:
            vk = getattr(key, "vk", None)
            return f"vk{vk}" if vk is not None else f"k_{getattr(key, 'name', str(key))}"
        if mode == KeyPrivacyMode.HASHED.value:
            vk = getattr(key, "vk", None)
            base = f"vk{vk}" if vk is not None else getattr(key, "name", str(key))
            return "h_" + self._hasher.hash_token(base)[:10]
        # CATEGORY (default)
        name = getattr(key, "name", None)
        if name:
            if name == "space":
                return "space"
            if name in {"shift", "shift_l", "shift_r", "ctrl", "ctrl_l", "ctrl_r",
                        "cmd", "cmd_l", "cmd_r"} or name in self._ALT_NAMES:
                return "modifier"
            if name in {"left", "right", "up", "down", "home", "end",
                        "page_up", "page_down"}:
                return "nav"
            if name in {"enter", "tab", "backspace", "delete", "esc", "caps_lock"}:
                return "control"
            if len(name) >= 2 and name[0] == "f" and name[1:].isdigit():
                return "function"
            return "other"
        ch = getattr(key, "char", None)
        if ch is None:
            return "other"
        if ch.isalpha():
            return "alpha"
        if ch.isdigit():
            return "digit"
        if ch == " ":
            return "space"
        if ch in _PUNCT:
            return "punct"
        return "other"

    # -- callbacks ------------------------------------------------------------
    def _on_press(self, key: Any) -> None:
        now = time.perf_counter()
        name = getattr(key, "name", None)
        if name in self._ALT_NAMES:
            self._ctx.set_alt(True)
        if name == "tab" and self._ctx.is_alt_down():
            self._ctx.note_alt_tab()
        self._pending_press[self._key_id(key)] = now

    def _on_release(self, key: Any) -> None:
        now = time.perf_counter()
        wall = time.time()
        name = getattr(key, "name", None)
        if name in self._ALT_NAMES:
            self._ctx.set_alt(False)

        press_ts = self._pending_press.pop(self._key_id(key), None)
        dwell_ms = (now - press_ts) * 1000.0 if press_ts is not None else None
        flight_ms = None
        if press_ts is not None and self._last_release_ts is not None:
            flight_ms = (press_ts - self._last_release_ts) * 1000.0

        token = self._token(key)
        digraph = [self._last_token, token] if self._last_token is not None else [None, token]

        self._emit(SensorEvent(
            ts_mono=now, ts_wall=wall,
            layer=SensorLayer.KEYSTROKE.value, type="keystroke",
            data={
                "token": token,
                "dwell_ms": round(dwell_ms, 3) if dwell_ms is not None else None,
                "flight_ms": round(flight_ms, 3) if flight_ms is not None else None,
                "digraph": digraph,
            },
        ))

        self._last_release_ts = now
        self._last_token = token

    # -- lifecycle ------------------------------------------------------------
    def start(self) -> None:
        self._listener = _pk.Listener(on_press=self._on_press, on_release=self._on_release)
        self._listener.start()
        self._log.info("Layer A (keystroke) collector started [privacy mode=%s]",
                       self._cfg.key_privacy_mode)

    def stop(self) -> None:
        if self._listener is not None:
            try:
                self._listener.stop()
            except Exception:
                pass


# --------------------------------------------------------------------------- #
# Layer A - Mouse dynamics                                                     #
# --------------------------------------------------------------------------- #
class MouseCollector:
    """Captures mouse motion as velocity / acceleration / curvature plus clicks
    and scrolls. Absolute screen coordinates are NOT emitted (privacy)."""

    def __init__(self, config: CollectorConfig, emit: Callable[[SensorEvent], None],
                 input_ctx: _InputContext, logger: logging.Logger) -> None:
        self._cfg = config
        self._emit = emit
        self._ctx = input_ctx
        self._log = logger
        self._listener: Optional[Any] = None

        self._last_t: Optional[float] = None
        self._last_pos: Optional[Tuple[float, float]] = None
        self._prev_pos: Optional[Tuple[float, float]] = None
        self._last_vel: Optional[float] = None
        self._click_press: Dict[str, float] = {}

    def _on_move(self, x: int, y: int) -> None:
        now = time.perf_counter()
        if self._last_t is None or self._last_pos is None:
            self._last_t, self._last_pos = now, (float(x), float(y))
            return
        dt = now - self._last_t
        if dt < self._cfg.mouse_min_interval_s:
            return  # throttle; recompute from last sampled point next time
        lx, ly = self._last_pos
        dx, dy = x - lx, y - ly
        dist = math.hypot(dx, dy)
        vel = dist / dt if dt > 0 else 0.0
        accel = ((vel - self._last_vel) / dt) if (self._last_vel is not None and dt > 0) else 0.0

        turn_angle = None
        if self._prev_pos is not None:
            px, py = self._prev_pos
            turn_angle = _segment_turn_angle((lx - px, ly - py), (dx, dy))

        self._emit(SensorEvent(
            ts_mono=now, ts_wall=time.time(),
            layer=SensorLayer.MOUSE.value, type="mouse_move",
            data={
                "velocity_px_s": round(vel, 2),
                "accel_px_s2": round(accel, 2),
                "distance_px": round(dist, 2),
                "dt_ms": round(dt * 1000.0, 2),
                "turn_angle_deg": round(turn_angle, 2) if turn_angle is not None else None,
            },
        ))

        self._prev_pos = self._last_pos
        self._last_pos = (float(x), float(y))
        self._last_vel = vel
        self._last_t = now

    def _on_click(self, x: int, y: int, button: Any, pressed: bool) -> None:
        now = time.perf_counter()
        bname = getattr(button, "name", str(button))
        if pressed:
            self._ctx.note_click()
            self._click_press[bname] = now
            self._emit(SensorEvent(
                ts_mono=now, ts_wall=time.time(),
                layer=SensorLayer.MOUSE.value, type="mouse_click",
                data={"button": bname, "pressed": True, "dwell_ms": None},
            ))
        else:
            press_t = self._click_press.pop(bname, None)
            dwell_ms = (now - press_t) * 1000.0 if press_t is not None else None
            self._emit(SensorEvent(
                ts_mono=now, ts_wall=time.time(),
                layer=SensorLayer.MOUSE.value, type="mouse_click",
                data={"button": bname, "pressed": False,
                      "dwell_ms": round(dwell_ms, 2) if dwell_ms is not None else None},
            ))

    def _on_scroll(self, x: int, y: int, dx: int, dy: int) -> None:
        now = time.perf_counter()
        self._emit(SensorEvent(
            ts_mono=now, ts_wall=time.time(),
            layer=SensorLayer.MOUSE.value, type="mouse_scroll",
            data={"dx": int(dx), "dy": int(dy)},
        ))

    def start(self) -> None:
        self._listener = _pm.Listener(
            on_move=self._on_move, on_click=self._on_click, on_scroll=self._on_scroll
        )
        self._listener.start()
        self._log.info("Layer A (mouse) collector started")

    def stop(self) -> None:
        if self._listener is not None:
            try:
                self._listener.stop()
            except Exception:
                pass


# --------------------------------------------------------------------------- #
# Layer B - Visual attention (head pose + gaze presence)                      #
# --------------------------------------------------------------------------- #
class GazeCollector(_ThreadCollector):
    """Head pose + gaze presence via MediaPipe FaceMesh.

    Frames are processed in RAM and discarded immediately. No frame is ever
    stored. Only booleans and a compact pose vector are emitted.
    """

    _MODEL_POINTS = (
        (0.0, 0.0, 0.0),          # nose tip
        (0.0, -63.6, -12.5),      # chin
        (-43.3, 32.7, -26.0),     # left eye outer corner
        (43.3, 32.7, -26.0),      # right eye outer corner
        (-28.9, -28.9, -24.1),    # left mouth corner
        (28.9, -28.9, -24.1),     # right mouth corner
    )

    def __init__(self, config: CollectorConfig, emit: Callable[[SensorEvent], None],
                 logger: logging.Logger) -> None:
        super().__init__("neurolock-gaze", emit, logger)
        self._cfg = config
        self._cap = None
        self._mesh = None
        self._last_present: Optional[bool] = None

    def _euler_from_rvec(self, rvec) -> Tuple[float, float, float]:
        rot, _ = _cv2.Rodrigues(rvec)
        sy = math.sqrt(rot[0, 0] ** 2 + rot[1, 0] ** 2)
        if sy >= 1e-6:
            pitch = math.degrees(math.atan2(rot[2, 1], rot[2, 2]))
            yaw = math.degrees(math.atan2(-rot[2, 0], sy))
            roll = math.degrees(math.atan2(rot[1, 0], rot[0, 0]))
        else:
            pitch = math.degrees(math.atan2(-rot[1, 2], rot[1, 1]))
            yaw = math.degrees(math.atan2(-rot[2, 0], sy))
            roll = 0.0
        return pitch, yaw, roll

    def _gaze_x(self, lms, w: int) -> Optional[float]:
        # Coarse horizontal iris offset within the left eye, in [-1, 1].
        if len(lms) <= _LM_LEFT_IRIS:
            return None
        try:
            outer = lms[_LM_LEFT_EYE_OUTER].x * w
            inner = lms[_LM_LEFT_EYE_INNER].x * w
            iris = lms[_LM_LEFT_IRIS].x * w
            mid = (outer + inner) / 2.0
            half = abs(inner - outer) / 2.0
            if half < 1e-3:
                return None
            return max(-1.0, min(1.0, (iris - mid) / half))
        except Exception:
            return None

    def _open(self) -> bool:
        try:
            self._cap = _cv2.VideoCapture(self._cfg.gaze_camera_index)
            if not self._cap or not self._cap.isOpened():
                self._log.warning("Layer B (gaze): camera %d unavailable; disabling",
                                  self._cfg.gaze_camera_index)
                return False
            self._mesh = _mp.solutions.face_mesh.FaceMesh(
                max_num_faces=1, refine_landmarks=True,
                min_detection_confidence=0.5, min_tracking_confidence=0.5,
            )
            return True
        except Exception as exc:
            self._log.warning("Layer B (gaze): init failed (%s); disabling", exc)
            return False

    def run(self) -> None:
        if not self._open():
            return
        self._log.info("Layer B (gaze) collector started")
        period = 1.0 / max(0.5, self._cfg.gaze_fps)
        try:
            while not self._stopping:
                t0 = time.perf_counter()
                ok, frame = self._cap.read()
                if not ok or frame is None:
                    if self._wait(0.2):
                        break
                    continue
                h, w = frame.shape[:2]
                try:
                    rgb = _cv2.cvtColor(frame, _cv2.COLOR_BGR2RGB)
                    result = self._mesh.process(rgb)
                except Exception:
                    result = None
                # frame + rgb go out of scope here and are discarded; never stored.

                present = bool(result and result.multi_face_landmarks)
                if present:
                    lms = result.multi_face_landmarks[0].landmark
                    yaw = pitch = roll = None
                    looking = None
                    gaze_x = None
                    try:
                        idxs = [_LM_NOSE_TIP, _LM_CHIN, _LM_LEFT_EYE_OUTER,
                                _LM_RIGHT_EYE_OUTER, _LM_LEFT_MOUTH, _LM_RIGHT_MOUTH]
                        image_points = _np.array(
                            [[lms[i].x * w, lms[i].y * h] for i in idxs], dtype="float64"
                        )
                        model_points = _np.array(self._MODEL_POINTS, dtype="float64")
                        focal = float(w)
                        cam = _np.array([[focal, 0, w / 2.0],
                                         [0, focal, h / 2.0],
                                         [0, 0, 1]], dtype="float64")
                        dist = _np.zeros((4, 1))
                        ok_pnp, rvec, _tvec = _cv2.solvePnP(
                            model_points, image_points, cam, dist,
                            flags=_cv2.SOLVEPNP_ITERATIVE,
                        )
                        if ok_pnp:
                            pitch, yaw, roll = self._euler_from_rvec(rvec)
                            looking = (abs(yaw) <= self._cfg.head_yaw_threshold_deg and
                                       abs(pitch) <= self._cfg.head_pitch_threshold_deg)
                        gaze_x = self._gaze_x(lms, w)
                    except Exception:
                        pass

                    self._emit(SensorEvent(
                        ts_mono=time.perf_counter(), ts_wall=time.time(),
                        layer=SensorLayer.GAZE.value, type="gaze",
                        data={
                            "face_present": True,
                            "looking_at_screen": looking,
                            "yaw_deg": round(yaw, 2) if yaw is not None else None,
                            "pitch_deg": round(pitch, 2) if pitch is not None else None,
                            "roll_deg": round(roll, 2) if roll is not None else None,
                            "gaze_x": round(gaze_x, 3) if gaze_x is not None else None,
                        },
                    ))
                else:
                    # Emit absence only on state change to avoid spamming the buffer.
                    if self._last_present is not False:
                        self._emit(SensorEvent(
                            ts_mono=time.perf_counter(), ts_wall=time.time(),
                            layer=SensorLayer.GAZE.value, type="gaze",
                            data={"face_present": False, "looking_at_screen": False},
                        ))
                self._last_present = present

                elapsed = time.perf_counter() - t0
                if self._wait(max(0.0, period - elapsed)):
                    break
        finally:
            self._cleanup()

    def _cleanup(self) -> None:
        try:
            if self._cap is not None:
                self._cap.release()
        except Exception:
            pass
        try:
            if self._mesh is not None:
                self._mesh.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Layer C - Acoustic fingerprint (ambient dB only)                            #
# --------------------------------------------------------------------------- #
class AcousticCollector(_ThreadCollector):
    """Samples a short audio window, computes a dB level, discards the samples.

    No audio content is ever retained. Tracks a rolling baseline and flags
    sudden large changes (possible physical relocation, per spec Layer C).
    """

    def __init__(self, config: CollectorConfig, emit: Callable[[SensorEvent], None],
                 logger: logging.Logger) -> None:
        super().__init__("neurolock-acoustic", emit, logger)
        self._cfg = config
        self._baseline_db: Optional[float] = None

    def run(self) -> None:
        self._log.info("Layer C (acoustic) collector started")
        sr = self._cfg.acoustic_samplerate
        n = max(1, int(self._cfg.acoustic_window_s * sr))
        while not self._stopping:
            try:
                rec = _sd.rec(n, samplerate=sr, channels=1, dtype="float32")
                _sd.wait()
                samples = rec.reshape(-1)
                rms = float(_np.sqrt(_np.mean(_np.square(samples)))) if samples.size else 0.0
                # samples go out of scope here and are discarded.
                db_fs = 20.0 * math.log10(max(rms, 1e-9))  # ~ -180..0 dBFS
                level = max(0.0, min(100.0, (db_fs + 90.0) / 90.0 * 100.0))

                if self._baseline_db is None:
                    self._baseline_db = db_fs
                delta = db_fs - self._baseline_db
                relocation = abs(delta) >= self._cfg.acoustic_relocation_delta_db
                # slow EMA baseline
                self._baseline_db = 0.95 * self._baseline_db + 0.05 * db_fs

                self._emit(SensorEvent(
                    ts_mono=time.perf_counter(), ts_wall=time.time(),
                    layer=SensorLayer.ACOUSTIC.value, type="acoustic",
                    data={
                        "db_fs": round(db_fs, 2),
                        "level_0_100": round(level, 1),
                        "delta_db": round(delta, 2),
                        "relocation_flag": bool(relocation),
                    },
                ))
            except Exception as exc:
                self._log.warning("Layer C (acoustic): sampling failed (%s); disabling", exc)
                return
            if self._wait(self._cfg.acoustic_interval_s):
                break


# --------------------------------------------------------------------------- #
# Layer D - Cognitive resource profiling                                       #
# --------------------------------------------------------------------------- #
class CognitiveCollector(_ThreadCollector):
    """Active app + switch style + clipboard frequency + multi-app ecosystem.

    Emits process names + coarse categories (not window titles). Clipboard is
    frequency-only via the OS sequence number (no content read).
    """

    def __init__(self, config: CollectorConfig, emit: Callable[[SensorEvent], None],
                 hasher: PrivacyHasher, input_ctx: _InputContext,
                 logger: logging.Logger) -> None:
        super().__init__("neurolock-cognitive", emit, logger)
        self._cfg = config
        self._hasher = hasher
        self._ctx = input_ctx
        self._last_app: Optional[str] = None
        self._clip_seq: Optional[int] = None
        self._clip_changes = 0
        self._last_ecosystem = 0.0
        self._clipboard_supported = _IS_WINDOWS and _HAS_PYWIN32
        self._window_supported = _IS_WINDOWS and _HAS_PYWIN32
        self._warned_clip = False
        self._warned_win = False

    def _foreground_proc(self) -> Optional[str]:
        if self._window_supported:
            try:
                hwnd = _win32gui.GetForegroundWindow()
                if not hwnd:
                    return None
                _tid, pid = _win32process.GetWindowThreadProcessId(hwnd)
                if _HAS_PSUTIL and pid:
                    try:
                        return _psutil.Process(pid).name()
                    except Exception:
                        return None
            except Exception:
                return None
        elif not self._warned_win:
            self._log.info("Layer D: active-window tracking needs Windows + pywin32; skipped")
            self._warned_win = True
        return None

    def _clipboard_seq(self) -> Optional[int]:
        if self._clipboard_supported:
            try:
                return int(_win32clipboard.GetClipboardSequenceNumber())
            except Exception:
                return None
        elif not self._warned_clip:
            self._log.info("Layer D: clipboard frequency needs Windows + pywin32; skipped")
            self._warned_clip = True
        return None

    def _ecosystem_snapshot(self) -> None:
        if not _HAS_PSUTIL:
            return
        names = set()
        try:
            for proc in _psutil.process_iter(["name"]):
                nm = proc.info.get("name")
                if nm:
                    names.add(nm.lower())
        except Exception:
            return
        present = {cat: any(any(n in nm for n in needles) for nm in names)
                   for cat, needles in _APP_CATEGORIES.items()}
        set_fingerprint = self._hasher.hash_token("|".join(sorted(names)))[:16]
        self._emit(SensorEvent(
            ts_mono=time.perf_counter(), ts_wall=time.time(),
            layer=SensorLayer.COGNITIVE.value, type="ecosystem",
            data={
                "distinct_process_count": len(names),
                "category_presence": present,
                "set_fingerprint": set_fingerprint,
            },
        ))

    def run(self) -> None:
        self._log.info("Layer D (cognitive) collector started")
        # initialise clipboard sequence baseline
        self._clip_seq = self._clipboard_seq()
        while not self._stopping:
            now = time.perf_counter()

            # active-app switch detection
            app = self._foreground_proc()
            if app and app != self._last_app:
                method = self._ctx.attribute_switch(self._cfg.switch_attribution_window_s)
                self._emit(SensorEvent(
                    ts_mono=now, ts_wall=time.time(),
                    layer=SensorLayer.COGNITIVE.value, type="app_switch",
                    data={
                        "app_hash": self._hasher.hash_token(app.lower())[:12],
                        "app_category": _app_category(app),
                        "switch_method": method,
                    },
                ))
                self._last_app = app

            # clipboard frequency (no content)
            seq = self._clipboard_seq()
            if seq is not None and self._clip_seq is not None and seq != self._clip_seq:
                self._clip_changes += 1
                self._emit(SensorEvent(
                    ts_mono=now, ts_wall=time.time(),
                    layer=SensorLayer.COGNITIVE.value, type="clipboard",
                    data={"change_count": self._clip_changes},
                ))
            if seq is not None:
                self._clip_seq = seq

            # periodic ecosystem snapshot
            if now - self._last_ecosystem >= self._cfg.ecosystem_snapshot_interval_s:
                self._ecosystem_snapshot()
                self._last_ecosystem = now

            if self._wait(self._cfg.cognitive_poll_interval_s):
                break


# --------------------------------------------------------------------------- #
# Layer E - Digital aura (Wi-Fi / Bluetooth presence)                          #
# --------------------------------------------------------------------------- #
class AuraCollector(_ThreadCollector):
    """Known Wi-Fi SSID + Bluetooth device presence as trust context.

    SSIDs and MAC addresses are salted-hashed before emission; raw identifiers
    are never retained.
    """

    def __init__(self, config: CollectorConfig, emit: Callable[[SensorEvent], None],
                 hasher: PrivacyHasher, logger: logging.Logger) -> None:
        super().__init__("neurolock-aura", emit, logger)
        self._cfg = config
        self._hasher = hasher
        self._warned_bt = False

    def _do_wifi(self) -> None:
        ssid = _get_current_ssid()
        self._emit(SensorEvent(
            ts_mono=time.perf_counter(), ts_wall=time.time(),
            layer=SensorLayer.AURA.value, type="wifi",
            data={
                "connected": ssid is not None,
                "ssid_hash": self._hasher.hash_token(ssid)[:12] if ssid else None,
            },
        ))

    def _do_bt(self) -> None:
        if not _HAS_BLEAK:
            if not self._warned_bt:
                self._log.info("Layer E: Bluetooth scan needs the 'bleak' package; skipped")
                self._warned_bt = True
            return
        try:
            import asyncio

            async def _scan() -> List[str]:
                devices = await _BleakScanner.discover(timeout=self._cfg.aura_bt_scan_timeout_s)
                return [d.address for d in devices if getattr(d, "address", None)]

            addresses = asyncio.run(_scan())
            hashes = [self._hasher.hash_token(a)[:10] for a in addresses]
            self._emit(SensorEvent(
                ts_mono=time.perf_counter(), ts_wall=time.time(),
                layer=SensorLayer.AURA.value, type="bluetooth",
                data={"device_count": len(hashes), "device_hashes": hashes},
            ))
        except Exception as exc:
            self._log.debug("Layer E: Bluetooth scan failed (%s)", exc)

    def run(self) -> None:
        self._log.info("Layer E (aura) collector started")
        next_wifi = 0.0
        next_bt = 0.0
        while not self._stopping:
            now = time.perf_counter()
            if now >= next_wifi:
                try:
                    self._do_wifi()
                except Exception as exc:
                    self._log.debug("Layer E: Wi-Fi probe failed (%s)", exc)
                next_wifi = now + self._cfg.aura_wifi_interval_s
            if now >= next_bt:
                self._do_bt()
                next_bt = now + self._cfg.aura_bt_interval_s
            if self._wait(1.0):
                break


# --------------------------------------------------------------------------- #
# Orchestrator                                                                #
# --------------------------------------------------------------------------- #
class SensorCollector:
    """Top-level collector. Starts/stops all enabled sensor layers, multiplexes
    their events into a shared buffer, and fans them out to subscribers.

    Usage
    -----
        collector = SensorCollector()
        collector.subscribe(lambda ev: print(ev.layer, ev.type))
        collector.start()
        ...                       # M02 drains collector.buffer periodically
        collector.stop()

    or as a context manager:

        with SensorCollector() as collector:
            time.sleep(60)
    """

    def __init__(self, config: Optional[CollectorConfig] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        self._cfg = config or CollectorConfig()
        self._log = logger or get_logger()
        self._hasher = PrivacyHasher(self._cfg.salt_path, self._log)
        self._ctx = _InputContext()
        self.buffer = EventBuffer(self._cfg.buffer_size)
        self._subscribers: List[Callable[[SensorEvent], None]] = []
        self._subs_lock = threading.Lock()

        self._collectors: List[Any] = []   # everything with start()/stop()
        self._threads: List[_ThreadCollector] = []
        self._running = False

    # -- event plumbing -------------------------------------------------------
    def _on_event(self, event: SensorEvent) -> None:
        self.buffer.append(event)
        with self._subs_lock:
            subs = list(self._subscribers)
        for cb in subs:
            try:
                cb(event)
            except Exception as exc:  # a bad subscriber must not kill capture
                self._log.debug("subscriber error (%s)", exc)

    def subscribe(self, callback: Callable[[SensorEvent], None]) -> None:
        with self._subs_lock:
            self._subscribers.append(callback)

    def unsubscribe(self, callback: Callable[[SensorEvent], None]) -> None:
        with self._subs_lock:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

    # -- build collectors with availability gating ----------------------------
    def _build(self) -> None:
        cfg = self._cfg

        if cfg.enable_keystroke or cfg.enable_mouse:
            if not _HAS_PYNPUT:
                self._log.warning("Layers A: 'pynput' not installed; keyboard/mouse disabled")
            else:
                if cfg.enable_keystroke:
                    self._collectors.append(
                        KeystrokeCollector(cfg, self._on_event, self._hasher, self._ctx, self._log)
                    )
                if cfg.enable_mouse:
                    self._collectors.append(
                        MouseCollector(cfg, self._on_event, self._ctx, self._log)
                    )

        if cfg.enable_gaze:
            if not (_HAS_CV2 and _HAS_MEDIAPIPE and _HAS_NUMPY):
                self._log.warning("Layer B: needs opencv-python + mediapipe + numpy; gaze disabled")
            else:
                gaze = GazeCollector(cfg, self._on_event, self._log)
                self._collectors.append(gaze)
                self._threads.append(gaze)

        if cfg.enable_acoustic:
            if not (_HAS_SOUNDDEVICE and _HAS_NUMPY):
                self._log.warning("Layer C: needs sounddevice + numpy; acoustic disabled")
            else:
                ac = AcousticCollector(cfg, self._on_event, self._log)
                self._collectors.append(ac)
                self._threads.append(ac)

        if cfg.enable_cognitive:
            cog = CognitiveCollector(cfg, self._on_event, self._hasher, self._ctx, self._log)
            self._collectors.append(cog)
            self._threads.append(cog)

        if cfg.enable_aura:
            aura = AuraCollector(cfg, self._on_event, self._hasher, self._log)
            self._collectors.append(aura)
            self._threads.append(aura)

    # -- lifecycle ------------------------------------------------------------
    def start(self) -> None:
        if self._running:
            return
        self._log.info("NeuroLock M01 SensorCollector starting (platform=%s)",
                       platform.system())
        self._log.info("Privacy: timing-only keystrokes, no frames/audio stored, "
                       "clipboard frequency-only, hashed network identifiers")
        self._build()
        if not self._collectors:
            self._log.error("No sensor layers available - check dependencies")
        for col in self._collectors:
            try:
                col.start()
            except Exception as exc:
                self._log.warning("failed to start %s (%s)", type(col).__name__, exc)
        self._running = True

    def stop(self) -> None:
        if not self._running:
            return
        self._log.info("SensorCollector stopping...")
        for col in self._collectors:
            try:
                col.stop()
            except Exception:
                pass
        for th in self._threads:
            try:
                th.join(timeout=5.0)
            except Exception:
                pass
        self._running = False
        self._log.info("SensorCollector stopped. Total events seen: %d",
                       self.buffer.total_seen)

    # -- convenience ----------------------------------------------------------
    def stats(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for ev in self.buffer.snapshot():
            counts[ev.layer] = counts.get(ev.layer, 0) + 1
        return counts

    def __enter__(self) -> "SensorCollector":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


# --------------------------------------------------------------------------- #
# Demo / self-test harness                                                    #
# --------------------------------------------------------------------------- #
def _demo(duration_s: Optional[float] = None) -> None:
    """Run the collector and print privacy-safe event summaries.

    In CATEGORY key-privacy mode the printed keystroke tokens (e.g. 'alpha',
    'space') and timings cannot reconstruct typed text.
    """
    logger = get_logger()
    logger.setLevel(logging.INFO)
    collector = SensorCollector(logger=logger)

    counts: Dict[str, int] = {}
    samples_printed = {"keystroke": 0, "mouse_move": 0, "gaze": 0,
                       "acoustic": 0, "app_switch": 0, "wifi": 0}

    def on_event(ev: SensorEvent) -> None:
        counts[ev.type] = counts.get(ev.type, 0) + 1
        if ev.type in samples_printed and samples_printed[ev.type] < 3:
            samples_printed[ev.type] += 1
            logger.info("sample %-12s %s", ev.type, ev.data)

    collector.subscribe(on_event)

    print("\n" + "=" * 70)
    print(" NeuroLock M01 - Sensor Collector  (Ctrl+C to stop)")
    print(" Privacy: keystroke TIMING only | no frames/audio stored |")
    print("          clipboard frequency-only | hashed Wi-Fi/BT identifiers")
    print("=" * 70 + "\n")

    collector.start()
    try:
        start = time.time()
        while True:
            time.sleep(2.0)
            print(f"  [running] buffered={len(collector.buffer):6d}  "
                  f"by type={dict(sorted(counts.items()))}")
            if duration_s is not None and (time.time() - start) >= duration_s:
                break
    except KeyboardInterrupt:
        print("\n  stopping on user interrupt...")
    finally:
        collector.stop()

    print("\n" + "-" * 70)
    print("  Final event counts by layer:")
    for layer, n in sorted(collector.stats().items()):
        print(f"    {layer:14s} {n}")
    print(f"  Total events: {collector.buffer.total_seen}")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="NeuroLock M01 sensor collector demo")
    parser.add_argument("--duration", type=float, default=None,
                        help="auto-stop after N seconds (default: run until Ctrl+C)")
    args = parser.parse_args()
    _demo(duration_s=args.duration)
