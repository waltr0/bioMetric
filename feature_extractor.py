"""
NeuroLock - Module M02: Feature Extractor (feature_extractor.py)
================================================================

Consumes the privacy-safe `SensorEvent` stream produced by M01 (collector.py)
and turns it into fixed-length, ML-ready feature vectors -- one per behavioural
window -- for the baseline ML engine (M04), the STDAT core (M06), and the trust
engine (M07).

What it does
------------
    * Buffers incoming events and closes a "window" every N keystrokes (default
      50, per the spec's 50-keystroke inference window), or every T seconds, or
      whichever comes first (hybrid).
    * Aggregates the events in each window into a single numeric vector across
      all five sensor layers:
        - Layer A keyboard : dwell / flight / digraph timing statistics, typing
                             rhythm, key-category proportions, correction rate
        - Layer A mouse    : velocity / acceleration / curvature statistics,
                             jitter, linearity, click and scroll behaviour
        - Layer B gaze     : attention ratios, head-pose stability, gaze spread
        - Layer C acoustic : ambient dB statistics, relocation rate, and 13-dim
                             MFCC statistics (forward-compatible; see note below)
        - Layer D cognitive: app-switch rate + style, app-usage entropy,
                             clipboard frequency, ecosystem state
        - Layer E aura     : Wi-Fi presence/stability, Bluetooth device counts

Fixed-schema guarantee
----------------------
    Every emitted vector has EXACTLY `FEATURE_DIM` values in EXACTLY the order of
    `FEATURE_NAMES`, regardless of which layers were active. Absent layers become
    zeros plus a `<layer>_present` flag. `FEATURE_GROUPS` maps each layer to its
    slice of the vector so M06's STDAT can apply per-modality (spatial) attention.

Acoustic / MFCC note
--------------------
    M01 discards raw audio for privacy and emits only a dB level, so MFCCs cannot
    be recomputed here. This module:
      (1) reserves the 13 MFCC-mean + 13 MFCC-std slots and fills them only when
          an acoustic event carries an `mfcc` array (forward-compatible), and
      (2) provides `compute_mfcc_features()` (librosa) for M01/M10 to call where
          the raw audio briefly exists (compute-then-discard preserves privacy).
    Until then those slots are zero with `acoustic_mfcc_present = 0`.

Normalisation
-------------
    Absolute timings differ enormously between people, so raw features are
    z-scored per user. M02 emits RAW vectors and ships `FeatureNormalizer`;
    M08 (enrollment) fits it on the user's calibration data and M07 applies it at
    inference. The normaliser serialises to/from a plain dict for M03's vault.

Dependencies
------------
    pip install numpy            # required
    pip install librosa          # optional, only for MFCC utility
    pip install scipy            # optional

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import math
import logging
import argparse
from dataclasses import dataclass, field
from collections import deque, Counter
from typing import Optional, Callable, List, Dict, Any, Tuple

# --------------------------------------------------------------------------- #
# Dependencies                                                                #
# --------------------------------------------------------------------------- #
try:
    import numpy as np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

try:
    import librosa as _librosa
    _HAS_LIBROSA = True
except Exception:  # pragma: no cover
    _HAS_LIBROSA = False

try:
    import scipy  # noqa: F401  (listed in stack; reserved for future features)
    _HAS_SCIPY = True
except Exception:  # pragma: no cover
    _HAS_SCIPY = False

# --------------------------------------------------------------------------- #
# Pull the event schema from M01 (with standalone fallbacks for testing)      #
# --------------------------------------------------------------------------- #
try:
    from collector import SensorEvent, SensorLayer, SensorCollector  # type: ignore
    _HAS_M01 = True
except Exception:  # pragma: no cover
    try:
        from .collector import SensorEvent, SensorLayer, SensorCollector  # type: ignore
        _HAS_M01 = True
    except Exception:
        _HAS_M01 = False
        from enum import Enum

        class SensorLayer(str, Enum):  # minimal mirror of M01's enum
            KEYSTROKE = "A_keystroke"
            MOUSE = "A_mouse"
            GAZE = "B_gaze"
            ACOUSTIC = "C_acoustic"
            COGNITIVE = "D_cognitive"
            AURA = "E_aura"

        @dataclass
        class SensorEvent:  # minimal mirror of M01's dataclass
            ts_mono: float
            ts_wall: float
            layer: str
            type: str
            data: Dict[str, Any] = field(default_factory=dict)

        SensorCollector = None  # type: ignore


def get_logger(name: str = "neurolock.features") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        logger.addHandler(h)
        logger.setLevel(logging.INFO)
    return logger


_KEYSTROKE = SensorLayer.KEYSTROKE.value
_MOUSE = SensorLayer.MOUSE.value
_GAZE = SensorLayer.GAZE.value
_ACOUSTIC = SensorLayer.ACOUSTIC.value
_COGNITIVE = SensorLayer.COGNITIVE.value
_AURA = SensorLayer.AURA.value

# Tokens that count as a text correction (works in keycode/hashed modes and in a
# future M01 'erase' category; harmlessly 0 in pure category mode).
_ERASE_TOKENS = {"erase", "backspace", "delete", "vk8", "vk46"}
N_MFCC = 13


# --------------------------------------------------------------------------- #
# Configuration                                                               #
# --------------------------------------------------------------------------- #
@dataclass
class FeatureConfig:
    window_mode: str = "hybrid"        # "keystroke" | "time" | "hybrid"
    window_size: int = 50              # keystrokes per window (spec default)
    window_seconds: float = 12.0       # time cap per window (hybrid/time modes)
    window_overlap: float = 0.0        # 0..1 fraction of keystrokes retained
    max_output_windows: int = 512      # ring-buffer cap for emitted windows


# --------------------------------------------------------------------------- #
# Stats helpers (numpy, empty/NaN safe)                                        #
# --------------------------------------------------------------------------- #
def _arr(values: List[Any]) -> "np.ndarray":
    return np.asarray([v for v in values if v is not None], dtype=float)


def _mean(a: "np.ndarray") -> float:
    return float(np.mean(a)) if a.size else 0.0


def _std(a: "np.ndarray") -> float:
    return float(np.std(a)) if a.size else 0.0


def _median(a: "np.ndarray") -> float:
    return float(np.median(a)) if a.size else 0.0


def _min(a: "np.ndarray") -> float:
    return float(np.min(a)) if a.size else 0.0


def _max(a: "np.ndarray") -> float:
    return float(np.max(a)) if a.size else 0.0


def _pct(a: "np.ndarray", p: float) -> float:
    return float(np.percentile(a, p)) if a.size else 0.0


def _entropy(counts: List[float]) -> float:
    c = np.asarray(counts, dtype=float)
    total = c.sum()
    if total <= 0:
        return 0.0
    p = c[c > 0] / total
    return float(-(p * np.log(p)).sum())


# --------------------------------------------------------------------------- #
# MFCC utility (for M01/M10 to call where raw audio exists)                    #
# --------------------------------------------------------------------------- #
def compute_mfcc_features(audio: "np.ndarray", sr: int,
                          n_mfcc: int = N_MFCC) -> Optional[Tuple[List[float], List[float]]]:
    """Return (mean[n_mfcc], std[n_mfcc]) MFCC summaries for one audio window.

    Intended to be called *inside* M01's acoustic thread (audio discarded right
    after). Returns None if librosa is unavailable or the window is empty.
    """
    if not (_HAS_LIBROSA and _HAS_NUMPY):
        return None
    y = np.asarray(audio, dtype=float).reshape(-1)
    if y.size == 0:
        return None
    try:
        mfcc = _librosa.feature.mfcc(y=y, sr=sr, n_mfcc=n_mfcc)
        return mfcc.mean(axis=1).tolist(), mfcc.std(axis=1).tolist()
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Fixed feature schema (prefix -> ordered unprefixed keys)                     #
# --------------------------------------------------------------------------- #
_KS_KEYS = [
    "present", "count", "rate_hz",
    "dwell_mean", "dwell_std", "dwell_median", "dwell_min", "dwell_max",
    "dwell_p25", "dwell_p75",
    "flight_mean", "flight_std", "flight_median", "flight_min", "flight_max",
    "digraph_mean", "digraph_std",
    "prop_alpha", "prop_digit", "prop_punct", "prop_space", "prop_control",
    "correction_rate",
]
_MOUSE_KEYS = [
    "present", "move_count",
    "vel_mean", "vel_std", "vel_max",
    "accel_mean", "accel_std", "accel_max",
    "curv_mean", "curv_std", "curv_max",
    "jitter", "linearity",
    "click_count", "click_rate_hz", "click_dwell_mean", "click_dwell_std",
    "scroll_count",
]
_GAZE_KEYS = [
    "present", "face_present_ratio", "looking_ratio", "attention_ratio",
    "yaw_mean", "yaw_std", "pitch_mean", "pitch_std", "roll_std",
    "gaze_x_mean", "gaze_x_std", "presence_transition_rate",
]
_ACOUSTIC_KEYS = (
    ["present", "db_mean", "db_std", "db_min", "db_max", "db_range",
     "relocation_rate", "level_mean", "mfcc_present"]
    + [f"mfcc{i}_mean" for i in range(1, N_MFCC + 1)]
    + [f"mfcc{i}_std" for i in range(1, N_MFCC + 1)]
)
_COG_KEYS = [
    "present", "switch_count", "switch_rate_hz",
    "prop_alttab", "prop_click", "prop_other",
    "app_entropy", "unique_app_count", "clipboard_rate",
    "eco_present", "eco_distinct_proc", "eco_browser", "eco_editor",
]
_AURA_KEYS = [
    "present", "wifi_connected_ratio", "wifi_stable", "bt_count_mean", "bt_count_std",
]

LAYER_SCHEMA: Dict[str, List[str]] = {
    "ks": _KS_KEYS,
    "mouse": _MOUSE_KEYS,
    "gaze": _GAZE_KEYS,
    "acoustic": _ACOUSTIC_KEYS,
    "cog": _COG_KEYS,
    "aura": _AURA_KEYS,
}

FEATURE_NAMES: List[str] = []
FEATURE_GROUPS: Dict[str, Tuple[int, int]] = {}
_idx = 0
for _prefix, _keys in LAYER_SCHEMA.items():
    _start = _idx
    for _k in _keys:
        FEATURE_NAMES.append(f"{_prefix}_{_k}")
        _idx += 1
    FEATURE_GROUPS[_prefix] = (_start, _idx)
FEATURE_DIM = len(FEATURE_NAMES)


# --------------------------------------------------------------------------- #
# Per-layer feature extractors (each returns a dict of unprefixed keys)        #
# --------------------------------------------------------------------------- #
def _extract_keystroke(events: List[SensorEvent], duration_s: float) -> Dict[str, float]:
    ks = [e for e in events if e.type == "keystroke"]
    if not ks:
        return {"present": 0.0}
    dwell = _arr([e.data.get("dwell_ms") for e in ks])
    flight = _arr([e.data.get("flight_ms") for e in ks])
    tokens = [e.data.get("token") for e in ks]
    n = len(ks)
    counts = Counter(tokens)  # O(n); the previous set+list.count() was O(n*k)
    corrections = sum(counts[t] for t in _ERASE_TOKENS if t in counts)

    def prop(name: str) -> float:
        return counts.get(name, 0) / n if n else 0.0

    return {
        "present": 1.0,
        "count": float(n),
        "rate_hz": n / duration_s if duration_s > 0 else 0.0,
        "dwell_mean": _mean(dwell), "dwell_std": _std(dwell),
        "dwell_median": _median(dwell), "dwell_min": _min(dwell), "dwell_max": _max(dwell),
        "dwell_p25": _pct(dwell, 25), "dwell_p75": _pct(dwell, 75),
        "flight_mean": _mean(flight), "flight_std": _std(flight),
        "flight_median": _median(flight), "flight_min": _min(flight), "flight_max": _max(flight),
        "digraph_mean": _mean(flight), "digraph_std": _std(flight),
        "prop_alpha": prop("alpha"), "prop_digit": prop("digit"),
        "prop_punct": prop("punct"), "prop_space": prop("space"),
        "prop_control": prop("control"),
        "correction_rate": corrections / n if n else 0.0,
    }


def _extract_mouse(events: List[SensorEvent], duration_s: float) -> Dict[str, float]:
    moves = [e for e in events if e.type == "mouse_move"]
    clicks = [e for e in events if e.type == "mouse_click"]
    scrolls = [e for e in events if e.type == "mouse_scroll"]
    if not (moves or clicks or scrolls):
        return {"present": 0.0}

    vel = _arr([e.data.get("velocity_px_s") for e in moves])
    accel = _arr([e.data.get("accel_px_s2") for e in moves])
    turn = _arr([abs(e.data["turn_angle_deg"]) for e in moves
                 if e.data.get("turn_angle_deg") is not None])
    click_ups = [e for e in clicks if e.data.get("pressed") is False]
    click_dwell = _arr([e.data.get("dwell_ms") for e in click_ups])
    curv_mean = _mean(turn)

    return {
        "present": 1.0,
        "move_count": float(len(moves)),
        "vel_mean": _mean(vel), "vel_std": _std(vel), "vel_max": _max(vel),
        "accel_mean": _mean(accel), "accel_std": _std(accel), "accel_max": _max(accel),
        "curv_mean": curv_mean, "curv_std": _std(turn), "curv_max": _max(turn),
        "jitter": _std(turn),
        "linearity": 1.0 / (1.0 + curv_mean),  # high => straight/bot-like
        "click_count": float(len(click_ups)),
        "click_rate_hz": len(click_ups) / duration_s if duration_s > 0 else 0.0,
        "click_dwell_mean": _mean(click_dwell), "click_dwell_std": _std(click_dwell),
        "scroll_count": float(len(scrolls)),
    }


def _extract_gaze(events: List[SensorEvent], duration_s: float) -> Dict[str, float]:
    gz = [e for e in events if e.type == "gaze"]
    if not gz:
        return {"present": 0.0}
    present_flags = [1.0 if e.data.get("face_present") else 0.0 for e in gz]
    looking_flags = [1.0 if e.data.get("looking_at_screen") else 0.0 for e in gz]
    yaw = _arr([e.data.get("yaw_deg") for e in gz])
    pitch = _arr([e.data.get("pitch_deg") for e in gz])
    roll = _arr([e.data.get("roll_deg") for e in gz])
    gx = _arr([e.data.get("gaze_x") for e in gz])

    n_present = sum(present_flags)
    transitions = sum(1 for i in range(1, len(present_flags))
                      if present_flags[i] != present_flags[i - 1])

    return {
        "present": 1.0,
        "face_present_ratio": n_present / len(gz) if gz else 0.0,
        "looking_ratio": sum(looking_flags) / len(gz) if gz else 0.0,
        "attention_ratio": (sum(looking_flags) / n_present) if n_present > 0 else 0.0,
        "yaw_mean": _mean(yaw), "yaw_std": _std(yaw),
        "pitch_mean": _mean(pitch), "pitch_std": _std(pitch),
        "roll_std": _std(roll),
        "gaze_x_mean": _mean(gx), "gaze_x_std": _std(gx),
        "presence_transition_rate": transitions / duration_s if duration_s > 0 else 0.0,
    }


def _extract_acoustic(events: List[SensorEvent], duration_s: float) -> Dict[str, float]:
    ac = [e for e in events if e.type == "acoustic"]
    if not ac:
        return {"present": 0.0}
    db = _arr([e.data.get("db_fs") for e in ac])
    level = _arr([e.data.get("level_0_100") for e in ac])
    reloc = [1.0 if e.data.get("relocation_flag") else 0.0 for e in ac]

    out = {
        "present": 1.0,
        "db_mean": _mean(db), "db_std": _std(db),
        "db_min": _min(db), "db_max": _max(db),
        "db_range": (_max(db) - _min(db)) if db.size else 0.0,
        "relocation_rate": sum(reloc) / len(ac) if ac else 0.0,
        "level_mean": _mean(level),
        "mfcc_present": 0.0,
    }
    # Forward-compatible: aggregate MFCCs if M01 ever attaches them.
    mfcc_rows = [e.data.get("mfcc") for e in ac
                 if isinstance(e.data.get("mfcc"), (list, tuple)) and len(e.data["mfcc"]) == N_MFCC]
    if mfcc_rows:
        m = np.asarray(mfcc_rows, dtype=float)
        means = m.mean(axis=0)
        stds = m.std(axis=0)
        out["mfcc_present"] = 1.0
        for i in range(N_MFCC):
            out[f"mfcc{i + 1}_mean"] = float(means[i])
            out[f"mfcc{i + 1}_std"] = float(stds[i])
    return out


def _extract_cognitive(events: List[SensorEvent], duration_s: float) -> Dict[str, float]:
    switches = [e for e in events if e.type == "app_switch"]
    clips = [e for e in events if e.type == "clipboard"]
    ecos = [e for e in events if e.type == "ecosystem"]
    if not (switches or clips or ecos):
        return {"present": 0.0}

    methods = [e.data.get("switch_method") for e in switches]
    cats = [e.data.get("app_category") for e in switches]
    n_sw = len(switches)

    def mprop(name: str) -> float:
        return methods.count(name) / n_sw if n_sw else 0.0

    cat_counts = Counter(cats) if cats else {}

    out = {
        "present": 1.0,
        "switch_count": float(n_sw),
        "switch_rate_hz": n_sw / duration_s if duration_s > 0 else 0.0,
        "prop_alttab": mprop("alt_tab"), "prop_click": mprop("click"),
        "prop_other": mprop("other"),
        "app_entropy": _entropy(list(cat_counts.values())) if cat_counts else 0.0,
        "unique_app_count": float(len({e.data.get("app_hash") for e in switches})),
        "clipboard_rate": len(clips) / duration_s if duration_s > 0 else 0.0,
        "eco_present": 0.0, "eco_distinct_proc": 0.0,
        "eco_browser": 0.0, "eco_editor": 0.0,
    }
    if ecos:
        latest = ecos[-1].data
        presence = latest.get("category_presence", {}) or {}
        out["eco_present"] = 1.0
        out["eco_distinct_proc"] = float(latest.get("distinct_process_count", 0) or 0)
        out["eco_browser"] = 1.0 if presence.get("browser") else 0.0
        out["eco_editor"] = 1.0 if presence.get("editor") else 0.0
    return out


def _extract_aura(events: List[SensorEvent], duration_s: float) -> Dict[str, float]:
    wifi = [e for e in events if e.type == "wifi"]
    bt = [e for e in events if e.type == "bluetooth"]
    if not (wifi or bt):
        return {"present": 0.0}

    connected = [1.0 if e.data.get("connected") else 0.0 for e in wifi]
    ssid_hashes = {e.data.get("ssid_hash") for e in wifi if e.data.get("ssid_hash")}
    bt_counts = _arr([e.data.get("device_count") for e in bt])

    return {
        "present": 1.0,
        "wifi_connected_ratio": (sum(connected) / len(wifi)) if wifi else 0.0,
        "wifi_stable": 1.0 if len(ssid_hashes) <= 1 else 0.0,
        "bt_count_mean": _mean(bt_counts),
        "bt_count_std": _std(bt_counts),
    }


_EXTRACTORS = {
    "ks": _extract_keystroke,
    "mouse": _extract_mouse,
    "gaze": _extract_gaze,
    "acoustic": _extract_acoustic,
    "cog": _extract_cognitive,
    "aura": _extract_aura,
}


# --------------------------------------------------------------------------- #
# Output window object                                                        #
# --------------------------------------------------------------------------- #
@dataclass
class FeatureWindow:
    ts_start: float
    ts_end: float
    duration_s: float
    n_keystrokes: int
    n_events: int
    vector: "np.ndarray"            # shape (FEATURE_DIM,), float32
    feature_names: List[str] = field(default_factory=lambda: FEATURE_NAMES)

    def as_named(self) -> Dict[str, float]:
        return {name: float(val) for name, val in zip(self.feature_names, self.vector)}


# --------------------------------------------------------------------------- #
# Per-user normaliser                                                         #
# --------------------------------------------------------------------------- #
class FeatureNormalizer:
    """Z-score normaliser. Fit on a user's enrollment windows (M08), applied at
    inference (M07). Serialises to a plain dict for storage via M03."""

    def __init__(self) -> None:
        self.mean: Optional["np.ndarray"] = None
        self.std: Optional["np.ndarray"] = None

    def fit(self, vectors: List["np.ndarray"]) -> "FeatureNormalizer":
        X = np.vstack([np.asarray(v, dtype=float) for v in vectors])
        self.mean = X.mean(axis=0)
        self.std = X.std(axis=0)
        self.std[self.std < 1e-8] = 1.0  # guard constant columns
        return self

    def transform(self, vector: "np.ndarray") -> "np.ndarray":
        if self.mean is None or self.std is None:
            return np.asarray(vector, dtype=np.float32)
        return ((np.asarray(vector, dtype=float) - self.mean) / self.std).astype(np.float32)

    def fit_transform(self, vectors: List["np.ndarray"]) -> List["np.ndarray"]:
        self.fit(vectors)
        return [self.transform(v) for v in vectors]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mean": self.mean.tolist() if self.mean is not None else None,
            "std": self.std.tolist() if self.std is not None else None,
            "dim": FEATURE_DIM,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "FeatureNormalizer":
        obj = cls()
        if d.get("mean") is not None:
            obj.mean = np.asarray(d["mean"], dtype=float)
        if d.get("std") is not None:
            obj.std = np.asarray(d["std"], dtype=float)
        return obj


# --------------------------------------------------------------------------- #
# Feature extractor (windowing state machine)                                  #
# --------------------------------------------------------------------------- #
class FeatureExtractor:
    """Incrementally windows the M01 event stream into feature vectors.

    Feed it events via `process_event` (e.g. subscribed to a live collector) or
    `process_batch` (from `collector.buffer.drain()`). Completed windows are
    delivered to `on_window` and also retained in `self.windows`.
    """

    def __init__(self, config: Optional[FeatureConfig] = None,
                 on_window: Optional[Callable[[FeatureWindow], None]] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        if not _HAS_NUMPY:
            raise RuntimeError("FeatureExtractor requires numpy (pip install numpy)")
        self._cfg = config or FeatureConfig()
        self._on_window = on_window
        self._log = logger or get_logger()
        self._window: deque = deque()
        self._ks_count = 0
        self._window_start: Optional[float] = None
        self.windows: deque = deque(maxlen=self._cfg.max_output_windows)

    # -- ingestion ------------------------------------------------------------
    def process_event(self, event: SensorEvent) -> None:
        if not self._window:
            self._window_start = event.ts_mono
        self._window.append(event)
        if event.layer == _KEYSTROKE and event.type == "keystroke":
            self._ks_count += 1
        self._maybe_close(event.ts_mono)

    def process_batch(self, events: List[SensorEvent]) -> None:
        for ev in events:
            self.process_event(ev)

    def connect(self, collector: "SensorCollector") -> None:
        """Subscribe this extractor to a live M01 collector."""
        collector.subscribe(self.process_event)

    def flush(self) -> Optional[FeatureWindow]:
        """Force-close the current (partial) window. Useful for a time-driven
        external trigger when the user has gone idle."""
        if self._window:
            now = self._window[-1].ts_mono
            return self._close_window(now)
        return None

    # -- windowing ------------------------------------------------------------
    def _maybe_close(self, now_mono: float) -> None:
        mode = self._cfg.window_mode
        close = False
        if mode in ("keystroke", "hybrid") and self._ks_count >= self._cfg.window_size:
            close = True
        if (mode in ("time", "hybrid") and self._window_start is not None
                and (now_mono - self._window_start) >= self._cfg.window_seconds):
            close = True
        if close:
            self._close_window(now_mono)

    def _close_window(self, now_mono: float) -> Optional[FeatureWindow]:
        events = list(self._window)
        if not events:
            return None
        fw = self._build_window(events)

        # reset, retaining a keystroke tail if overlap is configured
        retained: List[SensorEvent] = []
        if self._cfg.window_overlap > 0 and self._cfg.window_size > 0:
            keep_n = int(self._cfg.window_size * self._cfg.window_overlap)
            ks_events = [e for e in events if e.layer == _KEYSTROKE and e.type == "keystroke"]
            if keep_n > 0 and len(ks_events) > keep_n:
                cutoff = ks_events[-keep_n].ts_mono
                retained = [e for e in events if e.ts_mono >= cutoff]
        self._window = deque(retained)
        self._ks_count = sum(1 for e in retained
                             if e.layer == _KEYSTROKE and e.type == "keystroke")
        self._window_start = retained[0].ts_mono if retained else None

        self.windows.append(fw)
        if self._on_window is not None:
            try:
                self._on_window(fw)
            except Exception as exc:  # a bad consumer must not break extraction
                self._log.debug("on_window consumer error (%s)", exc)
        return fw

    def _build_window(self, events: List[SensorEvent]) -> FeatureWindow:
        ts_start = min(e.ts_mono for e in events)
        ts_end = max(e.ts_mono for e in events)
        duration = max(ts_end - ts_start, 1e-6)
        n_ks = sum(1 for e in events if e.layer == _KEYSTROKE and e.type == "keystroke")

        # group events by layer once
        by_layer: Dict[str, List[SensorEvent]] = {}
        for e in events:
            by_layer.setdefault(e.layer, []).append(e)

        layer_of_prefix = {
            "ks": _KEYSTROKE, "mouse": _MOUSE, "gaze": _GAZE,
            "acoustic": _ACOUSTIC, "cog": _COGNITIVE, "aura": _AURA,
        }
        per_layer: Dict[str, Dict[str, float]] = {}
        for prefix, extractor in _EXTRACTORS.items():
            layer_events = by_layer.get(layer_of_prefix[prefix], [])
            per_layer[prefix] = extractor(layer_events, duration)

        vector = self._assemble(per_layer)
        return FeatureWindow(
            ts_start=ts_start, ts_end=ts_end, duration_s=duration,
            n_keystrokes=n_ks, n_events=len(events), vector=vector,
        )

    @staticmethod
    def _assemble(per_layer: Dict[str, Dict[str, float]]) -> "np.ndarray":
        vec: List[float] = []
        for prefix, keys in LAYER_SCHEMA.items():
            d = per_layer.get(prefix, {})
            for k in keys:
                v = d.get(k, 0.0)
                if v is None or (isinstance(v, float) and math.isnan(v)):
                    v = 0.0
                vec.append(float(v))
        return np.asarray(vec, dtype=np.float32)


# --------------------------------------------------------------------------- #
# Synthetic event generator (for offline testing without hardware)            #
# --------------------------------------------------------------------------- #
def _synthetic_events(n_keystrokes: int = 120, seed: int = 7) -> List[SensorEvent]:
    """Generate a plausible mixed-layer event stream for self-testing."""
    rng = np.random.default_rng(seed)
    events: List[SensorEvent] = []
    t = 1000.0
    wall = 1_700_000_000.0
    tokens = (["alpha"] * 6 + ["space", "digit", "punct", "control"])
    last_release = None

    for i in range(n_keystrokes):
        press = t + float(rng.uniform(0.05, 0.25))
        dwell = float(rng.uniform(60, 140))
        release = press + dwell / 1000.0
        flight = None if last_release is None else (press - last_release) * 1000.0
        tok = tokens[rng.integers(len(tokens))]
        events.append(SensorEvent(release, wall, _KEYSTROKE, "keystroke",
                                  {"token": tok,
                                   "dwell_ms": round(dwell, 2),
                                   "flight_ms": round(flight, 2) if flight else None,
                                   "digraph": [None, tok]}))
        last_release = release
        t = release

        # interleave a mouse move every other keystroke
        if i % 2 == 0:
            events.append(SensorEvent(t + 0.01, wall, _MOUSE, "mouse_move",
                                      {"velocity_px_s": float(rng.uniform(50, 800)),
                                       "accel_px_s2": float(rng.uniform(-200, 200)),
                                       "distance_px": float(rng.uniform(2, 40)),
                                       "dt_ms": 30.0,
                                       "turn_angle_deg": float(rng.uniform(-90, 90))}))
        # occasional click, gaze, acoustic, switch
        if i % 15 == 0:
            events.append(SensorEvent(t + 0.02, wall, _MOUSE, "mouse_click",
                                      {"button": "left", "pressed": False,
                                       "dwell_ms": float(rng.uniform(40, 120))}))
        if i % 5 == 0:
            events.append(SensorEvent(t + 0.03, wall, _GAZE, "gaze",
                                      {"face_present": True,
                                       "looking_at_screen": bool(rng.random() > 0.2),
                                       "yaw_deg": float(rng.uniform(-20, 20)),
                                       "pitch_deg": float(rng.uniform(-15, 15)),
                                       "roll_deg": float(rng.uniform(-10, 10)),
                                       "gaze_x": float(rng.uniform(-1, 1))}))
        if i % 20 == 0:
            events.append(SensorEvent(t + 0.04, wall, _ACOUSTIC, "acoustic",
                                      {"db_fs": float(rng.uniform(-60, -25)),
                                       "level_0_100": float(rng.uniform(30, 70)),
                                       "delta_db": float(rng.uniform(-5, 5)),
                                       "relocation_flag": False}))
        if i % 25 == 0:
            events.append(SensorEvent(t + 0.05, wall, _COGNITIVE, "app_switch",
                                      {"app_hash": f"h{rng.integers(0, 4)}",
                                       "app_category": ["browser", "editor", "terminal"][rng.integers(3)],
                                       "switch_method": ["alt_tab", "click", "other"][rng.integers(3)]}))

    # a couple of context events
    events.append(SensorEvent(t + 0.1, wall, _COGNITIVE, "ecosystem",
                              {"distinct_process_count": 87,
                               "category_presence": {"browser": True, "editor": True},
                               "set_fingerprint": "abc123"}))
    events.append(SensorEvent(t + 0.1, wall, _AURA, "wifi",
                              {"connected": True, "ssid_hash": "wifi9a"}))
    events.append(SensorEvent(t + 0.1, wall, _AURA, "bluetooth",
                              {"device_count": 3, "device_hashes": ["a", "b", "c"]}))
    events.sort(key=lambda e: e.ts_mono)
    return events


# --------------------------------------------------------------------------- #
# Demo / self-test                                                            #
# --------------------------------------------------------------------------- #
def _demo_synthetic() -> None:
    logger = get_logger()
    print("\n" + "=" * 70)
    print(" NeuroLock M02 - Feature Extractor  (synthetic self-test)")
    print(f" Feature vector dimension: {FEATURE_DIM}")
    print(" Layer slices:", {k: v for k, v in FEATURE_GROUPS.items()})
    print("=" * 70 + "\n")

    produced: List[FeatureWindow] = []

    def on_window(fw: FeatureWindow) -> None:
        produced.append(fw)
        named = fw.as_named()
        print(f"  window: {fw.n_keystrokes} keystrokes, {fw.n_events} events, "
              f"{fw.duration_s:.2f}s, dim={fw.vector.shape[0]}")
        print(f"     ks_dwell_mean={named['ks_dwell_mean']:.1f}ms  "
              f"ks_rate_hz={named['ks_rate_hz']:.2f}  "
              f"mouse_curv_mean={named['mouse_curv_mean']:.1f}  "
              f"mouse_linearity={named['mouse_linearity']:.2f}")
        print(f"     gaze_looking_ratio={named['gaze_looking_ratio']:.2f}  "
              f"cog_prop_alttab={named['cog_prop_alttab']:.2f}  "
              f"aura_wifi_connected_ratio={named['aura_wifi_connected_ratio']:.2f}  "
              f"acoustic_mfcc_present={named['acoustic_mfcc_present']:.0f}")

    extractor = FeatureExtractor(
        config=FeatureConfig(window_mode="keystroke", window_size=50),
        on_window=on_window, logger=logger,
    )
    events = _synthetic_events(n_keystrokes=120)
    print(f"  feeding {len(events)} synthetic events...\n")
    extractor.process_batch(events)
    extractor.flush()  # close the trailing partial window

    # validate fixed-length guarantee
    assert all(fw.vector.shape[0] == FEATURE_DIM for fw in produced), "vector length drift!"

    # demonstrate per-user normalisation
    if produced:
        normalizer = FeatureNormalizer().fit([fw.vector for fw in produced])
        z = normalizer.transform(produced[0].vector)
        print(f"\n  normaliser fit on {len(produced)} windows; "
              f"z-scored vector mean={float(z.mean()):.3f}, std={float(z.std()):.3f}")
        print(f"  serialised normaliser keys: {list(normalizer.to_dict().keys())}")

    print("\n" + "-" * 70)
    print(f"  produced {len(produced)} feature window(s); all dim={FEATURE_DIM}  [OK]")
    print("-" * 70 + "\n")


def _demo_live(duration_s: Optional[float]) -> None:  # pragma: no cover
    if not _HAS_M01 or SensorCollector is None:
        print("Live mode needs collector.py (M01) importable on the path.")
        return
    logger = get_logger()
    collector = SensorCollector(logger=logger)
    extractor = FeatureExtractor(
        config=FeatureConfig(window_mode="hybrid", window_size=50, window_seconds=12.0),
        on_window=lambda fw: print(f"  feature window: {fw.n_keystrokes} ks, "
                                   f"{fw.n_events} events, dim={fw.vector.shape[0]}"),
        logger=logger,
    )
    extractor.connect(collector)
    print("\n  Live M01 -> M02 pipeline. Type/move/look around. Ctrl+C to stop.\n")
    import time
    collector.start()
    try:
        start = time.time()
        while True:
            time.sleep(1.0)
            if duration_s is not None and (time.time() - start) >= duration_s:
                break
    except KeyboardInterrupt:
        pass
    finally:
        collector.stop()
        extractor.flush()
        print(f"\n  produced {len(extractor.windows)} window(s).\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NeuroLock M02 feature extractor")
    parser.add_argument("--live", action="store_true",
                        help="attach to a live M01 collector (needs hardware)")
    parser.add_argument("--duration", type=float, default=None,
                        help="auto-stop live mode after N seconds")
    args = parser.parse_args()
    if args.live:
        _demo_live(args.duration)
    else:
        _demo_synthetic()
