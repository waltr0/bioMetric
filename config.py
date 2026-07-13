"""
NeuroLock - Module M04 (part 1 of 2): Central Configuration (config.py)
=======================================================================

The single source of truth for every tunable in NeuroLock. All modules import
their settings from here, so changing the lock threshold, the trust decay rate
lambda, a sensor sampling rate, or a file path is a configuration edit -- never a
code change scattered across modules.

Design
------
    * Plain stdlib dataclasses (no third-party dependency). The blueprint named
      pydantic, but a config core that *every* module imports must not be exposed
      to a dependency's major-version churn (e.g. pydantic v1 -> v2 moved
      BaseSettings out to a separate package). Dataclasses give typed defaults,
      JSON load/save, environment overrides, and validation with zero deps.
    * Nested sections, one per concern: paths, collector (M01), features (M02),
      vault (M03), trust/DPTM (M07), model (M05/M06), enrollment (M08),
      drift (M09), acoustic_defense (M10), liveness (M11), ghosttrace (M13),
      firebase (M15), tpm (M17), logging, meta.
    * The collector/features/vault sections mirror the field names of M01/M02/M03
      exactly, so a module can be handed `config.collector` directly.
    * Load order: built-in defaults -> JSON file (if present) -> environment
      overrides -> derive paths -> validate.

Environment overrides
---------------------
    Prefix `NEUROLOCK_`, section and field joined by `__`. Example:
        NEUROLOCK_TRUST__LOCK_THRESHOLD=0.4
        NEUROLOCK_COLLECTOR__GAZE_FPS=2.0
        NEUROLOCK_LOGGING__LEVEL=DEBUG

Usage
-----
    from config import get_config
    cfg = get_config()                  # loaded once, cached
    if score < cfg.trust.lock_threshold: ...
    collector = SensorCollector(config=cfg.collector)   # drop-in for M01

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import os
import json
import logging
import platform
import threading
from dataclasses import dataclass, field, asdict, fields, is_dataclass
from typing import Any, Dict, List, Optional

CONFIG_VERSION = 1


def _default_state_dir() -> str:
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NeuroLock")
    return os.path.join(os.path.expanduser("~"), ".neurolock")


def default_config_path() -> str:
    return os.path.join(_default_state_dir(), "config.json")


# --------------------------------------------------------------------------- #
# Sections                                                                    #
# --------------------------------------------------------------------------- #
@dataclass
class PathsConfig:
    state_dir: str = field(default_factory=_default_state_dir)
    vault_dir: str = ""        # derived: <state>/vault
    log_dir: str = ""          # derived: <state>/logs
    model_dir: str = ""        # derived: <state>/models
    audit_path: str = ""       # derived: <state>/logs/audit.nlog


@dataclass
class CollectorConfig:
    """Mirrors M01 collector.CollectorConfig (drop-in)."""
    buffer_size: int = 20000
    enable_keystroke: bool = True
    enable_mouse: bool = True
    enable_gaze: bool = True
    enable_acoustic: bool = True
    enable_cognitive: bool = True
    enable_aura: bool = True
    key_privacy_mode: str = "category"     # category | hashed | keycode
    capture_window_title: bool = False
    mouse_min_interval_s: float = 0.03
    gaze_fps: float = 4.0
    gaze_camera_index: int = 0
    head_yaw_threshold_deg: float = 25.0
    head_pitch_threshold_deg: float = 20.0
    acoustic_interval_s: float = 3.0
    acoustic_window_s: float = 0.25
    acoustic_samplerate: int = 16000
    acoustic_relocation_delta_db: float = 12.0
    cognitive_poll_interval_s: float = 0.5
    ecosystem_snapshot_interval_s: float = 30.0
    switch_attribution_window_s: float = 0.6
    aura_wifi_interval_s: float = 20.0
    aura_bt_interval_s: float = 60.0
    aura_bt_scan_timeout_s: float = 4.0
    salt_path: str = ""        # derived; vault is preferred at runtime


@dataclass
class FeaturesConfig:
    """Mirrors M02 feature_extractor.FeatureConfig (drop-in)."""
    window_mode: str = "hybrid"            # keystroke | time | hybrid
    window_size: int = 50
    window_seconds: float = 12.0
    window_overlap: float = 0.0
    max_output_windows: int = 512


@dataclass
class VaultConfig:
    """Mirrors M03 vault.VaultConfig (drop-in)."""
    vault_dir: str = ""        # derived from paths
    iterations: int = 600_000
    overwrite_passes: int = 1


@dataclass
class TrustConfig:
    """M07 Dynamic Probability Trust Model: T(t) = T_inst * e^(-lambda*dt) + alpha(C_Aura)."""
    initial_trust: float = 1.0
    trust_min: float = 0.0
    trust_max: float = 1.0
    lock_threshold: float = 0.35           # lock the workstation below this
    warn_threshold: float = 0.55           # warn / step-up below this
    lambda_base: float = 0.05              # base trust decay per second
    lambda_highrisk_multiplier: float = 3.0  # faster decay in high-risk apps
    alpha_wifi: float = 0.10               # trust bonus for a known Wi-Fi
    alpha_bluetooth: float = 0.08          # trust bonus for a known BT device
    alpha_max: float = 0.20                # cap on the aura bonus
    reinforce_on_match: float = 0.15       # trust gained when biometrics match
    poll_interval_s: float = 1.0
    high_risk_app_categories: List[str] = field(default_factory=lambda: ["terminal", "office"])


@dataclass
class ModelConfig:
    """M05 baseline + M06 STDAT."""
    baseline_if_contamination: float = 0.05   # Isolation Forest
    baseline_ocsvm_nu: float = 0.05           # One-Class SVM
    stdat_embed_dim: int = 64
    stdat_n_heads: int = 4
    stdat_n_layers: int = 2
    stdat_dropout: float = 0.1
    stdat_sequence_length: int = 20           # windows in the temporal attention
    stdat_learning_rate: float = 1e-3
    stdat_batch_size: int = 32
    triplet_margin: float = 1.0
    device: str = "auto"                      # auto | cpu | cuda
    inference_target_ms: float = 50.0         # latency budget (M18 validates)


@dataclass
class EnrollmentConfig:
    """M08 cold-start / 3-phase calibration."""
    passive_days: float = 1.0                 # Phase 1: log only
    semiactive_days: float = 3.0              # Phase 2: warn only (ends ~day 4)
    calibration_min_days: float = 3.0         # spec: 3-7 day calibration
    calibration_max_days: float = 7.0
    min_windows_for_training: int = 200
    variance_multiplier_min: float = 1.0      # accessibility: widen thresholds
    variance_multiplier_max: float = 2.5


@dataclass
class DriftConfig:
    """M09 continual learning (Elastic Weight Consolidation)."""
    ewc_lambda: float = 0.4                    # EWC regularisation strength
    replay_buffer_size: int = 200
    micro_calibration_interval_hours: float = 24.0
    fisher_samples: int = 100


@dataclass
class AcousticDefenseConfig:
    """M10 acoustic-keystroke triplet defence (gated until M01 emits MFCCs)."""
    enabled: bool = True
    triplet_margin: float = 1.0
    liveness_threshold: float = 0.5


@dataclass
class LivenessConfig:
    """M11 behavioural anti-spoof (bot / synthetic input detection)."""
    enabled: bool = True
    linearity_threshold: float = 0.85          # above => suspiciously straight
    min_jitter: float = 2.0                    # below => suspiciously smooth
    max_superhuman_rate_hz: float = 18.0       # keystroke rate above human plausibility


@dataclass
class GhostTraceConfig:
    """M13 anti-theft (OFF by default; consent-gated by M14)."""
    enabled: bool = False
    normal_ping_interval_s: float = 300.0
    stolen_ping_interval_s: float = 17.0       # spec: 15-20s
    webcam_capture_on_stolen: bool = True      # consent-gated
    geolocation_provider: str = "mozilla"      # Mozilla Location Services
    watchdog_heartbeat_s: float = 10.0


@dataclass
class FirebaseConfig:
    """M15 cloud bridge (OFF by default)."""
    enabled: bool = False
    database_url: str = ""
    credentials_path: str = ""
    sync_interval_s: float = 5.0
    offline_queue_path: str = ""               # derived: <state>/firebase_queue.sqlite


@dataclass
class TPMConfig:
    """M17 hardware attestation (OFF by default)."""
    enabled: bool = False
    pcr_indices: List[int] = field(default_factory=lambda: [0, 1, 2, 3, 7])
    attestation_interval_s: float = 600.0


@dataclass
class LoggingConfig:
    level: str = "INFO"                        # console level
    console: bool = True
    file: bool = True
    file_level: str = "DEBUG"
    max_bytes: int = 5_000_000                 # 5 MB per log file
    backup_count: int = 5
    fmt: str = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    audit_enabled: bool = True
    audit_encrypt: bool = True
    audit_path: str = ""                       # derived from paths
    audit_allow_plaintext_fallback: bool = False


@dataclass
class MetaConfig:
    config_version: int = CONFIG_VERSION
    profile_name: str = "default"
    build_target: str = "2026-ready"


# --------------------------------------------------------------------------- #
# Master config                                                               #
# --------------------------------------------------------------------------- #
@dataclass
class NeuroLockConfig:
    paths: PathsConfig = field(default_factory=PathsConfig)
    collector: CollectorConfig = field(default_factory=CollectorConfig)
    features: FeaturesConfig = field(default_factory=FeaturesConfig)
    vault: VaultConfig = field(default_factory=VaultConfig)
    trust: TrustConfig = field(default_factory=TrustConfig)
    model: ModelConfig = field(default_factory=ModelConfig)
    enrollment: EnrollmentConfig = field(default_factory=EnrollmentConfig)
    drift: DriftConfig = field(default_factory=DriftConfig)
    acoustic_defense: AcousticDefenseConfig = field(default_factory=AcousticDefenseConfig)
    liveness: LivenessConfig = field(default_factory=LivenessConfig)
    ghosttrace: GhostTraceConfig = field(default_factory=GhostTraceConfig)
    firebase: FirebaseConfig = field(default_factory=FirebaseConfig)
    tpm: TPMConfig = field(default_factory=TPMConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    meta: MetaConfig = field(default_factory=MetaConfig)

    # -- derivation -----------------------------------------------------------
    def derive_paths(self) -> "NeuroLockConfig":
        """Fill empty derived paths from `paths.state_dir` and mirror shared
        paths into the sections that need them."""
        p = self.paths
        if not p.vault_dir:
            p.vault_dir = os.path.join(p.state_dir, "vault")
        if not p.log_dir:
            p.log_dir = os.path.join(p.state_dir, "logs")
        if not p.model_dir:
            p.model_dir = os.path.join(p.state_dir, "models")
        if not p.audit_path:
            p.audit_path = os.path.join(p.log_dir, "audit.nlog")

        if not self.collector.salt_path:
            self.collector.salt_path = os.path.join(p.state_dir, "device_salt.bin")
        if not self.vault.vault_dir:
            self.vault.vault_dir = p.vault_dir
        if not self.logging.audit_path:
            self.logging.audit_path = p.audit_path
        if not self.firebase.offline_queue_path:
            self.firebase.offline_queue_path = os.path.join(p.state_dir, "firebase_queue.sqlite")
        return self

    def ensure_dirs(self) -> None:
        """Create the runtime directories if missing."""
        for d in (self.paths.state_dir, self.paths.vault_dir,
                  self.paths.log_dir, self.paths.model_dir):
            try:
                os.makedirs(d, exist_ok=True)
            except Exception:
                pass

    # -- (de)serialisation ----------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def save(self, path: Optional[str] = None) -> str:
        """Atomically persist the config. A crash or a concurrent reader mid-write
        can never observe a truncated file (temp + fsync + os.replace), so
        ``load()`` will not silently fall back to defaults on a torn write."""
        path = path or default_config_path()
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        data = json.dumps(self.to_dict(), indent=2).encode("utf-8")
        tmp = f"{path}.tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)  # atomic on Windows and POSIX
        return path

    def _merge_dict(self, data: Dict[str, Any]) -> None:
        for section_name, section_val in data.items():
            section = getattr(self, section_name, None)
            if section is None or not is_dataclass(section) or not isinstance(section_val, dict):
                continue
            valid = {f.name for f in fields(section)}
            for k, v in section_val.items():
                if k in valid:
                    setattr(section, k, v)

    # -- environment overrides ------------------------------------------------
    @staticmethod
    def _coerce(text: str, current: Any) -> Any:
        if isinstance(current, bool):
            return text.strip().lower() in ("1", "true", "yes", "on")
        if isinstance(current, int) and not isinstance(current, bool):
            return int(text)
        if isinstance(current, float):
            return float(text)
        if isinstance(current, list):
            items = [x.strip() for x in text.split(",") if x.strip()]
            if current and isinstance(current[0], int):
                return [int(x) for x in items]
            return items
        return text

    def _apply_env(self, prefix: str = "NEUROLOCK_") -> None:
        for env_key, env_val in os.environ.items():
            if not env_key.startswith(prefix) or "__" not in env_key:
                continue
            body = env_key[len(prefix):]
            section_name, _, field_name = body.partition("__")
            section = getattr(self, section_name.lower(), None)
            if section is None or not is_dataclass(section):
                continue
            fname = field_name.lower()
            if not hasattr(section, fname):
                continue
            try:
                setattr(section, fname, self._coerce(env_val, getattr(section, fname)))
            except Exception:
                pass

    # -- validation -----------------------------------------------------------
    def validate(self) -> "NeuroLockConfig":
        errs: List[str] = []

        def in01(name: str, val: float) -> None:
            if not (0.0 <= val <= 1.0):
                errs.append(f"{name} must be in [0,1], got {val}")

        def positive(name: str, val: float) -> None:
            if val <= 0:
                errs.append(f"{name} must be > 0, got {val}")

        t = self.trust
        in01("trust.lock_threshold", t.lock_threshold)
        in01("trust.warn_threshold", t.warn_threshold)
        in01("trust.initial_trust", t.initial_trust)
        in01("trust.reinforce_on_match", t.reinforce_on_match)
        if t.warn_threshold < t.lock_threshold:
            errs.append("trust.warn_threshold must be >= trust.lock_threshold")
        if t.lambda_base < 0:
            errs.append("trust.lambda_base must be >= 0")
        if t.alpha_max < 0:
            errs.append("trust.alpha_max must be >= 0")
        positive("trust.poll_interval_s", t.poll_interval_s)

        positive("collector.gaze_fps", self.collector.gaze_fps)
        positive("collector.acoustic_interval_s", self.collector.acoustic_interval_s)
        positive("collector.acoustic_samplerate", self.collector.acoustic_samplerate)
        if self.collector.key_privacy_mode not in ("category", "hashed", "keycode"):
            errs.append("collector.key_privacy_mode must be category|hashed|keycode")

        if self.features.window_mode not in ("keystroke", "time", "hybrid"):
            errs.append("features.window_mode must be keystroke|time|hybrid")
        positive("features.window_size", self.features.window_size)
        if not (0.0 <= self.features.window_overlap < 1.0):
            errs.append("features.window_overlap must be in [0,1)")

        positive("vault.iterations", self.vault.iterations)

        in01("model.baseline_if_contamination", self.model.baseline_if_contamination)
        in01("model.baseline_ocsvm_nu", self.model.baseline_ocsvm_nu)
        positive("model.stdat_embed_dim", self.model.stdat_embed_dim)
        positive("model.stdat_n_heads", self.model.stdat_n_heads)
        # Guard the modulo: positive() only *records* an error for n_heads <= 0,
        # it does not short-circuit, so this line would raise ZeroDivisionError
        # (masking the real validation message) when n_heads == 0.
        if self.model.stdat_n_heads > 0 and self.model.stdat_embed_dim % self.model.stdat_n_heads != 0:
            errs.append("model.stdat_embed_dim must be divisible by model.stdat_n_heads")
        positive("model.stdat_sequence_length", self.model.stdat_sequence_length)
        if self.model.device not in ("auto", "cpu", "cuda"):
            errs.append("model.device must be auto|cpu|cuda")

        e = self.enrollment
        if e.calibration_max_days < e.calibration_min_days:
            errs.append("enrollment.calibration_max_days must be >= calibration_min_days")
        if e.variance_multiplier_max < e.variance_multiplier_min:
            errs.append("enrollment.variance_multiplier_max must be >= variance_multiplier_min")

        if self.logging.level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            errs.append("logging.level must be a valid level name")

        if errs:
            raise ValueError("Invalid NeuroLock configuration:\n  - " + "\n  - ".join(errs))
        return self

    # -- factory --------------------------------------------------------------
    @classmethod
    def load(cls, path: Optional[str] = None, apply_env: bool = True,
             validate: bool = True) -> "NeuroLockConfig":
        cfg = cls()
        load_path = path or default_config_path()
        if os.path.exists(load_path):
            try:
                with open(load_path, "r") as fh:
                    cfg._merge_dict(json.load(fh))
            except (OSError, ValueError) as exc:
                # A corrupt/partial config must NOT be discarded silently: for a
                # security product, reverting to defaults can quietly disable
                # protections. Surface it loudly, then fall back to defaults so
                # the service can still start. (ValueError covers JSONDecodeError.)
                logging.getLogger("neurolock.config").warning(
                    "config file %s is unreadable/corrupt (%s); using built-in "
                    "defaults — review this, it may weaken protections",
                    load_path, exc)
        if apply_env:
            cfg._apply_env()
        cfg.derive_paths()
        if validate:
            cfg.validate()
        return cfg


# --------------------------------------------------------------------------- #
# Process-wide singleton                                                       #
# --------------------------------------------------------------------------- #
_CONFIG: Optional[NeuroLockConfig] = None
_CONFIG_LOCK = threading.Lock()


def get_config(path: Optional[str] = None, force_reload: bool = False) -> NeuroLockConfig:
    """Return the process-wide config, loading and caching it on first call.
    Every module should call this rather than constructing its own config."""
    global _CONFIG
    with _CONFIG_LOCK:
        if _CONFIG is None or force_reload:
            _CONFIG = NeuroLockConfig.load(path)
        return _CONFIG


def set_config(cfg: NeuroLockConfig) -> None:
    """Replace the process-wide config (e.g. after the M19 config UI edits it)."""
    global _CONFIG
    with _CONFIG_LOCK:
        cfg.derive_paths()
        cfg.validate()
        _CONFIG = cfg


def reload_config(path: Optional[str] = None) -> NeuroLockConfig:
    return get_config(path, force_reload=True)


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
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
    print(" NeuroLock M04 - config.py  (self-test)")
    print("=" * 70 + "\n")

    cfg = NeuroLockConfig().derive_paths()
    check("defaults validate", cfg.validate() is cfg)
    check("derived vault_dir under state_dir",
          cfg.vault.vault_dir.endswith(os.path.join("NeuroLock", "vault"))
          or cfg.vault.vault_dir.endswith(os.path.join(".neurolock", "vault")))
    check("collector section is a drop-in (has gaze_fps)",
          hasattr(cfg.collector, "gaze_fps") and cfg.collector.gaze_fps == 4.0)
    check("DPTM lambda + thresholds present",
          cfg.trust.lambda_base == 0.05 and cfg.trust.lock_threshold < cfg.trust.warn_threshold)

    # save -> reload round-trip with an edit
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "config.json")
        cfg.trust.lock_threshold = 0.42
        cfg.save(path)
        reloaded = NeuroLockConfig.load(path)
        check("save/reload preserves edits", reloaded.trust.lock_threshold == 0.42)

        # environment override
        os.environ["NEUROLOCK_TRUST__LOCK_THRESHOLD"] = "0.25"
        os.environ["NEUROLOCK_COLLECTOR__GAZE_FPS"] = "2.0"
        env_cfg = NeuroLockConfig.load(path)
        check("env override applies (float)", env_cfg.trust.lock_threshold == 0.25)
        check("env override applies (collector)", env_cfg.collector.gaze_fps == 2.0)
        del os.environ["NEUROLOCK_TRUST__LOCK_THRESHOLD"]
        del os.environ["NEUROLOCK_COLLECTOR__GAZE_FPS"]

    # validation catches a bad value
    bad = NeuroLockConfig()
    bad.trust.warn_threshold = 0.1
    bad.trust.lock_threshold = 0.9   # warn < lock => invalid
    try:
        bad.validate()
        check("validation rejects warn < lock", False)
    except ValueError:
        check("validation rejects warn < lock", True)

    # singleton
    a = get_config()
    b = get_config()
    check("get_config returns a cached singleton", a is b)

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    _selftest()
