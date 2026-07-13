"""
NeuroLock - Module M04 (part 2 of 2): Logging Core (logger.py)
==============================================================

Centralised logging for the whole system. Two channels:

    1. Operational log  -- console + a size-rotating file (the kind of log you
       tail while debugging a silent background service). Configured once on the
       "neurolock" root logger; every module's `get_logger("neurolock.xxx")`
       child propagates into it.

    2. Encrypted audit trail -- the "Telemetry Logger" from the architecture
       diagram. Security-relevant events (trust drops, locks, enrollment phase
       changes, stolen-mode triggers, consent actions) are written as
       independently AES-256-GCM-sealed records to an append-only file. They are
       confidential and tamper-evident at rest, and decryptable for forensic /
       GDPR-compliance review (M14) with the audit key.

The audit key is NOT generated here -- it is supplied at wiring time (it comes
from M03's vault). If no key (or no `cryptography`) is available, the audit
channel becomes a no-op unless plaintext fallback is explicitly enabled in config.

Usage
-----
    from config import get_config
    from logger import setup_logging, get_logger, audit, read_audit_log

    setup_logging(get_config(), audit_key=vault.get_or_create_audit_key())
    log = get_logger("neurolock.trust")
    log.info("trust score = %.2f", score)
    audit("workstation_locked", reason="trust_below_threshold", score=0.31)

    # later, for compliance / forensics:
    for record in read_audit_log(path, audit_key):
        ...

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import os
import json
import time
import logging
import threading
from logging.handlers import RotatingFileHandler
from typing import Optional, Iterator, Dict, Any, List

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover
    _HAS_CRYPTO = False

    class InvalidTag(Exception):
        pass

# config lives in the same module (M04); import is optional so logger.py can be
# used standalone with an explicitly passed config.
try:
    from config import get_config, LoggingConfig  # type: ignore
except Exception:  # pragma: no cover
    get_config = None  # type: ignore
    LoggingConfig = None  # type: ignore

ROOT_LOGGER_NAME = "neurolock"
AUDIT_LOGGER_NAME = "neurolock.audit"
_AUDIT_MAGIC = b"NLA1"
_AUDIT_AAD = b"NLAUDIT"
_NONCE_LEN = 12

_setup_lock = threading.Lock()
_configured = False


# --------------------------------------------------------------------------- #
# Encrypted audit handler                                                      #
# --------------------------------------------------------------------------- #
class EncryptedAuditHandler(logging.Handler):
    """Appends each log record as an independently AES-256-GCM-sealed, length-
    framed binary record. Confidential + tamper-evident at rest.

    Frame layout per record:  [4-byte big-endian length N][12-byte nonce][cipher+tag]
    where the encrypted plaintext is the record's JSON payload and the GCM AAD is
    a fixed marker (any bit-flip in a record fails authentication on read).
    """

    def __init__(self, path: str, key: Optional[bytes],
                 allow_plaintext_fallback: bool = False) -> None:
        super().__init__()
        self._path = path
        self._key = bytes(key) if key else None
        self._plaintext = allow_plaintext_fallback
        self._fh = None
        self._warned = False
        parent = os.path.dirname(path)
        if parent:
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError as exc:  # pragma: no cover - unwritable audit dir
                import sys
                sys.stderr.write(f"[neurolock.audit] cannot create audit dir {parent}: {exc}\n")
        # Always binary: encrypted records are raw bytes, and the plaintext
        # fallback also writes UTF-8 bytes. A text-mode handle would raise
        # TypeError on the first byte write (previously silent data loss).
        try:
            self._fh = open(path, "ab")
        except OSError as exc:  # pragma: no cover - unwritable audit file
            import sys
            sys.stderr.write(f"[neurolock.audit] cannot open audit file {path}: {exc}\n")
            self._fh = None

    def _record_payload(self, record: logging.LogRecord) -> bytes:
        payload: Dict[str, Any] = {
            "ts": record.created,
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        # structured fields attached via `extra={"audit": {...}}`
        extra = getattr(record, "audit", None)
        if isinstance(extra, dict):
            payload["fields"] = extra
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    def emit(self, record: logging.LogRecord) -> None:
        if self._fh is None:
            return
        try:
            data = self._record_payload(record)
            with self.lock:  # provided by logging.Handler
                if self._key and _HAS_CRYPTO:
                    nonce = os.urandom(_NONCE_LEN)
                    ct = AESGCM(self._key).encrypt(nonce, data, _AUDIT_AAD)
                    body = nonce + ct
                    self._fh.write(len(body).to_bytes(4, "big"))
                    self._fh.write(body)
                elif self._plaintext:
                    self._fh.write(data + b"\n")
                else:
                    if not self._warned:
                        # cannot warn through this handler; emit to stderr once
                        import sys
                        sys.stderr.write("[neurolock.audit] no key / no cryptography; "
                                         "audit records dropped (enable plaintext "
                                         "fallback in config to override)\n")
                        self._warned = True
                    return
                self._fh.flush()
        except Exception:
            self.handleError(record)

    def close(self) -> None:
        try:
            if self._fh is not None:
                self._fh.close()
        finally:
            super().close()


def read_audit_log(path: str, key: bytes) -> Iterator[Dict[str, Any]]:
    """Decrypt and yield audit records in order. For M14 compliance / forensics.
    Raises ValueError on a tampered record."""
    if not (_HAS_CRYPTO and key):
        raise RuntimeError("reading the encrypted audit log requires cryptography and a key")
    aesgcm = AESGCM(bytes(key))
    with open(path, "rb") as fh:
        while True:
            length_bytes = fh.read(4)
            if len(length_bytes) < 4:
                break
            n = int.from_bytes(length_bytes, "big")
            body = fh.read(n)
            if len(body) < n:
                break
            nonce, ct = body[:_NONCE_LEN], body[_NONCE_LEN:]
            try:
                pt = aesgcm.decrypt(nonce, ct, _AUDIT_AAD)
            except InvalidTag as exc:
                raise ValueError("audit record failed authentication (tampered)") from exc
            yield json.loads(pt.decode("utf-8"))


# --------------------------------------------------------------------------- #
# Setup / accessors                                                            #
# --------------------------------------------------------------------------- #
def setup_logging(config: Optional[Any] = None, audit_key: Optional[bytes] = None,
                  force: bool = False) -> logging.Logger:
    """Configure the `neurolock` root logger from config. Idempotent unless
    `force=True`. Returns the root logger."""
    global _configured
    with _setup_lock:
        if _configured and not force:
            return logging.getLogger(ROOT_LOGGER_NAME)

        if config is None and get_config is not None:
            config = get_config()
        log_cfg = getattr(config, "logging", config)  # accept master cfg or section

        level = getattr(log_cfg, "level", "INFO")
        fmt = getattr(log_cfg, "fmt", "%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        formatter = logging.Formatter(fmt)

        root = logging.getLogger(ROOT_LOGGER_NAME)
        root.setLevel(logging.DEBUG)   # handlers gate the actual level
        for h in list(root.handlers):
            root.removeHandler(h)

        if getattr(log_cfg, "console", True):
            ch = logging.StreamHandler()
            ch.setLevel(getattr(logging, str(level).upper(), logging.INFO))
            ch.setFormatter(formatter)
            root.addHandler(ch)

        if getattr(log_cfg, "file", True):
            audit_path = getattr(log_cfg, "audit_path", "")
            log_dir = os.path.dirname(audit_path) if audit_path else None
            log_path = os.path.join(log_dir, "neurolock.log") if log_dir else "neurolock.log"
            try:
                os.makedirs(os.path.dirname(log_path), exist_ok=True)
            except Exception:
                pass
            fh = RotatingFileHandler(
                log_path,
                maxBytes=getattr(log_cfg, "max_bytes", 5_000_000),
                backupCount=getattr(log_cfg, "backup_count", 5),
            )
            fh.setLevel(getattr(logging, str(getattr(log_cfg, "file_level", "DEBUG")).upper(),
                                logging.DEBUG))
            fh.setFormatter(formatter)
            root.addHandler(fh)

        # audit channel: dedicated logger that does NOT propagate to the plaintext
        # handlers, so sensitive audit fields never leak into the normal log.
        audit_logger = logging.getLogger(AUDIT_LOGGER_NAME)
        audit_logger.setLevel(logging.INFO)
        audit_logger.propagate = False
        for h in list(audit_logger.handlers):
            audit_logger.removeHandler(h)
        if getattr(log_cfg, "audit_enabled", True):
            audit_logger.addHandler(EncryptedAuditHandler(
                path=getattr(log_cfg, "audit_path", "audit.nlog"),
                key=audit_key if getattr(log_cfg, "audit_encrypt", True) else None,
                allow_plaintext_fallback=getattr(log_cfg, "audit_allow_plaintext_fallback", False),
            ))

        _configured = True
        return root


def get_logger(name: str = ROOT_LOGGER_NAME) -> logging.Logger:
    """Return a logger under the `neurolock` namespace. If setup_logging hasn't
    run yet, a minimal console handler is attached so early logs aren't lost."""
    if not name.startswith(ROOT_LOGGER_NAME):
        name = f"{ROOT_LOGGER_NAME}.{name}"
    logger = logging.getLogger(name)
    root = logging.getLogger(ROOT_LOGGER_NAME)
    if not _configured and not root.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        root.addHandler(h)
        root.setLevel(logging.INFO)
    return logger


def audit(event: str, level: int = logging.INFO, **fields: Any) -> None:
    """Write a structured security event to the encrypted audit trail."""
    logging.getLogger(AUDIT_LOGGER_NAME).log(level, event, extra={"audit": fields})


def shutdown_logging() -> None:
    """Flush and close every NeuroLock handler and release its file locks.

    Call this on service shutdown (M12) and in tests. On Windows an open
    ``RotatingFileHandler``/``EncryptedAuditHandler`` keeps an exclusive lock on
    the log file, so failing to close them blocks directory cleanup with
    ``PermissionError: [WinError 32]`` — which is exactly why this exists.
    """
    global _configured
    with _setup_lock:
        for logger_name in (ROOT_LOGGER_NAME, AUDIT_LOGGER_NAME):
            lg = logging.getLogger(logger_name)
            for handler in list(lg.handlers):
                try:
                    handler.flush()
                    handler.close()
                finally:
                    lg.removeHandler(handler)
        _configured = False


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
    print(" NeuroLock M04 - logger.py  (self-test)")
    print(f" cryptography available: {_HAS_CRYPTO}")
    print("=" * 70 + "\n")

    with tempfile.TemporaryDirectory() as tmp:
        from config import NeuroLockConfig
        cfg = NeuroLockConfig()
        cfg.paths.state_dir = tmp
        cfg.derive_paths()
        audit_path = cfg.logging.audit_path

        key = os.urandom(32) if _HAS_CRYPTO else None
        setup_logging(cfg, audit_key=key, force=True)

        log = get_logger("neurolock.selftest")
        log.info("operational log line (visible)")
        log.debug("debug line to file")

        # write a few audit records
        audit("workstation_locked", reason="trust_below_threshold", score=0.31)
        audit("enrollment_phase_change", phase="active", day=5)
        audit("consent_recorded", scope="webcam_stolen_mode", granted=True)

        # flush/close audit handler
        for h in logging.getLogger(AUDIT_LOGGER_NAME).handlers:
            h.flush()

        check("operational log file created",
              os.path.exists(os.path.join(tmp, "logs", "neurolock.log")))
        check("audit file created", os.path.exists(audit_path))

        if _HAS_CRYPTO:
            raw = open(audit_path, "rb").read()
            check("audit file is not plaintext-readable",
                  b"trust_below_threshold" not in raw and b"consent_recorded" not in raw)

            records: List[Dict[str, Any]] = list(read_audit_log(audit_path, key))
            check("audit decrypts to 3 records", len(records) == 3)
            check("audit fields preserved",
                  records[0]["msg"] == "workstation_locked"
                  and records[0]["fields"]["score"] == 0.31
                  and records[2]["fields"]["granted"] is True)

            # tamper test
            data = bytearray(open(audit_path, "rb").read())
            data[-1] ^= 0x01
            tampered = os.path.join(tmp, "tampered.nlog")
            open(tampered, "wb").write(bytes(data))
            try:
                list(read_audit_log(tampered, key))
                check("tampered audit record rejected", False)
            except ValueError:
                check("tampered audit record rejected", True)

        # Close every handler (root operational log + audit) so their file
        # locks are released before TemporaryDirectory cleanup. Without this the
        # rmtree raises PermissionError [WinError 32] on Windows.
        shutdown_logging()

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    _selftest()
