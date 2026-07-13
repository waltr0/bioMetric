"""
NeuroLock - Module M14: Consent & Compliance (consent.py)
=========================================================

The legal and ethical backbone. Every other module collects something; this one
records consent for each capability, ENFORCES it (a capability does not run
without valid consent), and implements GDPR data-subject rights.

What it provides
----------------
    * Granular consent  -- biometric collection, authentication webcam, anti-theft
      webcam (separated; far more sensitive), audio, geolocation, cloud upload,
      anti-theft, continual learning. Each consented independently.
    * Append-only ledger -- every grant/withdrawal is a new SQLite row, never an
      overwrite, so the full consent history is provable. Current state = latest
      row per scope.
    * Versioning         -- consent is tied to a privacy-policy version; bumping it
      flags affected scopes for re-consent.
    * Enforcement        -- is_granted(scope) / require(scope) / @requires(scope) is
      what gates capabilities (e.g. GhostTrace's webcam).
    * Data-subject rights-- export_all_data() (portable bundle: consent history, a
      manifest of what is stored, and the decrypted M04 audit trail) and
      delete_all_data() (erase the biometric profile, drift state, GhostTrace spool
      and audit log, leaving a tombstone record of the erasure).

Reads the encrypted audit trail (M04) for accountability, closing the loop.

Dependencies
------------
    stdlib only (sqlite3, json). M03 vault dir + M04 audit log are referenced by path.

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import os
import json
import time
import shutil
import sqlite3
import logging
import threading
from enum import Enum
from functools import wraps
from dataclasses import dataclass, asdict
from typing import Optional, List, Dict, Any, Callable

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
    def get_logger(name: str = "neurolock.consent") -> logging.Logger:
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
    from logger import read_audit_log  # type: ignore
    _HAS_AUDIT_READER = True
except Exception:  # pragma: no cover
    _HAS_AUDIT_READER = False


# --------------------------------------------------------------------------- #
# Scopes + collection catalogue                                               #
# --------------------------------------------------------------------------- #
class ConsentScope(str, Enum):
    BIOMETRIC_COLLECTION = "biometric_collection"
    WEBCAM_AUTHENTICATION = "webcam_authentication"
    WEBCAM_ANTITHEFT = "webcam_antitheft"
    AUDIO_CAPTURE = "audio_capture"
    GEOLOCATION = "geolocation"
    CLOUD_UPLOAD = "cloud_upload"
    ANTI_THEFT = "anti_theft"
    CONTINUAL_LEARNING = "continual_learning"


# Right-to-be-informed catalogue: what, why, legal basis, retention.
COLLECTION_CATALOGUE: Dict[str, Dict[str, str]] = {
    ConsentScope.BIOMETRIC_COLLECTION.value: {
        "data": "Keystroke timing, mouse dynamics, behavioural features (no raw text).",
        "purpose": "Continuously verify the active user matches the enrolled owner.",
        "legal_basis": "Explicit consent (GDPR Art. 9(2)(a) - biometric, special category).",
        "retention": "Until consent is withdrawn or the profile is deleted.",
    },
    ConsentScope.WEBCAM_AUTHENTICATION.value: {
        "data": "Head-pose / gaze direction derived in RAM; frames are discarded.",
        "purpose": "Presence and attention signal for the authentication model.",
        "legal_basis": "Explicit consent (GDPR Art. 9(2)(a)).",
        "retention": "Frames never stored; derived features until profile deletion.",
    },
    ConsentScope.WEBCAM_ANTITHEFT.value: {
        "data": "Webcam still images of the current user when the device is flagged stolen.",
        "purpose": "Identify and recover a stolen device (owner-initiated only).",
        "legal_basis": "Explicit consent; activated solely by the owner's stolen flag.",
        "retention": "Encrypted to the owner; retained per the owner's account policy.",
    },
    ConsentScope.AUDIO_CAPTURE.value: {
        "data": "Ambient sound level (dB) and short MFCC signatures; audio discarded.",
        "purpose": "Acoustic anti-spoofing (binding typing to its sound).",
        "legal_basis": "Explicit consent.",
        "retention": "Audio never stored; derived features until profile deletion.",
    },
    ConsentScope.GEOLOCATION.value: {
        "data": "Approximate location via nearby Wi-Fi access points.",
        "purpose": "Locate the device when flagged stolen.",
        "legal_basis": "Consent; activated solely by the owner's stolen flag.",
        "retention": "Encrypted to the owner; per the owner's account policy.",
    },
    ConsentScope.CLOUD_UPLOAD.value: {
        "data": "Encrypted status, alerts and (when stolen) tracking records.",
        "purpose": "Owner notifications and cross-device management.",
        "legal_basis": "Consent.",
        "retention": "Per the owner's account policy.",
    },
    ConsentScope.ANTI_THEFT.value: {
        "data": "Theft state and check-ins.",
        "purpose": "Enable the GhostTrace anti-theft capability.",
        "legal_basis": "Consent.",
        "retention": "Until disabled.",
    },
    ConsentScope.CONTINUAL_LEARNING.value: {
        "data": "Confidently-genuine behavioural windows used to adapt the model.",
        "purpose": "Keep the model accurate as behaviour drifts over time.",
        "legal_basis": "Consent.",
        "retention": "Replay buffer until profile deletion.",
    },
}


@dataclass
class ConsentRecord:
    scope: str
    granted: bool
    policy_version: str
    ts: float
    iso: str
    method: str
    note: str
    actor: str


class ConsentError(PermissionError):
    """Raised when a capability is used without valid consent."""


# --------------------------------------------------------------------------- #
# Append-only ledger (SQLite)                                                 #
# --------------------------------------------------------------------------- #
class ConsentLedger:
    def __init__(self, db_path: str) -> None:
        self._path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS consent_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scope TEXT NOT NULL,
                granted INTEGER NOT NULL,
                policy_version TEXT NOT NULL,
                ts REAL NOT NULL,
                iso TEXT NOT NULL,
                method TEXT,
                note TEXT,
                actor TEXT
            )""")
        self._conn.commit()

    def record(self, scope: str, granted: bool, policy_version: str,
               method: str = "ui", note: str = "", actor: str = "owner") -> ConsentRecord:
        ts = time.time()
        iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts))
        with self._lock:
            self._conn.execute(
                "INSERT INTO consent_ledger (scope,granted,policy_version,ts,iso,method,note,actor)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (scope, 1 if granted else 0, policy_version, ts, iso, method, note, actor))
            self._conn.commit()
        return ConsentRecord(scope, granted, policy_version, ts, iso, method, note, actor)

    def current(self, scope: str) -> Optional[ConsentRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT scope,granted,policy_version,ts,iso,method,note,actor "
                "FROM consent_ledger WHERE scope=? ORDER BY id DESC LIMIT 1",
                (scope,)).fetchone()
        return self._row(row) if row else None

    def history(self, scope: Optional[str] = None) -> List[ConsentRecord]:
        with self._lock:
            if scope:
                rows = self._conn.execute(
                    "SELECT scope,granted,policy_version,ts,iso,method,note,actor "
                    "FROM consent_ledger WHERE scope=? ORDER BY id ASC", (scope,)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT scope,granted,policy_version,ts,iso,method,note,actor "
                    "FROM consent_ledger ORDER BY id ASC").fetchall()
        return [self._row(r) for r in rows]

    @staticmethod
    def _row(r) -> ConsentRecord:
        return ConsentRecord(r[0], bool(r[1]), r[2], r[3], r[4], r[5], r[6], r[7])

    def clear(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM consent_ledger")
            self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Compliance manager (façade)                                                 #
# --------------------------------------------------------------------------- #
class ComplianceManager:
    def __init__(self, consent_db_path: str,
                 vault_dir: Optional[str] = None,
                 spool_dir: Optional[str] = None,
                 audit_path: Optional[str] = None,
                 audit_key: Optional[bytes] = None,
                 model_dir: Optional[str] = None,
                 policy_version: str = "1.0",
                 logger: Optional[logging.Logger] = None) -> None:
        self._log = logger or get_logger("neurolock.consent")
        self._ledger = ConsentLedger(consent_db_path)
        self._vault_dir = vault_dir
        self._spool_dir = spool_dir
        self._audit_path = audit_path
        self._audit_key = audit_key
        self._model_dir = model_dir
        self.policy_version = policy_version

    # -- consent state --------------------------------------------------------
    def grant(self, scope: ConsentScope, method: str = "ui", note: str = "") -> ConsentRecord:
        rec = self._ledger.record(scope.value, True, self.policy_version, method, note)
        self._log.info("consent GRANTED: %s (policy %s)", scope.value, self.policy_version)
        audit("consent_granted", scope=scope.value, policy_version=self.policy_version, method=method)
        return rec

    def withdraw(self, scope: ConsentScope, note: str = "") -> ConsentRecord:
        rec = self._ledger.record(scope.value, False, self.policy_version, "ui", note)
        self._log.info("consent WITHDRAWN: %s", scope.value)
        audit("consent_withdrawn", scope=scope.value)
        return rec

    def is_granted(self, scope: ConsentScope, strict_version: bool = False) -> bool:
        cur = self._ledger.current(scope.value)
        if cur is None or not cur.granted:
            return False
        if strict_version and cur.policy_version != self.policy_version:
            return False
        return True

    def needs_reconsent(self, scope: ConsentScope) -> bool:
        cur = self._ledger.current(scope.value)
        return bool(cur and cur.granted and cur.policy_version != self.policy_version)

    def require(self, scope: ConsentScope) -> None:
        if not self.is_granted(scope):
            raise ConsentError(f"consent required for '{scope.value}' "
                               f"({COLLECTION_CATALOGUE.get(scope.value, {}).get('purpose', '')})")

    def requires(self, scope: ConsentScope) -> Callable:
        """Decorator: gates a function behind a consent scope."""
        def deco(fn: Callable) -> Callable:
            @wraps(fn)
            def wrapper(*a, **k):
                self.require(scope)
                return fn(*a, **k)
            return wrapper
        return deco

    # -- transparency ---------------------------------------------------------
    def describe_collection(self, scope: Optional[ConsentScope] = None) -> Dict[str, Any]:
        if scope is not None:
            return {scope.value: COLLECTION_CATALOGUE.get(scope.value, {})}
        return dict(COLLECTION_CATALOGUE)

    def consent_status(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"policy_version": self.policy_version, "scopes": {}}
        for s in ConsentScope:
            cur = self._ledger.current(s.value)
            out["scopes"][s.value] = {
                "granted": bool(cur and cur.granted),
                "since": cur.iso if cur else None,
                "policy_version": cur.policy_version if cur else None,
                "needs_reconsent": self.needs_reconsent(s),
            }
        return out

    # -- data-subject rights: ACCESS / PORTABILITY ----------------------------
    def _manifest(self, directory: Optional[str], label: str) -> Dict[str, Any]:
        if not directory or not os.path.isdir(directory):
            return {"present": False}
        items = []
        total = 0
        for root, _dirs, files in os.walk(directory):
            for f in files:
                p = os.path.join(root, f)
                try:
                    sz = os.path.getsize(p)
                except OSError:
                    sz = 0
                total += sz
                items.append({"name": os.path.relpath(p, directory), "bytes": sz})
        return {"present": True, "label": label, "file_count": len(items),
                "total_bytes": total, "files": items}

    def _read_audit(self) -> Any:
        if not (self._audit_path and self._audit_key and _HAS_AUDIT_READER
                and os.path.exists(self._audit_path)):
            return {"available": False, "reason": "no audit log / key / reader"}
        try:
            records = list(read_audit_log(self._audit_path, self._audit_key))
            return {"available": True, "record_count": len(records), "records": records}
        except Exception as exc:
            return {"available": False, "reason": str(exc)}

    def export_all_data(self, out_path: str) -> str:
        """GDPR right of access / portability: a complete portable bundle."""
        bundle = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "policy_version": self.policy_version,
            "consent_status": self.consent_status(),
            "consent_history": [asdict(r) for r in self._ledger.history()],
            "collection_description": self.describe_collection(),
            "stored_data_manifest": {
                "biometric_vault": self._manifest(self._vault_dir, "encrypted biometric profile"),
                "models": self._manifest(self._model_dir, "model artifacts"),
                "antitheft_spool": self._manifest(self._spool_dir, "encrypted anti-theft records"),
            },
            "audit_trail": self._read_audit(),
        }
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w") as fh:
            json.dump(bundle, fh, indent=2)
        self._log.info("data export written to %s", out_path)
        audit("data_export", path=os.path.basename(out_path))
        return out_path

    # -- data-subject rights: ERASURE -----------------------------------------
    def delete_all_data(self, full_wipe: bool = False, delete_audit: bool = True) -> Dict[str, Any]:
        """GDPR right to erasure. Wipes biometric data, spool and (optionally) the
        audit log; withdraws all consent; records a tombstone of the erasure."""
        summary: Dict[str, Any] = {"deleted": {}}

        # withdraw every currently-granted scope (recorded before deletion)
        withdrawn = []
        for s in ConsentScope:
            if self.is_granted(s):
                self.withdraw(s, note="data erasure")
                withdrawn.append(s.value)
        summary["withdrawn_consent"] = withdrawn

        for label, directory in (("biometric_vault", self._vault_dir),
                                  ("models", self._model_dir),
                                  ("antitheft_spool", self._spool_dir)):
            n = self._wipe_dir(directory)
            summary["deleted"][label] = n

        if delete_audit and self._audit_path and os.path.exists(self._audit_path):
            try:
                os.remove(self._audit_path)
                summary["deleted"]["audit_log"] = True
            except OSError:
                summary["deleted"]["audit_log"] = False

        if full_wipe:
            # Clear the consent history FIRST, then write the tombstone below, so
            # the very record that proves erasure happened is not deleted by the
            # clear() (the previous order wrote the tombstone and then wiped it).
            self._ledger.clear()
            summary["ledger_cleared"] = True

        # tombstone: a permanent record that erasure happened
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        self._ledger.record("__erasure__", False, self.policy_version,
                            method="gdpr_erasure", note=json.dumps(summary["deleted"]))
        summary["erasure_recorded_at"] = ts

        self._log.warning("DATA ERASURE complete: %s", summary["deleted"])
        audit("data_erasure", **{k: str(v) for k, v in summary["deleted"].items()})
        return summary

    def _wipe_dir(self, directory: Optional[str]) -> int:
        if not directory or not os.path.isdir(directory):
            return 0
        count = 0
        for root, _dirs, files in os.walk(directory):
            for f in files:
                target = os.path.join(root, f)
                try:
                    os.remove(target)
                    count += 1
                except OSError as exc:
                    # A locked/permission-denied biometric file that survives is a
                    # compliance problem — never swallow it silently. Surface it so
                    # the erasure can be retried / escalated.
                    self._log.warning("erasure could NOT remove %s (%s) — "
                                      "personal data may remain", target, exc)
        return count

    def close(self) -> None:
        self._ledger.close()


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
    print(" NeuroLock M14 - Consent & Compliance  (self-test)")
    print("=" * 70 + "\n")

    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "consent.db")
        vault_dir = os.path.join(tmp, "vault")
        spool_dir = os.path.join(tmp, "spool")
        os.makedirs(vault_dir); os.makedirs(spool_dir)
        # simulate stored biometric + anti-theft data
        open(os.path.join(vault_dir, "enrollment_state.enc"), "wb").write(os.urandom(2048))
        open(os.path.join(vault_dir, "stdat_model.enc"), "wb").write(os.urandom(4096))
        open(os.path.join(spool_dir, "track1.gtb"), "wb").write(os.urandom(1024))

        # an encrypted audit log written via M04, to prove the accountability link
        audit_path = os.path.join(tmp, "audit.nlog")
        audit_key = None
        try:
            from logger import EncryptedAuditHandler
            import logging as _lg
            audit_key = os.urandom(32)
            h = EncryptedAuditHandler(audit_path, audit_key)
            for ev, fields in [("workstation_locked", {"score": 0.31}),
                               ("enrollment_phase_change", {"phase": "active"})]:
                rec = _lg.LogRecord("neurolock.audit", _lg.INFO, "", 0, ev, None, None)
                rec.audit = fields
                h.emit(rec)
            h.close()
        except Exception as exc:
            print(f"     (audit-log link skipped: {exc})")

        mgr = ComplianceManager(consent_db_path=db, vault_dir=vault_dir,
                                spool_dir=spool_dir, audit_path=audit_path,
                                audit_key=audit_key, policy_version="1.0")

        # default: nothing consented
        check("default state is NOT consented", not mgr.is_granted(ConsentScope.BIOMETRIC_COLLECTION))
        try:
            mgr.require(ConsentScope.WEBCAM_ANTITHEFT)
            check("require() raises without consent", False)
        except ConsentError:
            check("require() raises without consent", True)

        # grant + withdraw are append-only
        mgr.grant(ConsentScope.BIOMETRIC_COLLECTION, method="ui", note="onboarding")
        check("grant -> is_granted True", mgr.is_granted(ConsentScope.BIOMETRIC_COLLECTION))
        mgr.withdraw(ConsentScope.BIOMETRIC_COLLECTION)
        check("withdraw -> is_granted False", not mgr.is_granted(ConsentScope.BIOMETRIC_COLLECTION))
        check("ledger keeps full history (append-only)",
              len(mgr._ledger.history(ConsentScope.BIOMETRIC_COLLECTION.value)) == 2)

        # granularity
        mgr.grant(ConsentScope.WEBCAM_ANTITHEFT)
        check("granular: webcam granted, geolocation not",
              mgr.is_granted(ConsentScope.WEBCAM_ANTITHEFT)
              and not mgr.is_granted(ConsentScope.GEOLOCATION))

        # enforcement integration (GhostTrace-style gate)
        @mgr.requires(ConsentScope.WEBCAM_ANTITHEFT)
        def capture_webcam():
            return "frame"
        check("@requires runs when consented", capture_webcam() == "frame")
        mgr.withdraw(ConsentScope.WEBCAM_ANTITHEFT)
        try:
            capture_webcam()
            check("@requires blocks after withdrawal", False)
        except ConsentError:
            check("@requires blocks after withdrawal", True)

        # versioning -> re-consent
        mgr.grant(ConsentScope.AUDIO_CAPTURE)
        mgr.policy_version = "2.0"
        check("policy bump flags re-consent", mgr.needs_reconsent(ConsentScope.AUDIO_CAPTURE))

        # transparency
        desc = mgr.describe_collection()
        check("collection described for every scope", len(desc) == len(ConsentScope))

        # ACCESS / PORTABILITY export
        out = os.path.join(tmp, "export.json")
        mgr.export_all_data(out)
        bundle = json.load(open(out))
        check("export contains consent history", len(bundle["consent_history"]) > 0)
        check("export manifests stored biometric data",
              bundle["stored_data_manifest"]["biometric_vault"]["file_count"] == 2)
        if audit_key:
            check("export includes decrypted audit trail",
                  bundle["audit_trail"]["available"] and bundle["audit_trail"]["record_count"] == 2)

        # ERASURE
        summary = mgr.delete_all_data()
        check("erasure removed biometric vault files", summary["deleted"]["biometric_vault"] == 2)
        check("erasure removed anti-theft spool", summary["deleted"]["antitheft_spool"] == 1)
        check("vault directory is now empty", len(os.listdir(vault_dir)) == 0)
        check("erasure recorded as tombstone in ledger",
              any(r.scope == "__erasure__" for r in mgr._ledger.history()))
        check("audit log deleted on erasure", not os.path.exists(audit_path))

        mgr.close()

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    _selftest()
