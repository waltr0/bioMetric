"""
NeuroLock - Module M15: Firebase Bridge (firebase_bridge.py)
============================================================

The bidirectional cloud link between the device and the owner.

Upstream (device -> cloud)
    * Push alerts (lockouts, theft flags, status) - encrypted to the owner.
    * Drain GhostTrace's encrypted spool (M13) to the cloud.
    * A DURABLE offline queue (SQLite) so nothing is lost across network drops or
      reboots: failed sends stay queued and drain on reconnect.

Downstream (cloud -> device)
    * Relay the owner's remote commands: flag stolen, recover, wipe.
    * Provide the status_provider() callable M13 polls (cached cloud theft flag).

Security
--------
    Commands flow down from the cloud, so they MUST be authenticated or a channel
    compromise lets an attacker send "recover" (stop tracking) or "wipe" (destroy
    data). Every command is signed by the owner's private key (RSA-PSS) and verified
    on the device against the owner's public key, with a freshness window and ID
    dedup to block replay. Forged/stale commands are rejected and audited.

Backends
--------
    CloudBackend is an interface. FirebaseBackend (firebase-admin, guarded) is the
    production backend; InMemoryBackend simulates the cloud for testing so the
    bridge logic is fully exercised without Firebase.

Dependencies
------------
    firebase-admin (production only). cryptography (command verification / alert
    encryption). stdlib sqlite3 for the offline queue.

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import os
import json
import time
import base64
import socket
import sqlite3
import logging
import threading
from abc import ABC, abstractmethod
from enum import Enum
from typing import Optional, Callable, List, Dict, Any, Tuple

try:
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.exceptions import InvalidSignature
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover
    _HAS_CRYPTO = False

    class InvalidSignature(Exception):
        pass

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
    def get_logger(name: str = "neurolock.firebase") -> logging.Logger:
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
    from ghosttrace import OwnerKeyEncryptor  # type: ignore
    _HAS_ENCRYPTOR = True
except Exception:  # pragma: no cover
    _HAS_ENCRYPTOR = False


# --------------------------------------------------------------------------- #
# Commands + verification                                                     #
# --------------------------------------------------------------------------- #
class CommandAction(str, Enum):
    FLAG_STOLEN = "flag_stolen"
    RECOVER = "recover"
    WIPE = "wipe"
    PING = "ping"


def _canonical(command: Dict[str, Any]) -> bytes:
    return json.dumps(command, sort_keys=True, separators=(",", ":")).encode("utf-8")


class CommandVerifier:
    """Verifies owner-signed commands (RSA-PSS) with freshness + replay protection."""

    def __init__(self, owner_public_key_pem: bytes, max_age_s: float = 300.0) -> None:
        if not _HAS_CRYPTO:
            raise RuntimeError("cryptography required for command verification")
        self._pub = serialization.load_pem_public_key(owner_public_key_pem)
        self._max_age = float(max_age_s)
        self._seen: set = set()

    def verify(self, command: Dict[str, Any], signature_b64: str) -> bool:
        cid = command.get("id")
        if cid is None or cid in self._seen:
            return False                                  # replay / missing id
        if abs(time.time() - float(command.get("ts", 0))) > self._max_age:
            return False                                  # stale
        try:
            self._pub.verify(
                base64.b64decode(signature_b64), _canonical(command),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256())
        except (InvalidSignature, Exception):
            return False
        self._seen.add(cid)
        return True

    @staticmethod
    def sign(command: Dict[str, Any], owner_private_key_pem: bytes) -> str:
        """Owner side (phone): sign a command with the private key."""
        priv = serialization.load_pem_private_key(owner_private_key_pem, password=None)
        sig = priv.sign(_canonical(command),
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                    salt_length=padding.PSS.MAX_LENGTH),
                        hashes.SHA256())
        return base64.b64encode(sig).decode("ascii")


# --------------------------------------------------------------------------- #
# Cloud backends                                                              #
# --------------------------------------------------------------------------- #
class CloudBackend(ABC):
    @abstractmethod
    def is_online(self) -> bool: ...
    @abstractmethod
    def push(self, path: str, data: Dict[str, Any]) -> None: ...
    @abstractmethod
    def upload_blob(self, name: str, blob: bytes) -> None: ...
    @abstractmethod
    def get_device_status(self) -> Dict[str, Any]: ...
    @abstractmethod
    def fetch_commands(self) -> List[Tuple[Dict[str, Any], str]]: ...
    @abstractmethod
    def ack_command(self, command_id: str) -> None: ...


class InMemoryBackend(CloudBackend):
    """Simulated cloud for testing and offline development."""

    def __init__(self, device_id: str = "device") -> None:
        self.device_id = device_id
        self.online = True
        self.alerts: Dict[str, Any] = {}
        self.blobs: Dict[str, bytes] = {}
        self.status: Dict[str, Any] = {"stolen": False}
        self._commands: List[Dict[str, Any]] = []
        self._acked: set = set()

    def is_online(self) -> bool:
        return self.online

    def push(self, path: str, data: Dict[str, Any]) -> None:
        if not self.online:
            raise ConnectionError("offline")
        self.alerts[path] = data

    def upload_blob(self, name: str, blob: bytes) -> None:
        if not self.online:
            raise ConnectionError("offline")
        self.blobs[name] = blob

    def get_device_status(self) -> Dict[str, Any]:
        if not self.online:
            raise ConnectionError("offline")
        return dict(self.status)

    def fetch_commands(self) -> List[Tuple[Dict[str, Any], str]]:
        if not self.online:
            raise ConnectionError("offline")
        return [(c["command"], c["signature"]) for c in self._commands
                if c["command"]["id"] not in self._acked]

    def ack_command(self, command_id: str) -> None:
        self._acked.add(command_id)

    # -- test helpers --------------------------------------------------------
    def set_stolen(self, stolen: bool) -> None:
        self.status["stolen"] = stolen

    def add_command(self, command: Dict[str, Any], signature: str) -> None:
        self._commands.append({"command": command, "signature": signature})


class FirebaseBackend(CloudBackend):  # pragma: no cover - needs real Firebase
    """Production backend (firebase-admin + Realtime Database)."""

    def __init__(self, credentials_path: str, database_url: str, device_id: str) -> None:
        import firebase_admin
        from firebase_admin import credentials, db
        if not firebase_admin._apps:
            cred = credentials.Certificate(credentials_path)
            firebase_admin.initialize_app(cred, {"databaseURL": database_url})
        self._db = db
        self.device_id = device_id
        self._base = f"devices/{device_id}"

    def is_online(self) -> bool:
        try:
            self._db.reference(".info/connected").get()
            return True
        except Exception:
            return False

    def push(self, path: str, data: Dict[str, Any]) -> None:
        self._db.reference(f"{self._base}/{path}").set(data)

    def upload_blob(self, name: str, blob: bytes) -> None:
        # large media belongs in Firebase Storage; RTDB base64 kept for simplicity
        self._db.reference(f"{self._base}/tracking/{name}").set(
            {"b64": base64.b64encode(blob).decode("ascii"), "ts": time.time()})

    def get_device_status(self) -> Dict[str, Any]:
        return self._db.reference(f"{self._base}/status").get() or {}

    def fetch_commands(self) -> List[Tuple[Dict[str, Any], str]]:
        raw = self._db.reference(f"{self._base}/commands").get() or {}
        out = []
        for _key, val in raw.items():
            if isinstance(val, dict) and "command" in val:
                out.append((val["command"], val.get("signature", "")))
        return out

    def ack_command(self, command_id: str) -> None:
        self._db.reference(f"{self._base}/commands/{command_id}").delete()


# --------------------------------------------------------------------------- #
# Durable offline queue (SQLite)                                              #
# --------------------------------------------------------------------------- #
class OutboundQueue:
    def __init__(self, db_path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS outbound (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL, payload BLOB, meta TEXT,
                attempts INTEGER DEFAULT 0, created REAL)""")
        self._conn.commit()

    def enqueue(self, kind: str, payload: bytes, meta: Dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO outbound (kind,payload,meta,attempts,created) VALUES (?,?,?,0,?)",
                (kind, payload, json.dumps(meta), time.time()))
            self._conn.commit()
            return cur.lastrowid

    def pending(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,kind,payload,meta,attempts,created FROM outbound "
                "ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
        return [{"id": r[0], "kind": r[1], "payload": r[2], "meta": json.loads(r[3]),
                 "attempts": r[4], "created": r[5]} for r in rows]

    def mark_sent(self, item_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM outbound WHERE id=?", (item_id,))
            self._conn.commit()

    def mark_failed(self, item_id: int) -> None:
        with self._lock:
            self._conn.execute("UPDATE outbound SET attempts=attempts+1 WHERE id=?", (item_id,))
            self._conn.commit()

    def count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM outbound").fetchone()[0]

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Bridge                                                                      #
# --------------------------------------------------------------------------- #
class FirebaseBridge:
    def __init__(self, config: Optional[Any] = None,
                 backend: Optional[CloudBackend] = None,
                 encryptor: Optional[Any] = None,
                 command_verifier: Optional[CommandVerifier] = None,
                 spool_dir: Optional[str] = None,
                 queue_path: Optional[str] = None,
                 device_id: Optional[str] = None,
                 time_fn: Optional[Callable[[], float]] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        self._log = logger or get_logger("neurolock.firebase")
        if config is None and get_config is not None:
            try:
                config = get_config()
            except Exception:
                config = None
        self._cfg = getattr(config, "firebase", config)
        self._device_id = device_id or socket.gethostname()
        self._backend = backend
        self._encryptor = encryptor
        self._verifier = command_verifier
        self._spool_dir = spool_dir
        self._now = time_fn or time.monotonic

        qp = queue_path or (getattr(self._cfg, "offline_queue_path", "") if self._cfg else "")
        if not qp:
            qp = os.path.join(os.path.expanduser("~"), ".neurolock", "outbound.sqlite")
        self._queue = OutboundQueue(qp)

        self._cached_status: Dict[str, Any] = {"stolen": False}
        self._handlers: Dict[str, Callable[[Dict[str, Any]], None]] = {}
        self._sync_interval = float(getattr(self._cfg, "sync_interval_s", 5.0)) if self._cfg else 5.0

        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

        self.stats = {"alerts_sent": 0, "blobs_sent": 0, "commands_executed": 0,
                      "commands_rejected": 0, "sync_cycles": 0}

    # -- upstream -------------------------------------------------------------
    def push_alert(self, kind: str, data: Dict[str, Any]) -> int:
        """Enqueue an alert (encrypted to the owner) for durable, retried upload."""
        payload = json.dumps(data).encode("utf-8")
        if self._encryptor is not None:
            payload = self._encryptor.encrypt(payload)
        else:
            self._log.warning("alert enqueued UNENCRYPTED (no owner key)")
        item_id = self._queue.enqueue(kind, payload, {"device": self._device_id, "kind": kind})
        audit("cloud_alert_queued", kind=kind)
        return item_id

    # -- downstream -----------------------------------------------------------
    def status_provider(self) -> bool:
        """Callable for M13: latest cloud theft flag (cached from the last sync)."""
        return bool(self._cached_status.get("stolen", False))

    def register_command_handler(self, action: CommandAction,
                                 handler: Callable[[Dict[str, Any]], None]) -> None:
        self._handlers[action.value] = handler

    # -- sync cycle -----------------------------------------------------------
    def force_sync(self) -> Dict[str, int]:
        result = {"sent": 0, "failed": 0, "blobs": 0, "commands": 0}
        if self._backend is None or not self._backend.is_online():
            return result                                    # queued items wait
        self.stats["sync_cycles"] += 1

        # 1. drain the outbound alert queue
        for item in self._queue.pending(50):
            try:
                self._backend.push(
                    f"alerts/{item['id']}",
                    {"kind": item["kind"], "payload_b64": base64.b64encode(item["payload"]).decode(),
                     "meta": item["meta"], "ts": item["created"]})
                self._queue.mark_sent(item["id"])
                result["sent"] += 1
                self.stats["alerts_sent"] += 1
            except Exception:
                self._queue.mark_failed(item["id"])
                result["failed"] += 1

        # 2. drain the GhostTrace spool (already encrypted)
        if self._spool_dir and os.path.isdir(self._spool_dir):
            for fname in sorted(os.listdir(self._spool_dir)):
                if not fname.endswith(".gtb"):
                    continue
                path = os.path.join(self._spool_dir, fname)
                try:
                    with open(path, "rb") as fh:
                        self._backend.upload_blob(fname, fh.read())
                    os.remove(path)
                    result["blobs"] += 1
                    self.stats["blobs_sent"] += 1
                except Exception:
                    pass                                     # keep for retry

        # 3. refresh device status for the status_provider
        try:
            self._cached_status = self._backend.get_device_status()
        except Exception:
            pass

        # 4. fetch + dispatch owner commands
        try:
            for command, signature in self._backend.fetch_commands():
                result["commands"] += self._handle_command(command, signature)
        except Exception:
            pass
        return result

    def _handle_command(self, command: Dict[str, Any], signature: str) -> int:
        action = command.get("action")
        cid = command.get("id")
        if self._verifier is not None and not self._verifier.verify(command, signature):
            self.stats["commands_rejected"] += 1
            self._log.warning("rejected unverified command: action=%s id=%s", action, cid)
            audit("cloud_command_rejected", action=action, id=str(cid))
            self._backend.ack_command(cid)                   # ack to stop redelivery
            return 0
        handler = self._handlers.get(action)
        if handler is not None:
            try:
                handler(command)
            except Exception as exc:
                self._log.error("command handler error (%s): %s", action, exc)
        self.stats["commands_executed"] += 1
        self._log.info("executed owner command: %s", action)
        audit("cloud_command_executed", action=action, id=str(cid))
        self._backend.ack_command(cid)
        return 1

    # -- lifecycle ------------------------------------------------------------
    def start(self) -> None:
        if self._cfg is not None and not getattr(self._cfg, "enabled", False):
            self._log.info("Firebase bridge disabled in config; not starting")
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="neurolock-firebase", daemon=True)
        self._thread.start()
        self._log.info("Firebase bridge started (device=%s, interval=%.1fs)",
                       self._device_id, self._sync_interval)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.force_sync()
            except Exception as exc:  # pragma: no cover
                self._log.error("sync error: %s", exc)
            self._stop.wait(self._sync_interval)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        self._queue.close()

    def status(self) -> Dict[str, Any]:
        return {"device": self._device_id, "queued": self._queue.count(),
                "cloud_stolen_flag": self.status_provider(), **self.stats}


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
    print(" NeuroLock M15 - Firebase Bridge  (self-test)")
    print(f" cryptography={_HAS_CRYPTO}  (uses an in-memory cloud backend)")
    print("=" * 70 + "\n")

    if not (_HAS_CRYPTO and _HAS_ENCRYPTOR):
        print("  cryptography / M13 encryptor required; skipping")
        return

    from ghosttrace import OwnerKeyEncryptor
    owner_priv, owner_pub = OwnerKeyEncryptor.generate_owner_keypair()
    encryptor = OwnerKeyEncryptor(owner_pub)
    verifier = CommandVerifier(owner_pub)

    with tempfile.TemporaryDirectory() as tmp:
        spool = os.path.join(tmp, "spool")
        os.makedirs(spool)
        open(os.path.join(spool, "track1.gtb"), "wb").write(os.urandom(512))

        backend = InMemoryBackend("test-device")
        bridge = FirebaseBridge(config=None, backend=backend, encryptor=encryptor,
                                command_verifier=verifier, spool_dir=spool,
                                queue_path=os.path.join(tmp, "outbound.sqlite"),
                                device_id="test-device")

        calls = {"flag": 0, "recover": 0, "wipe": 0}
        bridge.register_command_handler(CommandAction.FLAG_STOLEN, lambda c: calls.__setitem__("flag", calls["flag"] + 1))
        bridge.register_command_handler(CommandAction.RECOVER, lambda c: calls.__setitem__("recover", calls["recover"] + 1))
        bridge.register_command_handler(CommandAction.WIPE, lambda c: calls.__setitem__("wipe", calls["wipe"] + 1))

        # 1. alert is queued, encrypted, then sent
        bridge.push_alert("lockout", {"trust": 0.31, "reason": "impostor"})
        check("alert queued durably", bridge._queue.count() == 1)
        bridge.force_sync()
        check("alert drained to cloud", bridge._queue.count() == 0 and len(backend.alerts) == 1)
        sent = list(backend.alerts.values())[0]
        blob = base64.b64decode(sent["payload_b64"])
        check("alert payload encrypted in transit", b"impostor" not in blob and b"trust" not in blob)
        dec = json.loads(OwnerKeyEncryptor.decrypt(blob, owner_priv).decode())
        check("owner can decrypt the alert", dec["trust"] == 0.31)

        # 2. offline queue durability
        backend.online = False
        bridge.push_alert("status", {"ok": True})
        bridge.force_sync()
        check("offline: alert stays queued", bridge._queue.count() == 1)
        backend.online = True
        bridge.force_sync()
        check("reconnect: queue drains", bridge._queue.count() == 0)

        # 3. spool drain
        check("spool blob uploaded + removed",
              len(backend.blobs) == 1 and len(os.listdir(spool)) == 0)

        # 4. status_provider (the M13 link)
        backend.set_stolen(True)
        bridge.force_sync()
        check("status_provider reflects cloud stolen flag", bridge.status_provider() is True)
        backend.set_stolen(False)
        bridge.force_sync()
        check("status_provider clears on recover", bridge.status_provider() is False)

        # 5. owner-signed command is verified + dispatched
        cmd = {"id": "cmd-1", "action": "flag_stolen", "ts": time.time(), "nonce": "abc"}
        backend.add_command(cmd, CommandVerifier.sign(cmd, owner_priv))
        bridge.force_sync()
        check("valid signed command executed", calls["flag"] == 1)

        # 6. forged command rejected
        forged = {"id": "cmd-2", "action": "wipe", "ts": time.time(), "nonce": "evil"}
        backend.add_command(forged, base64.b64encode(b"not-a-real-signature").decode())
        bridge.force_sync()
        check("forged command rejected (wipe NOT executed)",
              calls["wipe"] == 0 and bridge.stats["commands_rejected"] == 1)

        # 7. replay of an already-executed command is ignored
        backend._acked.discard("cmd-1")          # cloud re-delivers cmd-1
        bridge.force_sync()
        check("replayed command not re-executed", calls["flag"] == 1)

        # 8. stale command rejected
        stale = {"id": "cmd-3", "action": "recover", "ts": time.time() - 10000, "nonce": "old"}
        backend.add_command(stale, CommandVerifier.sign(stale, owner_priv))
        bridge.force_sync()
        check("stale command rejected", calls["recover"] == 0)

        print(f"\n     bridge status: {bridge.status()}")
        bridge.stop()

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    _selftest()
