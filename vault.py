"""
NeuroLock - Module M03: Secure Vault (vault.py)
===============================================

Encrypted-at-rest storage for everything sensitive in NeuroLock: the behavioural
biometric profile, the M02 feature normaliser, and the M05/M06 model weights.
Also takes over the device salt that M01's PrivacyHasher currently writes in the
clear.

Security design
---------------
    Cipher        : AES-256-GCM (authenticated encryption / AEAD).
                    NOTE: the spec named `cryptography.fernet`, but Fernet is
                    AES-128-CBC+HMAC, NOT AES-256. To make the system's "AES-256"
                    claim true, this vault uses AES-256-GCM. GCM's 128-bit
                    authentication tag IS the integrity check (no separate HMAC
                    needed); the file header is bound in as additional
                    authenticated data (AAD), so header tampering is detected too.
    Key derivation: PBKDF2-HMAC-SHA256 over a pluggable secret source + a random
                    per-vault salt. Default source is a device fingerprint
                    (machine GUID + MAC + host), so the vault is bound to the
                    machine. A passphrase source and a composite source are also
                    provided. The KeyProvider interface is the seam M17 (TPM 2.0)
                    plugs into; `rekey()` migrates an existing vault to a new
                    provider without re-enrolling the user.
    At rest       : per-item encrypted files in a vault directory; atomic writes
                    (temp + fsync + rename). Plaintext is produced only in RAM and
                    returned to the caller; it is never written to disk.
    Key check     : the vault metadata holds an encrypted known token so a wrong
                    device / wrong key is detected cleanly at unlock time.

Honest caveats (documented, not hidden)
---------------------------------------
    * Device-fingerprint binding stops the vault being copied to another machine,
      but a determined attacker WITH the original machine can re-derive the key.
      True hardware sealing is M17 (TPM 2.0); this module is built to accept it.
    * Python cannot guarantee secure memory wiping (immutable bytes, GC, swap).
      The master key is held in a bytearray and best-effort zeroed on wipe; this
      is mitigation, not a guarantee. mlock / secure enclaves are out of scope.
    * "Secure deletion" overwrites a file before unlinking, but on SSDs / journaled
      filesystems wear-levelling can retain old blocks. Best-effort only.

Dependencies
------------
    pip install cryptography      # required
    pip install numpy             # optional, only for put_array / get_array

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import io
import os
import json
import time
import uuid
import hashlib
import logging
import platform
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

# --------------------------------------------------------------------------- #
# Dependencies                                                                #
# --------------------------------------------------------------------------- #
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidTag
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover
    _HAS_CRYPTO = False

    class InvalidTag(Exception):  # fallback so except-clauses parse
        pass

try:
    import numpy as np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

if platform.system() == "Windows":
    try:
        import winreg as _winreg
        _HAS_WINREG = True
    except Exception:  # pragma: no cover
        _HAS_WINREG = False
else:
    _HAS_WINREG = False


def get_logger(name: str = "neurolock.vault") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        logger.addHandler(h)
        logger.setLevel(logging.INFO)
    return logger


# --------------------------------------------------------------------------- #
# Constants                                                                   #
# --------------------------------------------------------------------------- #
_MAGIC = b"NLV1"                       # NeuroLock Vault format v1
_VAULT_VERSION = 1
_META_FILENAME = "vault.meta"
_ITEM_SUFFIX = ".nlv"
_KEY_CHECK_TOKEN = b"NEUROLOCK_VAULT_OK"
_NONCE_LEN = 12                        # 96-bit nonce (recommended for GCM)
_KEY_LEN = 32                          # 256-bit key
_SALT_LEN = 16
_DEFAULT_ITERATIONS = 600_000          # OWASP 2023 baseline for PBKDF2-HMAC-SHA256


# --------------------------------------------------------------------------- #
# Exceptions                                                                  #
# --------------------------------------------------------------------------- #
class VaultError(Exception):
    """Base class for vault errors."""


class VaultLockedError(VaultError):
    """Vault not unlocked, or the key/device is wrong."""


class VaultIntegrityError(VaultError):
    """Stored data failed authentication (tampered or corrupted)."""


class VaultItemNotFound(VaultError):
    """Requested item does not exist."""


# --------------------------------------------------------------------------- #
# Device fingerprint                                                          #
# --------------------------------------------------------------------------- #
def _windows_machine_guid() -> Optional[str]:
    if not _HAS_WINREG:
        return None
    try:
        key = _winreg.OpenKey(_winreg.HKEY_LOCAL_MACHINE,
                              r"SOFTWARE\Microsoft\Cryptography")
        val, _ = _winreg.QueryValueEx(key, "MachineGuid")
        _winreg.CloseKey(key)
        return str(val)
    except Exception:
        return None


def _device_fingerprint() -> bytes:
    """Stable per-device identifier material. Combined and hashed; never stored
    in clear. Binds the vault to this machine."""
    parts: List[str] = [
        platform.node() or "",
        platform.machine() or "",
        platform.system() or "",
    ]
    try:
        node = uuid.getnode()
        # uuid.getnode() sets the multicast bit (LSB of the first octet) and
        # returns a *random* 48-bit value whenever it cannot read a real hardware
        # MAC (RFC 4122 fallback). That value changes every process start, so
        # folding it into the key material would make the device-bound vault
        # unopenable after a reboot. Only use a genuine (unicast) MAC.
        if not (node >> 40) & 0x01:
            parts.append(str(node))
    except Exception:
        pass
    if platform.system() == "Windows":
        guid = _windows_machine_guid()
        if guid:
            parts.append(guid)
    else:
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                with open(path, "r") as fh:
                    parts.append(fh.read().strip())
                break
            except Exception:
                continue
    raw = "|".join(p for p in parts if p).encode("utf-8", "ignore")
    return hashlib.sha256(raw).digest()


# --------------------------------------------------------------------------- #
# Key providers (the seam M17/TPM plugs into)                                  #
# --------------------------------------------------------------------------- #
class KeyProvider(ABC):
    """Supplies secret material that the vault stretches with PBKDF2 into the
    AES-256 master key. Implementations decide WHERE the secret comes from."""

    name: str = "abstract"

    @abstractmethod
    def get_secret_material(self) -> bytes:
        """Return the secret bytes to feed the KDF. Must be stable across runs
        for the vault to reopen."""
        raise NotImplementedError


class DeviceKeyProvider(KeyProvider):
    """Default: derive from this machine's hardware fingerprint (passwordless)."""

    name = "device"

    def get_secret_material(self) -> bytes:
        return _device_fingerprint()


class PassphraseKeyProvider(KeyProvider):
    """Derive from a user-supplied passphrase (strongest, but breaks the
    passwordless UX since it must be entered to unlock)."""

    name = "passphrase"

    def __init__(self, passphrase: str) -> None:
        if not passphrase:
            raise ValueError("passphrase must be non-empty")
        self._material = passphrase.encode("utf-8")

    def get_secret_material(self) -> bytes:
        return self._material


class CompositeKeyProvider(KeyProvider):
    """Combine several providers (e.g. device + passphrase, later device + TPM)."""

    name = "composite"

    def __init__(self, *providers: KeyProvider) -> None:
        if not providers:
            raise ValueError("at least one provider required")
        self._providers = providers
        self.name = "composite(" + "+".join(p.name for p in providers) + ")"

    def get_secret_material(self) -> bytes:
        joined = b"\x1f".join(p.get_secret_material() for p in self._providers)
        return hashlib.sha256(joined).digest()


# --------------------------------------------------------------------------- #
# Configuration                                                               #
# --------------------------------------------------------------------------- #
def _default_vault_dir() -> str:
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NeuroLock", "vault")
    return os.path.join(os.path.expanduser("~"), ".neurolock", "vault")


@dataclass
class VaultConfig:
    vault_dir: str = field(default_factory=_default_vault_dir)
    iterations: int = _DEFAULT_ITERATIONS
    overwrite_passes: int = 1          # secure-delete overwrite passes


# --------------------------------------------------------------------------- #
# Secure vault                                                                #
# --------------------------------------------------------------------------- #
class SecureVault:
    """AES-256-GCM encrypted, device-bound, per-item key/value store.

    Typical use
    -----------
        with SecureVault() as vault:                  # unlocks (device-bound)
            vault.put_json("profile", profile_dict)
            vault.put_json("normalizer", normalizer.to_dict())
            vault.put_bytes("model", torch_state_bytes)
            salt = vault.get_or_create_device_salt()  # M01 uses this
        # key is wiped on exit
    """

    def __init__(self, config: Optional[VaultConfig] = None,
                 key_provider: Optional[KeyProvider] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        if not _HAS_CRYPTO:
            raise RuntimeError("SecureVault requires the 'cryptography' package "
                               "(pip install cryptography)")
        self._cfg = config or VaultConfig()
        self._provider = key_provider or DeviceKeyProvider()
        self._log = logger or get_logger()
        self._key: Optional[bytearray] = None
        self._lock = threading.RLock()
        os.makedirs(self._cfg.vault_dir, exist_ok=True)

    # -- metadata -------------------------------------------------------------
    @property
    def _meta_path(self) -> str:
        return os.path.join(self._cfg.vault_dir, _META_FILENAME)

    def _load_meta(self) -> Optional[Dict[str, Any]]:
        if not os.path.exists(self._meta_path):
            return None
        with open(self._meta_path, "r") as fh:
            return json.load(fh)

    def _write_meta(self, meta: Dict[str, Any]) -> None:
        self._atomic_write(self._meta_path, json.dumps(meta, indent=2).encode("utf-8"))

    # -- crypto core ----------------------------------------------------------
    @staticmethod
    def _derive_key(material: bytes, salt: bytes, iterations: int) -> bytearray:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=_KEY_LEN,
                         salt=salt, iterations=iterations)
        return bytearray(kdf.derive(material))

    @staticmethod
    def _seal(key: bytearray, header: Dict[str, Any], plaintext: bytes) -> bytes:
        """AES-256-GCM encrypt with the header bound as AAD. Returns a framed blob."""
        header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(_NONCE_LEN)  # fresh per encryption; never reused
        prefix = _MAGIC + len(header_bytes).to_bytes(4, "big") + header_bytes
        aesgcm = AESGCM(bytes(key))
        ciphertext = aesgcm.encrypt(nonce, plaintext, prefix)  # prefix is AAD
        return prefix + nonce + ciphertext

    @staticmethod
    def _open(key: bytearray, blob: bytes) -> bytes:
        """Parse and AES-256-GCM decrypt a framed blob. Raises on tamper/wrong key."""
        if len(blob) < 8 or blob[:4] != _MAGIC:
            raise VaultIntegrityError("bad magic / not a vault blob")
        header_len = int.from_bytes(blob[4:8], "big")
        h_start = 8
        h_end = h_start + header_len
        n_end = h_end + _NONCE_LEN
        if len(blob) < n_end:
            raise VaultIntegrityError("truncated vault blob")
        nonce = blob[h_end:n_end]
        ciphertext = blob[n_end:]
        prefix = blob[:h_end]  # magic + len + header (the AAD used when sealing)
        aesgcm = AESGCM(bytes(key))
        try:
            return aesgcm.decrypt(nonce, ciphertext, prefix)
        except InvalidTag as exc:
            raise VaultIntegrityError("authentication failed (tampered or wrong key)") from exc

    # -- lifecycle ------------------------------------------------------------
    def unlock(self) -> "SecureVault":
        """Derive the master key (once) and verify it against the vault. Creates
        the vault on first use."""
        with self._lock:
            meta = self._load_meta()
            if meta is None:
                self._initialize_vault()
                return self

            salt = bytes.fromhex(meta["kdf"]["salt"])
            iterations = int(meta["kdf"]["iterations"])
            material = self._provider.get_secret_material()
            key = self._derive_key(material, salt, iterations)

            # verify via the encrypted key-check token
            try:
                check = self._open(key, bytes.fromhex(meta["key_check"]))
            except VaultIntegrityError:
                self._zero(key)
                raise VaultLockedError(
                    f"cannot unlock vault with provider '{self._provider.name}' "
                    f"- wrong device, passphrase, or key")
            if check != _KEY_CHECK_TOKEN:
                self._zero(key)
                raise VaultLockedError("key-check token mismatch")

            self._key = key
            self._log.info("vault unlocked (cipher=aes-256-gcm, provider=%s)",
                           self._provider.name)
            return self

    def _initialize_vault(self) -> None:
        salt = os.urandom(_SALT_LEN)
        material = self._provider.get_secret_material()
        key = self._derive_key(material, salt, self._cfg.iterations)
        key_check_blob = self._seal(key, {"item": "__keycheck__", "v": _VAULT_VERSION},
                                    _KEY_CHECK_TOKEN)
        meta = {
            "vault_version": _VAULT_VERSION,
            "cipher": "aes-256-gcm",
            "kdf": {
                "algorithm": "pbkdf2-hmac-sha256",
                "salt": salt.hex(),
                "iterations": self._cfg.iterations,
            },
            "key_check": key_check_blob.hex(),
            "created": time.time(),
            "key_provider": self._provider.name,
        }
        self._write_meta(meta)
        self._key = key
        self._log.info("new vault initialised at %s (provider=%s)",
                       self._cfg.vault_dir, self._provider.name)

    def wipe_key(self) -> None:
        """Best-effort zero the in-memory master key."""
        with self._lock:
            if self._key is not None:
                self._zero(self._key)
                self._key = None

    @staticmethod
    def _zero(buf: bytearray) -> None:
        for i in range(len(buf)):
            buf[i] = 0

    def _require_key(self) -> bytearray:
        if self._key is None:
            raise VaultLockedError("vault is locked - call unlock() first")
        return self._key

    # -- item paths -----------------------------------------------------------
    def _item_path(self, name: str) -> str:
        safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in name) or "item"
        digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
        return os.path.join(self._cfg.vault_dir, f"{safe}.{digest}{_ITEM_SUFFIX}")

    # -- atomic / secure file ops --------------------------------------------
    @staticmethod
    def _atomic_write(path: str, data: bytes) -> None:
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass

    def _secure_delete(self, path: str) -> None:
        try:
            if not os.path.exists(path):
                return
            size = os.path.getsize(path)
            with open(path, "r+b") as fh:
                for _ in range(max(1, self._cfg.overwrite_passes)):
                    fh.seek(0)
                    fh.write(os.urandom(size))
                    fh.flush()
                    os.fsync(fh.fileno())
            os.remove(path)
        except Exception as exc:  # pragma: no cover
            self._log.warning("secure delete best-effort failed for %s (%s)", path, exc)
            try:
                os.remove(path)
            except Exception:
                pass

    # -- public store API -----------------------------------------------------
    def put_bytes(self, name: str, data: bytes, content_type: str = "bytes") -> None:
        with self._lock:
            key = self._require_key()
            now = time.time()
            header = {
                "v": _VAULT_VERSION,
                "item": name,
                "content_type": content_type,
                "created": now,
                "modified": now,
            }
            blob = self._seal(key, header, data)
            self._atomic_write(self._item_path(name), blob)

    def get_bytes(self, name: str) -> bytes:
        with self._lock:
            key = self._require_key()
            path = self._item_path(name)
            if not os.path.exists(path):
                raise VaultItemNotFound(f"no vault item named '{name}'")
            with open(path, "rb") as fh:
                blob = fh.read()
            return self._open(key, blob)

    def put_json(self, name: str, obj: Any) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.put_bytes(name, data, content_type="json")

    def get_json(self, name: str) -> Any:
        return json.loads(self.get_bytes(name).decode("utf-8"))

    def put_array(self, name: str, array: "np.ndarray") -> None:
        if not _HAS_NUMPY:
            raise RuntimeError("put_array requires numpy")
        buf = io.BytesIO()
        np.save(buf, array, allow_pickle=False)
        self.put_bytes(name, buf.getvalue(), content_type="npy")

    def get_array(self, name: str) -> "np.ndarray":
        if not _HAS_NUMPY:
            raise RuntimeError("get_array requires numpy")
        buf = io.BytesIO(self.get_bytes(name))
        return np.load(buf, allow_pickle=False)

    def exists(self, name: str) -> bool:
        return os.path.exists(self._item_path(name))

    def delete(self, name: str) -> None:
        with self._lock:
            self._secure_delete(self._item_path(name))

    def list_items(self) -> List[str]:
        """Item names stored in the vault (read from the authenticated, plaintext
        headers; the payloads stay encrypted)."""
        names: List[str] = []
        for fn in os.listdir(self._cfg.vault_dir):
            if not fn.endswith(_ITEM_SUFFIX):
                continue
            try:
                with open(os.path.join(self._cfg.vault_dir, fn), "rb") as fh:
                    head = fh.read(4096)
                if head[:4] != _MAGIC:
                    continue
                hlen = int.from_bytes(head[4:8], "big")
                header = json.loads(head[8:8 + hlen].decode("utf-8"))
                item = header.get("item")
                if item and item != "__keycheck__":
                    names.append(item)
            except Exception:
                continue
        return sorted(names)

    # -- device salt takeover (from M01) --------------------------------------
    def get_or_create_device_salt(self, length: int = 32) -> bytes:
        """Return the persistent privacy salt M01 hashes with, creating it inside
        the vault on first call. Replaces M01's plaintext salt file."""
        with self._lock:
            try:
                return self.get_bytes("device_salt")
            except VaultItemNotFound:
                salt = os.urandom(length)
                self.put_bytes("device_salt", salt, content_type="salt")
                return salt

    def get_or_create_audit_key(self, length: int = 32) -> bytes:
        """Return the persistent key M04's EncryptedAuditHandler seals the audit
        trail with, creating it inside the vault on first call. Because the key
        lives in the device/TPM-bound vault, the encrypted audit log is readable
        only on the enrolled machine — a copied log file cannot be decrypted
        elsewhere. (This is the seam M04 and M12 call; previously guarded.)"""
        with self._lock:
            try:
                return self.get_bytes("audit_key")
            except VaultItemNotFound:
                key = os.urandom(length)
                self.put_bytes("audit_key", key, content_type="audit_key")
                return key

    def migrate_plaintext_salt(self, plaintext_salt_path: str) -> bool:
        """Import M01's existing plaintext salt into the vault and securely delete
        the original. Returns True if a migration happened."""
        with self._lock:
            if self.exists("device_salt") or not os.path.exists(plaintext_salt_path):
                return False
            try:
                with open(plaintext_salt_path, "rb") as fh:
                    salt = fh.read()
                if not salt:
                    return False
                self.put_bytes("device_salt", salt, content_type="salt")
                self._secure_delete(plaintext_salt_path)
                self._log.info("migrated M01 plaintext salt into the vault")
                return True
            except Exception as exc:  # pragma: no cover
                self._log.warning("salt migration failed (%s)", exc)
                return False

    # -- re-key (migrate to a new provider, e.g. TPM in M17) -----------------
    def rekey(self, new_provider: KeyProvider) -> None:
        """Re-encrypt the whole vault under a key derived from `new_provider`.
        Requires the vault to be currently unlocked."""
        with self._lock:
            old_key = self._require_key()

            # decrypt every item with the old key
            items: Dict[str, bytes] = {}
            for fn in os.listdir(self._cfg.vault_dir):
                if not fn.endswith(_ITEM_SUFFIX):
                    continue
                path = os.path.join(self._cfg.vault_dir, fn)
                with open(path, "rb") as fh:
                    blob = fh.read()
                plaintext = self._open(old_key, blob)
                # recover the item name from the header
                hlen = int.from_bytes(blob[4:8], "big")
                header = json.loads(blob[8:8 + hlen].decode("utf-8"))
                items[header["item"]] = plaintext

            # derive the new key + new salt
            new_salt = os.urandom(_SALT_LEN)
            new_key = self._derive_key(new_provider.get_secret_material(),
                                       new_salt, self._cfg.iterations)

            # rewrite metadata under the new key
            key_check_blob = self._seal(new_key, {"item": "__keycheck__", "v": _VAULT_VERSION},
                                        _KEY_CHECK_TOKEN)
            meta = self._load_meta() or {}
            meta.update({
                "vault_version": _VAULT_VERSION,
                "cipher": "aes-256-gcm",
                "kdf": {
                    "algorithm": "pbkdf2-hmac-sha256",
                    "salt": new_salt.hex(),
                    "iterations": self._cfg.iterations,
                },
                "key_check": key_check_blob.hex(),
                "key_provider": new_provider.name,
                "rekeyed": time.time(),
            })

            # swap in the new key, then rewrite every item under it
            self._zero(old_key)
            self._key = new_key
            self._provider = new_provider
            self._write_meta(meta)
            for name, plaintext in items.items():
                self.put_bytes(name, plaintext)
            self._log.info("vault re-keyed to provider '%s'", new_provider.name)

    # -- context manager ------------------------------------------------------
    def __enter__(self) -> "SecureVault":
        return self.unlock()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.wipe_key()


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
# --------------------------------------------------------------------------- #
def _selftest() -> None:
    import tempfile
    import shutil

    logger = get_logger()
    tmp = tempfile.mkdtemp(prefix="nlvault_")
    print("\n" + "=" * 70)
    print(" NeuroLock M03 - Secure Vault  (self-test)")
    print(f" Vault dir: {tmp}")
    print(" Cipher: AES-256-GCM   KDF: PBKDF2-HMAC-SHA256")
    print("=" * 70 + "\n")

    passed = 0
    failed = 0

    def check(label: str, cond: bool) -> None:
        nonlocal passed, failed
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        if cond:
            passed += 1
        else:
            failed += 1

    try:
        cfg = VaultConfig(vault_dir=tmp, iterations=50_000)  # lower iters for fast test

        # 1. round-trip json, bytes, array
        with SecureVault(cfg, DeviceKeyProvider(), logger) as vault:
            profile = {"user": "u1", "dwell_mean": 103.5, "samples": 4000}
            vault.put_json("profile", profile)
            check("profile json round-trips", vault.get_json("profile") == profile)

            blob = os.urandom(2048)  # stand-in for model weights
            vault.put_bytes("model", blob)
            check("model bytes round-trip", vault.get_bytes("model") == blob)

            if _HAS_NUMPY:
                arr = np.random.default_rng(0).standard_normal((16, 8)).astype("float32")
                vault.put_array("normalizer_mean", arr)
                check("numpy array round-trips",
                      bool(np.allclose(vault.get_array("normalizer_mean"), arr)))

            # 2. device salt stability
            s1 = vault.get_or_create_device_salt()
            s2 = vault.get_or_create_device_salt()
            check("device salt is stable across calls", s1 == s2 and len(s1) == 32)

            # 3. listing & existence
            items = vault.list_items()
            check("list_items finds stored items",
                  "profile" in items and "model" in items and "__keycheck__" not in items)

        # 4. on-disk is NOT plaintext
        with open(vault._item_path("profile"), "rb") as fh:
            raw = fh.read()
        check("ciphertext on disk contains no plaintext marker", b"dwell_mean" not in raw)

        # 5. tamper detection
        path = vault._item_path("model")
        data = bytearray(open(path, "rb").read())
        data[-1] ^= 0x01  # flip a ciphertext bit
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        with SecureVault(cfg, DeviceKeyProvider(), logger) as v2:
            try:
                v2.get_bytes("model")
                check("tampered item is rejected", False)
            except VaultIntegrityError:
                check("tampered item is rejected", True)
            v2.put_bytes("model", blob)  # repair the deliberately corrupted item

        # 6. wrong key / wrong provider is rejected at unlock
        try:
            SecureVault(cfg, PassphraseKeyProvider("not-the-device-key"), logger).unlock()
            check("wrong provider rejected at unlock", False)
        except VaultLockedError:
            check("wrong provider rejected at unlock", True)

        # 7. persistence: reopen with the original provider
        with SecureVault(cfg, DeviceKeyProvider(), logger) as v3:
            check("vault reopens & decrypts after close",
                  v3.get_json("profile")["user"] == "u1")

        # 8. rekey to a passphrase, then verify access flips
        with SecureVault(cfg, DeviceKeyProvider(), logger) as v4:
            v4.rekey(PassphraseKeyProvider("new-master-passphrase"))
        ok_new = False
        with SecureVault(cfg, PassphraseKeyProvider("new-master-passphrase"), logger) as v5:
            ok_new = v5.get_json("profile") == {"user": "u1", "dwell_mean": 103.5, "samples": 4000}
        old_fails = False
        try:
            SecureVault(cfg, DeviceKeyProvider(), logger).unlock()
        except VaultLockedError:
            old_fails = True
        check("rekey: new provider works, old provider fails", ok_new and old_fails)

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    if not _HAS_CRYPTO:
        print("Install the 'cryptography' package to run the vault: "
              "pip install cryptography")
    else:
        _selftest()
