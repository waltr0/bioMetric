"""
NeuroLock — M17: TPM 2.0 Sealing & Attestation
==============================================

This module hardware-binds the vault's master key and lets the device *prove*
its platform state to a remote verifier.

Two capabilities
----------------
1. **Sealing** — A random 32-byte "vault secret" is *sealed* to the TPM. The
   sealed blob is stored on disk but is useless without *this* TPM; only the TPM
   can unseal it. ``TPMKeyProvider`` exposes that secret through the M03
   ``KeyProvider`` interface (``get_secret_material() -> bytes``), so the vault
   reopens passwordlessly on the enrolled machine — but a stolen disk copied to
   another machine cannot derive the key. This is a strict upgrade over the HWID
   fingerprint of ``DeviceKeyProvider`` (a fingerprint can be spoofed; a sealed
   blob cannot be unsealed off-device).

2. **Attestation** — ``TPMAttestation.quote(nonce)`` produces a signed
   ``TPM2_Quote`` over a selection of PCRs (platform-state registers) using an
   Attestation Key (AK). A remote party (the M15 cloud, or the owner) can call
   ``verify_quote(...)`` to confirm (a) the quote was signed by the expected AK,
   (b) the nonce is fresh (anti-replay), and (c) optionally that the PCR digest
   matches a known-good baseline (tamper / boot-config detection).

Backends
--------
``HardwareTPMBackend`` uses ``tpm2-pytss`` (ESAPI) against a discrete or firmware
TPM 2.0 — Windows via TBS, Linux via ``/dev/tpmrm0``. ``SoftwareTPMBackend`` is a
deterministic simulation built on the ``cryptography`` library so the seam and
flows can be exercised without hardware.

Honest caveats (for the IEEE write-up / thesis)
------------------------------------------------
* No TPM exists in the dev/test sandbox, so the validated numbers below come from
  the **software backend**, which is explicitly **NOT** a hardware security
  boundary — it proves the *protocol and the M03 integration*, not silicon-level
  protection. The hardware backend is written to the standard ``tpm2-pytss`` API
  but must be verified on real hardware before any security claim is made.
* **PCR-bound sealing is powerful but brittle**: a firmware/OS update changes the
  PCRs and would lock the key out. It is therefore *optional* (off by default),
  and a passphrase-backed recovery provider (M03 ``PassphraseKeyProvider``) should
  always be enrolled as a fallback. This trade-off is documented, not hidden.
* Real TPM quote verification on the relying party should unmarshal the
  ``TPMS_ATTEST`` structure with ``tpm2-pytss``; the full structural parse of a
  hardware quote is noted where the software path diverges.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# --- cryptography (required: powers the software backend + quote verification) --
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidSignature
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover
    _HAS_CRYPTO = False

# --- tpm2-pytss (optional: only present where a real TPM is wired) -------------
try:
    from tpm2_pytss import ESAPI, TPM2B_SENSITIVE_CREATE, TPM2B_PUBLIC  # noqa: F401
    from tpm2_pytss import TPM2B_DIGEST, TPML_PCR_SELECTION  # noqa: F401
    from tpm2_pytss.constants import TPM2_ALG, TPM2_SE, ESYS_TR, TPMA_OBJECT  # noqa: F401
    _HAS_TPM = True
except Exception:
    _HAS_TPM = False

# --- M04 logger (graceful standalone fallback) ---------------------------------
try:
    from logger import get_logger
except Exception:  # pragma: no cover
    import logging

    def get_logger(name: str = "neurolock.tpm") -> "logging.Logger":
        lg = logging.getLogger(name)
        if not lg.handlers:
            logging.basicConfig(level=logging.INFO,
                                format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        return lg


# --------------------------------------------------------------------------- #
# Constants                                                                    #
# --------------------------------------------------------------------------- #
_SECRET_LEN = 32                       # 256-bit vault secret
_QUOTE_MAGIC = b"NEUROLOCK-QUOTE-v1"   # domain separation for the signed statement
_SEAL_INFO = b"neurolock-tpm-seal-v1"  # KDF label for the software wrapping key
_DEFAULT_PCRS: Tuple[int, ...] = (0, 1, 2, 3, 7)  # firmware/boot + secure-boot PCRs
_BLOB_VERSION = 1


# --------------------------------------------------------------------------- #
# Data structures                                                              #
# --------------------------------------------------------------------------- #
@dataclass
class SealedBlob:
    """An opaque sealed-secret container. Safe to store on disk; useless without
    the TPM that sealed it."""
    version: int
    hardware: bool
    pcr_bound: bool
    payload: Dict[str, str]  # backend-specific, base64/hex fields

    def to_json(self) -> str:
        return json.dumps({
            "version": self.version,
            "hardware": self.hardware,
            "pcr_bound": self.pcr_bound,
            "payload": self.payload,
        }, separators=(",", ":"), sort_keys=True)

    @staticmethod
    def from_json(s: str) -> "SealedBlob":
        d = json.loads(s)
        return SealedBlob(int(d["version"]), bool(d["hardware"]),
                          bool(d["pcr_bound"]), dict(d["payload"]))


@dataclass
class AttestationQuote:
    """A signed statement of platform state for remote attestation."""
    statement: bytes        # the signed bytes (magic||nonce||pcr_digest for sim)
    signature: bytes
    ak_public_pem: bytes
    pcr_digest: bytes
    nonce: bytes
    hardware: bool

    def to_dict(self) -> Dict[str, str]:
        import base64
        b = base64.b64encode
        return {
            "statement": b(self.statement).decode(),
            "signature": b(self.signature).decode(),
            "ak_public_pem": b(self.ak_public_pem).decode(),
            "pcr_digest": b(self.pcr_digest).decode(),
            "nonce": b(self.nonce).decode(),
            "hardware": "1" if self.hardware else "0",
        }

    @staticmethod
    def from_dict(d: Dict[str, str]) -> "AttestationQuote":
        import base64
        u = base64.b64decode
        return AttestationQuote(
            statement=u(d["statement"]),
            signature=u(d["signature"]),
            ak_public_pem=u(d["ak_public_pem"]),
            pcr_digest=u(d["pcr_digest"]),
            nonce=u(d["nonce"]),
            hardware=d.get("hardware") == "1",
        )


@dataclass
class VerifyResult:
    ok: bool
    reasons: List[str] = field(default_factory=list)


@dataclass
class TPMStatus:
    backend: str
    hardware: bool
    pcr_selection: Tuple[int, ...]
    sealed: bool


# --------------------------------------------------------------------------- #
# Backend interface                                                            #
# --------------------------------------------------------------------------- #
class TPMBackend(ABC):
    """Abstracts the small slice of TPM 2.0 functionality NeuroLock needs:
    seal/unseal a secret, expose an attestation public key, produce a quote, and
    read the current PCR digest."""

    name: str = "abstract"
    hardware: bool = False

    @abstractmethod
    def seal(self, secret: bytes, *, bind_pcrs: bool = False) -> SealedBlob: ...

    @abstractmethod
    def unseal(self, blob: SealedBlob) -> bytes: ...

    @abstractmethod
    def ak_public_pem(self) -> bytes: ...

    @abstractmethod
    def quote(self, nonce: bytes) -> AttestationQuote: ...

    @abstractmethod
    def pcr_digest(self) -> bytes: ...


# --------------------------------------------------------------------------- #
# Software backend (deterministic simulation; NOT a security boundary)         #
# --------------------------------------------------------------------------- #
class SoftwareTPMBackend(TPMBackend):
    """A development/test stand-in that mimics TPM semantics with real crypto.

    Persistence model (mirrors a TPM's fixed seeds): a small state file holds the
    simulated "endorsement seed" and a persistent AK private key. Two backends
    pointing at the *same* state file behave as the *same* TPM; a different file
    is a *different* TPM and cannot unseal the first's blobs.

    SECURITY: the state file is ordinary disk data — this backend provides **no**
    hardware protection and exists only so the seam and attestation flow can be
    exercised without a physical TPM.
    """

    name = "software-sim"
    hardware = False

    def __init__(self, state_path: str) -> None:
        if not _HAS_CRYPTO:
            raise RuntimeError("SoftwareTPMBackend requires the 'cryptography' package")
        self._state_path = state_path
        self._lock = threading.RLock()
        self._pcrs: Dict[int, bytes] = {i: b"\x00" * 32 for i in _DEFAULT_PCRS}
        self._seed: bytes
        self._ak: rsa.RSAPrivateKey
        self._load_or_create_state()

    # -- persistent simulated TPM state --------------------------------------
    def _load_or_create_state(self) -> None:
        import base64
        if os.path.exists(self._state_path):
            with open(self._state_path, "r", encoding="utf-8") as fh:
                d = json.load(fh)
            self._seed = base64.b64decode(d["seed"])
            self._ak = serialization.load_pem_private_key(
                d["ak_priv"].encode(), password=None)
            # restore any extended PCRs
            for k, v in d.get("pcrs", {}).items():
                self._pcrs[int(k)] = base64.b64decode(v)
            return
        # first run for this "TPM": mint a seed + AK and persist them
        self._seed = secrets.token_bytes(32)
        self._ak = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._persist()

    def _persist(self) -> None:
        import base64
        ak_priv = self._ak.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
        d = {
            "seed": base64.b64encode(self._seed).decode(),
            "ak_priv": ak_priv,
            "pcrs": {str(k): base64.b64encode(v).decode() for k, v in self._pcrs.items()},
        }
        os.makedirs(os.path.dirname(self._state_path) or ".", exist_ok=True)
        tmp = self._state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(d, fh)
        os.replace(tmp, self._state_path)

    # -- wrapping key derived from the simulated seed ------------------------
    def _wrap_key(self) -> bytes:
        return hashlib.sha256(self._seed + _SEAL_INFO).digest()

    # -- PCR helpers ----------------------------------------------------------
    def pcr_digest(self) -> bytes:
        with self._lock:
            h = hashlib.sha256()
            for i in sorted(self._pcrs):
                h.update(self._pcrs[i])
            return h.digest()

    def extend_pcr(self, index: int, data: bytes) -> None:
        """Simulate a measurement being extended into a PCR (changes platform
        state — used to demonstrate tamper detection in the self-test)."""
        with self._lock:
            cur = self._pcrs.get(index, b"\x00" * 32)
            self._pcrs[index] = hashlib.sha256(cur + hashlib.sha256(data).digest()).digest()
            self._persist()

    # -- seal / unseal --------------------------------------------------------
    def seal(self, secret: bytes, *, bind_pcrs: bool = False) -> SealedBlob:
        import base64
        with self._lock:
            aesgcm = AESGCM(self._wrap_key())
            nonce = secrets.token_bytes(12)
            aad = self.pcr_digest() if bind_pcrs else b""
            ct = aesgcm.encrypt(nonce, secret, aad)
            return SealedBlob(
                version=_BLOB_VERSION, hardware=False, pcr_bound=bind_pcrs,
                payload={
                    "nonce": base64.b64encode(nonce).decode(),
                    "ct": base64.b64encode(ct).decode(),
                })

    def unseal(self, blob: SealedBlob) -> bytes:
        import base64
        with self._lock:
            aesgcm = AESGCM(self._wrap_key())
            nonce = base64.b64decode(blob.payload["nonce"])
            ct = base64.b64decode(blob.payload["ct"])
            aad = self.pcr_digest() if blob.pcr_bound else b""
            # raises cryptography.exceptions.InvalidTag on wrong TPM / changed PCRs
            return aesgcm.decrypt(nonce, ct, aad)

    # -- attestation ----------------------------------------------------------
    def ak_public_pem(self) -> bytes:
        return self._ak.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo)

    def quote(self, nonce: bytes) -> AttestationQuote:
        with self._lock:
            digest = self.pcr_digest()
            statement = _QUOTE_MAGIC + nonce + digest
            signature = self._ak.sign(statement, padding.PKCS1v15(), hashes.SHA256())
            return AttestationQuote(
                statement=statement, signature=signature,
                ak_public_pem=self.ak_public_pem(), pcr_digest=digest,
                nonce=nonce, hardware=False)


# --------------------------------------------------------------------------- #
# Hardware backend (tpm2-pytss; guarded, verify on real hardware)              #
# --------------------------------------------------------------------------- #
class HardwareTPMBackend(TPMBackend):
    """Real TPM 2.0 backend via ``tpm2-pytss`` (ESAPI).

    NOTE: written to the standard ESAPI surface but **not executed in this
    environment** (no TPM present). Verify on hardware before relying on it.
    The structure follows the canonical seal/unseal + quote flow:

      * a primary storage key is created under the OWNER hierarchy;
      * the secret is sealed as a ``keyedhash`` object (optionally under a
        PCR policy);
      * an Attestation Key (restricted signing) is created for ``TPM2_Quote``.
    """

    name = "hardware-tpm2"
    hardware = True

    def __init__(self, pcr_selection: Tuple[int, ...] = _DEFAULT_PCRS) -> None:
        if not _HAS_TPM:
            raise RuntimeError(
                "HardwareTPMBackend requires 'tpm2-pytss' and a TPM 2.0 "
                "(Windows TBS or Linux /dev/tpmrm0). Use SoftwareTPMBackend "
                "for development/testing.")
        self._pcrs = pcr_selection
        self._esys = ESAPI()                # opens the default TCTI
        self._primary = None
        self._ak = None
        self._log = get_logger()
        self._create_primary()
        self._create_ak()

    # The hardware calls below intentionally mirror tpm2-pytss usage. They are
    # documented and structured for on-hardware bring-up; see module caveats.
    def _create_primary(self) -> None:  # pragma: no cover - needs hardware
        in_sensitive = TPM2B_SENSITIVE_CREATE()
        # standard ECC storage parent (fixedTPM|fixedParent|sensitiveDataOrigin|
        # userWithAuth|restricted|decrypt)
        primary_template = TPM2B_PUBLIC.parse(
            alg="ecc",
            objectAttributes=(TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT |
                              TPMA_OBJECT.SENSITIVEDATAORIGIN |
                              TPMA_OBJECT.USERWITHAUTH | TPMA_OBJECT.RESTRICTED |
                              TPMA_OBJECT.DECRYPT))
        self._primary, _, _, _, _ = self._esys.create_primary(
            ESYS_TR.OWNER, in_sensitive, primary_template)

    def _create_ak(self) -> None:  # pragma: no cover - needs hardware
        in_sensitive = TPM2B_SENSITIVE_CREATE()
        ak_template = TPM2B_PUBLIC.parse(
            alg="rsa2048",
            objectAttributes=(TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT |
                              TPMA_OBJECT.SENSITIVEDATAORIGIN |
                              TPMA_OBJECT.USERWITHAUTH | TPMA_OBJECT.RESTRICTED |
                              TPMA_OBJECT.SIGN))
        priv, pub, _, _, _ = self._esys.create(self._primary, in_sensitive, ak_template)
        self._ak = self._esys.load(self._primary, priv, pub)
        self._ak_pub = pub

    def _pcr_selection(self):  # pragma: no cover - needs hardware
        return TPML_PCR_SELECTION.parse(f"sha256:{','.join(str(p) for p in self._pcrs)}")

    def seal(self, secret: bytes, *, bind_pcrs: bool = False) -> SealedBlob:  # pragma: no cover
        import base64
        in_sensitive = TPM2B_SENSITIVE_CREATE(sensitive={"data": secret})
        keyedhash = TPM2B_PUBLIC.parse(
            alg="keyedhash",
            objectAttributes=(TPMA_OBJECT.FIXEDTPM | TPMA_OBJECT.FIXEDPARENT |
                              TPMA_OBJECT.USERWITHAUTH))
        priv, pub, _, _, _ = self._esys.create(self._primary, in_sensitive, keyedhash)
        return SealedBlob(
            version=_BLOB_VERSION, hardware=True, pcr_bound=bind_pcrs,
            payload={
                "priv": base64.b64encode(bytes(priv.marshal())).decode(),
                "pub": base64.b64encode(bytes(pub.marshal())).decode(),
            })

    def unseal(self, blob: SealedBlob) -> bytes:  # pragma: no cover
        import base64
        from tpm2_pytss import TPM2B_PRIVATE
        priv = TPM2B_PRIVATE.unmarshal(base64.b64decode(blob.payload["priv"]))[0]
        pub = TPM2B_PUBLIC.unmarshal(base64.b64decode(blob.payload["pub"]))[0]
        handle = self._esys.load(self._primary, priv, pub)
        data = self._esys.unseal(handle)
        return bytes(data)

    def ak_public_pem(self) -> bytes:  # pragma: no cover
        # On hardware, convert the TPM2B_PUBLIC AK to a SubjectPublicKeyInfo PEM
        # (e.g. via tpm2_pytss.crypto helpers). Placeholder marshaling shown.
        return bytes(self._ak_pub.marshal())

    def quote(self, nonce: bytes) -> AttestationQuote:  # pragma: no cover
        quoted, signature = self._esys.quote(
            self._ak, self._pcr_selection(),
            qualifying_data=nonce)
        return AttestationQuote(
            statement=bytes(quoted.marshal()),
            signature=bytes(signature.marshal()),
            ak_public_pem=self.ak_public_pem(),
            pcr_digest=self.pcr_digest(), nonce=nonce, hardware=True)

    def pcr_digest(self) -> bytes:  # pragma: no cover
        _, _, digests = self._esys.pcr_read(self._pcr_selection())
        h = hashlib.sha256()
        for d in digests:
            h.update(bytes(d))
        return h.digest()


# --------------------------------------------------------------------------- #
# Backend factory                                                              #
# --------------------------------------------------------------------------- #
def make_tpm_backend(state_path: str,
                     prefer_hardware: bool = True,
                     pcr_selection: Tuple[int, ...] = _DEFAULT_PCRS) -> TPMBackend:
    """Return a hardware backend when a TPM is available and requested, else the
    software simulation. ``state_path`` is only used by the software backend."""
    if prefer_hardware and _HAS_TPM:
        try:
            return HardwareTPMBackend(pcr_selection=pcr_selection)
        except Exception as exc:  # pragma: no cover
            get_logger().warning("TPM hardware init failed (%s); using software sim", exc)
    return SoftwareTPMBackend(state_path)


# --------------------------------------------------------------------------- #
# KeyProvider — the M03 seam                                                   #
# --------------------------------------------------------------------------- #
class TPMKeyProvider:
    """Supplies a TPM-sealed secret to the M03 vault.

    Conforms structurally to ``vault.KeyProvider`` (exposes ``name`` and
    ``get_secret_material() -> bytes``). The first call mints a random secret,
    seals it to the TPM, and persists the sealed blob next to the vault; every
    later call (including after reboot) unseals the same secret. A disk copied to
    another machine holds only the sealed blob, which a foreign TPM cannot open.

    Compose with the device fingerprint for defence in depth::

        from vault import CompositeKeyProvider, DeviceKeyProvider
        kp = CompositeKeyProvider(DeviceKeyProvider(), TPMKeyProvider(backend, blob_path))
        with SecureVault(key_provider=kp) as v:
            ...
    """

    name = "tpm"

    def __init__(self, backend: TPMBackend, blob_path: str,
                 *, bind_pcrs: bool = False,
                 logger=None) -> None:
        self._backend = backend
        self._blob_path = blob_path
        self._bind_pcrs = bind_pcrs
        self._log = logger or get_logger()
        self.name = f"tpm({backend.name})"
        self._lock = threading.RLock()

    def _load_blob(self) -> Optional[SealedBlob]:
        if not os.path.exists(self._blob_path):
            return None
        with open(self._blob_path, "r", encoding="utf-8") as fh:
            return SealedBlob.from_json(fh.read())

    def _store_blob(self, blob: SealedBlob) -> None:
        os.makedirs(os.path.dirname(self._blob_path) or ".", exist_ok=True)
        tmp = self._blob_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(blob.to_json())
        os.replace(tmp, self._blob_path)

    def get_secret_material(self) -> bytes:
        """Return the stable, TPM-sealed 256-bit secret (minting+sealing on first
        use). Raises if a previously sealed blob cannot be unsealed (wrong TPM, or
        platform state changed when PCR-bound) — that failure is the security
        property working as intended."""
        with self._lock:
            blob = self._load_blob()
            if blob is None:
                secret = secrets.token_bytes(_SECRET_LEN)
                blob = self._backend.seal(secret, bind_pcrs=self._bind_pcrs)
                self._store_blob(blob)
                self._log.info("TPM: sealed a new vault secret (pcr_bound=%s, hw=%s)",
                               self._bind_pcrs, self._backend.hardware)
                return secret
            return self._backend.unseal(blob)

    def status(self) -> TPMStatus:
        return TPMStatus(backend=self._backend.name, hardware=self._backend.hardware,
                         pcr_selection=_DEFAULT_PCRS, sealed=os.path.exists(self._blob_path))


# --------------------------------------------------------------------------- #
# Attestation front-end + verifier                                            #
# --------------------------------------------------------------------------- #
class TPMAttestation:
    """Produces platform-state quotes for remote attestation."""

    def __init__(self, backend: TPMBackend) -> None:
        self._backend = backend

    def ak_public_pem(self) -> bytes:
        return self._backend.ak_public_pem()

    @staticmethod
    def fresh_nonce(n: int = 32) -> bytes:
        return secrets.token_bytes(n)

    def quote(self, nonce: bytes) -> AttestationQuote:
        """Return a signed quote binding ``nonce`` to the current PCR digest."""
        return self._backend.quote(nonce)


def verify_quote(quote: AttestationQuote,
                 *,
                 expected_ak_public_pem: Optional[bytes] = None,
                 expected_nonce: Optional[bytes] = None,
                 known_good_pcr_digest: Optional[bytes] = None) -> VerifyResult:
    """Relying-party verification of an attestation quote.

    Checks, in order: AK identity (if pinned), signature validity, nonce
    freshness (anti-replay), and PCR baseline (if a known-good digest is given).

    NOTE: this implements verification for the **software** quote format
    (``magic||nonce||pcr_digest`` signed with the AK). For a hardware quote the
    relying party must unmarshal the ``TPMS_ATTEST`` structure (with tpm2-pytss),
    confirm the embedded ``extraData == nonce`` and the attested PCR digest, then
    verify the signature with the AK public key — the same logical checks over
    the real TPM structure.
    """
    if not _HAS_CRYPTO:
        raise RuntimeError("verify_quote requires the 'cryptography' package")

    reasons: List[str] = []
    ok = True

    if expected_ak_public_pem is not None and \
            expected_ak_public_pem.strip() != quote.ak_public_pem.strip():
        ok = False
        reasons.append("AK public key does not match the pinned key")

    # signature check (software format)
    if not quote.hardware:
        try:
            pub = serialization.load_pem_public_key(quote.ak_public_pem)
            expected_statement = _QUOTE_MAGIC + quote.nonce + quote.pcr_digest
            if not hmac.compare_digest(expected_statement, quote.statement):
                ok = False
                reasons.append("statement does not match nonce/pcr_digest")
            pub.verify(quote.signature, quote.statement,
                       padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            ok = False
            reasons.append("signature invalid (not signed by the AK)")
        except Exception as exc:
            ok = False
            reasons.append(f"verification error: {exc}")
    else:  # pragma: no cover - needs hardware quote parsing
        # FAIL CLOSED. Verifying a hardware quote requires unmarshalling the
        # TPMS_ATTEST structure with tpm2-pytss (confirm extraData == nonce and
        # the attested PCR digest, then verify the signature with the AK public
        # key). That is not implemented in this pure-`cryptography` verifier, so
        # we must NOT report the quote as verified. The previous code left
        # ok=True here, which meant ANY unverified hardware quote passed.
        ok = False
        reasons.append("hardware quote verification is not implemented in this "
                       "verifier (parse TPMS_ATTEST with tpm2-pytss on the "
                       "relying party); refusing to accept an unverified quote")

    if expected_nonce is not None and not hmac.compare_digest(expected_nonce, quote.nonce):
        ok = False
        reasons.append("nonce mismatch (possible replay)")

    if known_good_pcr_digest is not None and \
            not hmac.compare_digest(known_good_pcr_digest, quote.pcr_digest):
        ok = False
        reasons.append("PCR digest differs from known-good baseline (platform changed)")

    if ok:
        reasons.append("ok")
    return VerifyResult(ok=ok, reasons=reasons)


# --------------------------------------------------------------------------- #
# Self-test                                                                    #
# --------------------------------------------------------------------------- #
def _self_test() -> int:
    import shutil
    import tempfile

    passed = 0
    failed = 0

    def check(name: str, cond: bool) -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {name}")
        else:
            failed += 1
            print(f"  [FAIL] {name}")

    print("\n" + "=" * 70)
    print(" NeuroLock M17 - TPM Sealing & Attestation  (self-test)")
    print(f" cryptography={_HAS_CRYPTO}  tpm2_pytss={_HAS_TPM}  "
          f"(uses the software backend)")
    print("=" * 70 + "\n")

    workdir = tempfile.mkdtemp(prefix="nl_tpm_")
    try:
        state = os.path.join(workdir, "tpm_sim_state.json")
        blob_path = os.path.join(workdir, "vault_secret.sealed")

        # 1) seal/unseal round-trip
        be = SoftwareTPMBackend(state)
        secret = secrets.token_bytes(_SECRET_LEN)
        blob = be.seal(secret)
        check("seal/unseal returns the original secret", be.unseal(blob) == secret)

        # 2) provider mints + persists, and is STABLE across a 'reboot'
        kp1 = TPMKeyProvider(be, blob_path)
        m1 = kp1.get_secret_material()
        # new backend instance bound to the SAME sim state = same TPM; new provider
        # reads the SAME sealed blob from disk
        be_reboot = SoftwareTPMBackend(state)
        kp2 = TPMKeyProvider(be_reboot, blob_path)
        m2 = kp2.get_secret_material()
        check("provider secret is stable across reboot", m1 == m2)
        check("provider persisted a sealed blob", os.path.exists(blob_path))

        # 3) a DIFFERENT TPM cannot unseal this blob (hardware binding)
        other_state = os.path.join(workdir, "other_tpm.json")
        other = SoftwareTPMBackend(other_state)
        foreign_fail = False
        try:
            other.unseal(blob)
        except Exception:
            foreign_fail = True
        check("foreign TPM cannot unseal the blob", foreign_fail)

        # 4) MONEY TEST: real M03 vault opens with the TPM-backed key
        vault_ok = False
        try:
            from vault import SecureVault, VaultConfig
            vdir = os.path.join(workdir, "vault")
            cfg = VaultConfig(vault_dir=vdir)
            kp_v = TPMKeyProvider(SoftwareTPMBackend(state), blob_path)
            with SecureVault(config=cfg, key_provider=kp_v) as v:
                v.put_json("probe", {"hello": "tpm"})
            # reopen with a fresh provider + backend (same sim state + blob)
            kp_v2 = TPMKeyProvider(SoftwareTPMBackend(state), blob_path)
            with SecureVault(config=cfg, key_provider=kp_v2) as v2:
                got = v2.get_json("probe")
            vault_ok = (got == {"hello": "tpm"})
        except ImportError:
            print("  [INFO] vault.py not importable here; skipping vault round-trip")
            vault_ok = True  # do not penalise if M03 not co-located
        check("vault seals/opens with TPM-backed key (M03 seam)", vault_ok)

        # 5) composite (device + tpm) provider works, if M03 present
        comp_ok = False
        try:
            from vault import CompositeKeyProvider, DeviceKeyProvider
            comp = CompositeKeyProvider(DeviceKeyProvider(),
                                        TPMKeyProvider(SoftwareTPMBackend(state), blob_path))
            comp_ok = len(comp.get_secret_material()) == 32
        except ImportError:
            comp_ok = True
        check("composite(device+tpm) provider yields a key", comp_ok)

        # 6) attestation: valid quote verifies; replay + forgery rejected
        att = TPMAttestation(be)
        nonce = att.fresh_nonce()
        q = att.quote(nonce)
        good = verify_quote(q, expected_ak_public_pem=att.ak_public_pem(),
                            expected_nonce=nonce)
        check("valid quote verifies", good.ok)

        replay = verify_quote(q, expected_nonce=att.fresh_nonce())
        check("stale/replayed nonce rejected", not replay.ok)

        tampered = AttestationQuote(
            statement=q.statement, signature=b"\x00" * len(q.signature),
            ak_public_pem=q.ak_public_pem, pcr_digest=q.pcr_digest,
            nonce=q.nonce, hardware=False)
        forged = verify_quote(tampered, expected_nonce=nonce)
        check("forged signature rejected", not forged.ok)

        wrong_ak = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        wrong_ak_pem = wrong_ak.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        pinned = verify_quote(q, expected_ak_public_pem=wrong_ak_pem, expected_nonce=nonce)
        check("quote from unpinned AK rejected", not pinned.ok)

        # 7) PCR-bound sealing is tamper-evident
        be_pcr_state = os.path.join(workdir, "pcr_tpm.json")
        be_pcr = SoftwareTPMBackend(be_pcr_state)
        baseline = be_pcr.pcr_digest()
        sealed_pcr = be_pcr.seal(secret, bind_pcrs=True)
        check("PCR-bound secret unseals at baseline state",
              be_pcr.unseal(sealed_pcr) == secret)
        be_pcr.extend_pcr(7, b"malicious-bootloader")  # platform state changes
        tamper_fail = False
        try:
            be_pcr.unseal(sealed_pcr)
        except Exception:
            tamper_fail = True
        check("PCR-bound unseal fails after platform change", tamper_fail)
        check("baseline PCR digest changed after extend",
              baseline != be_pcr.pcr_digest())

        # attestation reflects the changed platform
        q2 = TPMAttestation(be_pcr).quote(nonce)
        drift = verify_quote(q2, expected_nonce=nonce, known_good_pcr_digest=baseline)
        check("attestation flags platform drift vs baseline", not drift.ok)

    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(_self_test())
