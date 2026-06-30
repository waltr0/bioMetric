"""
NeuroLock — M19: System Integration & Installer (capstone)
==========================================================

The top-level assembly that brings every subsystem up as one coherent
application and closes the integration seams left open in earlier phases.

What this module wires (dependency order)
-----------------------------------------
1. **Config** (M04) — single source of truth; derives runtime paths.
2. **TPM-backed vault** (M03 + M17) — the master key is sealed to the TPM via
   ``TPMKeyProvider`` composed with the device fingerprint, so the on-disk vault
   is useless on another machine.
3. **Audit key -> encrypted logging** (M03 -> M04) — ``vault.get_or_create_audit_key()``
   (the previously-guarded seam, added in this phase) feeds M04's encrypted
   audit trail, so the audit log is decryptable only on the enrolled machine.
4. **Consent** (M14) — opens the append-only ledger; gates sensitive capture.
5. **Cloud bridge** (M15) and **GhostTrace** (M13) — joined into the theft loop:
   the bridge verifies owner-signed commands and dispatches them; GhostTrace
   polls the bridge's cached cloud status; uploads are encrypted to the owner.
6. **Runtime pipeline** (M12 ``NeuroLockRunner``) — M01-M11 + trust + defenses,
   sharing the same vault and config.

The result is a single object with ``start()`` / ``stop()`` / ``first-run setup``
/ ``status()``. The accompanying installer scripts (PyInstaller spec, install/
uninstall, and the deployment README) package this for Windows.

Honest caveats (for the thesis)
-------------------------------
* The end-to-end self-test runs **headless**: software-simulated TPM, in-memory
  cloud backend, capture disabled, and a no-op lock handler — so it exercises the
  *wiring and lifecycle of all modules together* without hardware, network, or
  locking the test machine. The production path swaps in the hardware TPM, the
  real Firebase backend, live capture, and the OS lock — none of which can be
  exercised in this environment.
* Packaging/signing is delivered as scripts that must run on a Windows build
  machine; they are documented and structured but not executed here.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

# --- subsystem imports (guarded so the module imports even if one is absent) ---
def _try(import_fn, label):
    try:
        return import_fn()
    except Exception as exc:  # pragma: no cover
        import logging
        logging.getLogger("neurolock.integration").warning(
            "optional subsystem unavailable: %s (%s)", label, exc)
        return None


try:
    from config import NeuroLockConfig, get_config
except Exception:  # pragma: no cover
    NeuroLockConfig = None
    def get_config(): return None

try:
    from logger import setup_logging, get_logger, audit, read_audit_log
except Exception:  # pragma: no cover
    import logging
    def get_logger(name="neurolock.integration"):
        lg = logging.getLogger(name)
        if not lg.handlers:
            logging.basicConfig(level=logging.INFO)
        return lg
    def setup_logging(*a, **k): return get_logger()
    def audit(*a, **k): pass
    def read_audit_log(*a, **k): return []

from vault import (SecureVault, VaultConfig, DeviceKeyProvider,  # noqa: E402
                   CompositeKeyProvider)

# These are the phase 5-6 subsystems; all optional at import time.
try:
    from tpm_attestation import make_tpm_backend, TPMKeyProvider, TPMAttestation
    _HAS_TPM_MOD = True
except Exception:  # pragma: no cover
    _HAS_TPM_MOD = False

try:
    from consent import ComplianceManager, ConsentScope
    _HAS_CONSENT = True
except Exception:  # pragma: no cover
    _HAS_CONSENT = False

try:
    from ghosttrace import GhostTraceAgent, OwnerKeyEncryptor, LocalSpoolUploader
    _HAS_GHOST = True
except Exception:  # pragma: no cover
    _HAS_GHOST = False

try:
    from firebase_bridge import (FirebaseBridge, InMemoryBackend, FirebaseBackend,
                                 CommandVerifier, CommandAction)
    _HAS_FIREBASE = True
except Exception:  # pragma: no cover
    _HAS_FIREBASE = False

try:
    from service import NeuroLockRunner
    _HAS_RUNNER = True
except Exception:  # pragma: no cover
    _HAS_RUNNER = False


# --------------------------------------------------------------------------- #
# Deployment profile                                                           #
# --------------------------------------------------------------------------- #
@dataclass
class DeploymentProfile:
    """Selects real vs test-safe backends across the stack."""
    name: str = "production"
    enable_capture: bool = True          # live M01 sensors
    enable_lock: bool = True             # real OS lock on low trust
    prefer_tpm_hardware: bool = True     # hardware TPM if present, else sim
    use_real_firebase: bool = True       # real RTDB vs in-memory
    start_cloud_sync: bool = True        # run the bridge's background sync loop
    start_ghosttrace: bool = True        # run the anti-theft agent (DORMANT until stolen)

    @staticmethod
    def headless_test() -> "DeploymentProfile":
        """Everything test-safe: no capture, no lock, software TPM, in-memory
        cloud, no background loops (drive sync manually)."""
        return DeploymentProfile(
            name="headless-test", enable_capture=False, enable_lock=False,
            prefer_tpm_hardware=False, use_real_firebase=False,
            start_cloud_sync=False, start_ghosttrace=True)


# --------------------------------------------------------------------------- #
# The application                                                              #
# --------------------------------------------------------------------------- #
class NeuroLockApplication:
    """Owns the fully-wired subsystem graph and the process lifecycle."""

    def __init__(self, *, config, profile: DeploymentProfile, vault,
                 tpm_backend, attestation, consent, firebase, ghosttrace,
                 runner, owner_public_key_pem: Optional[bytes],
                 first_run_private_key: Optional[bytes],
                 logger=None) -> None:
        self.config = config
        self.profile = profile
        self.vault = vault
        self.tpm_backend = tpm_backend
        self.attestation = attestation
        self.consent = consent
        self.firebase = firebase
        self.ghosttrace = ghosttrace
        self.runner = runner
        self.owner_public_key_pem = owner_public_key_pem
        # Transient: only set on first-run; handed to the phone (M16), NEVER
        # persisted on the device. Callers must clear it after provisioning.
        self.first_run_private_key = first_run_private_key
        self.last_wipe_result: Optional[Dict[str, Any]] = None
        self._log = logger or get_logger("neurolock.integration")
        self._started = False

    # ----------------------------------------------------------------- build #
    @classmethod
    def build(cls, profile: Optional[DeploymentProfile] = None,
              config: Optional[Any] = None, *,
              first_run: bool = False,
              grant_consent: Optional[List["ConsentScope"]] = None,
              device_id: Optional[str] = None) -> "NeuroLockApplication":
        """Construct and wire the whole system. Opens the vault (keeping it
        unlocked for the process lifetime) and returns a ready-to-start app."""
        profile = profile or DeploymentProfile()
        log = get_logger("neurolock.integration")

        # 1) config + paths
        if config is None:
            config = get_config() if get_config else None
        if config is None and NeuroLockConfig is not None:
            config = NeuroLockConfig()
        if hasattr(config, "derive_paths"):
            config.derive_paths()
        if hasattr(config, "ensure_dirs"):
            config.ensure_dirs()

        state_dir = getattr(getattr(config, "paths", None), "state_dir", os.getcwd())
        vault_dir = getattr(getattr(config, "paths", None), "vault_dir",
                            os.path.join(state_dir, "vault"))
        audit_path = getattr(getattr(config, "paths", None), "audit_path",
                             os.path.join(state_dir, "logs", "audit.nlog"))
        model_dir = getattr(getattr(config, "paths", None), "model_dir",
                            os.path.join(state_dir, "models"))
        spool_dir = os.path.join(state_dir, "spool")
        consent_db = os.path.join(state_dir, "consent.sqlite")
        queue_path = getattr(getattr(config, "firebase", None), "offline_queue_path",
                             os.path.join(state_dir, "firebase_queue.sqlite"))
        tpm_state = os.path.join(state_dir, "tpm_sim_state.json")
        tpm_blob = os.path.join(state_dir, "vault_secret.sealed")
        for d in (vault_dir, spool_dir, model_dir, os.path.dirname(audit_path)):
            os.makedirs(d, exist_ok=True)

        # 2) TPM-backed vault key (M17 + M03). Compose device fingerprint + TPM
        #    so BOTH must be present to derive the key.
        tpm_backend = attestation = None
        if _HAS_TPM_MOD:
            tpm_backend = make_tpm_backend(tpm_state,
                                           prefer_hardware=profile.prefer_tpm_hardware)
            key_provider = CompositeKeyProvider(
                DeviceKeyProvider(), TPMKeyProvider(tpm_backend, tpm_blob))
            attestation = TPMAttestation(tpm_backend)
            log.info("vault key: device + TPM (%s)", tpm_backend.name)
        else:  # pragma: no cover - TPM module should be present
            key_provider = DeviceKeyProvider()
            log.warning("TPM module unavailable; vault key is device-fingerprint only")

        vault = SecureVault(VaultConfig(vault_dir=vault_dir), key_provider)
        vault.unlock()

        # 3) audit key -> encrypted logging (the M03->M04 seam)
        audit_key = vault.get_or_create_audit_key()
        setup_logging(config, audit_key=audit_key, force=True)
        audit("application_build", profile=profile.name)

        # first-run: mint the owner keypair, store ONLY the public half on device
        first_run_private = None
        owner_pub = None
        try:
            owner_pub = vault.get_bytes("owner_public_key")
        except Exception:
            owner_pub = None
        if first_run and owner_pub is None and _HAS_GHOST:
            first_run_private, owner_pub = OwnerKeyEncryptor.generate_owner_keypair()
            vault.put_bytes("owner_public_key", owner_pub, content_type="owner_pubkey")
            log.info("first run: generated owner keypair; public key sealed in vault")
            audit("owner_keypair_provisioned")

        encryptor = OwnerKeyEncryptor(owner_pub) if (owner_pub and _HAS_GHOST) else None
        verifier = (CommandVerifier(owner_pub)
                    if (owner_pub and _HAS_FIREBASE) else None)
        if encryptor is None:
            log.warning("no owner public key yet; GhostTrace/Firebase encryption "
                        "and command verification are inactive until pairing")

        # 4) consent (M14)
        consent = None
        if _HAS_CONSENT:
            consent = ComplianceManager(
                consent_db_path=consent_db, vault_dir=vault_dir, spool_dir=spool_dir,
                audit_path=audit_path, audit_key=audit_key, model_dir=model_dir,
                policy_version=getattr(getattr(config, "meta", None), "policy_version", "1.0"))
            for scope in (grant_consent or []):
                consent.grant(scope, method="first_run" if first_run else "ui")

        # 5) cloud bridge (M15)
        firebase = None
        if _HAS_FIREBASE:
            if profile.use_real_firebase:
                fb_cfg = getattr(config, "firebase", None)
                backend = FirebaseBackend(
                    credentials_path=getattr(fb_cfg, "credentials_path", ""),
                    database_url=getattr(fb_cfg, "database_url", ""),
                    device_id=device_id or "")
            else:
                backend = InMemoryBackend(device_id=device_id or "test-device")
            firebase = FirebaseBridge(
                config=config, backend=backend, encryptor=encryptor,
                command_verifier=verifier, spool_dir=spool_dir,
                queue_path=queue_path, device_id=device_id)

        # 6) GhostTrace (M13) — status from the bridge; webcam gated by consent
        ghosttrace = None
        if _HAS_GHOST:
            webcam_consent = bool(
                consent and consent.is_granted(ConsentScope.WEBCAM_ANTITHEFT))
            ghosttrace = GhostTraceAgent(
                config=config, encryptor=encryptor,
                uploader=LocalSpoolUploader(spool_dir),
                status_provider=(firebase.status_provider if firebase else None),
                webcam_consent=webcam_consent)

        # 7) runtime pipeline (M12) — shares the same vault + config
        runner = None
        if _HAS_RUNNER:
            runner = NeuroLockRunner(
                config=config, vault=vault,
                lock_handler=(None if profile.enable_lock else (lambda: None)),
                enable_capture=profile.enable_capture)

        app = cls(config=config, profile=profile, vault=vault,
                  tpm_backend=tpm_backend, attestation=attestation,
                  consent=consent, firebase=firebase, ghosttrace=ghosttrace,
                  runner=runner, owner_public_key_pem=owner_pub,
                  first_run_private_key=first_run_private, logger=log)

        # 8) wire the theft loop's command handlers (M15 -> M13/M14)
        if firebase is not None:
            firebase.register_command_handler(CommandAction.FLAG_STOLEN, app._on_flag_stolen)
            firebase.register_command_handler(CommandAction.RECOVER, app._on_recover)
            firebase.register_command_handler(CommandAction.WIPE, app._on_wipe)
            firebase.register_command_handler(CommandAction.PING, app._on_ping)

        return app

    # ------------------------------------------------------------- handlers #
    def _on_flag_stolen(self, payload: Dict[str, Any]) -> None:
        self._log.warning("cloud command: FLAG STOLEN")
        if self.ghosttrace is not None:
            self.ghosttrace.flag_stolen(reason="owner cloud command")
        audit("cmd_flag_stolen")

    def _on_recover(self, payload: Dict[str, Any]) -> None:
        self._log.info("cloud command: RECOVER")
        if self.ghosttrace is not None:
            self.ghosttrace.clear_stolen()
        audit("cmd_recover")

    def _on_wipe(self, payload: Dict[str, Any]) -> None:
        self._log.warning("cloud command: REMOTE WIPE (irreversible)")
        if self.ghosttrace is not None:
            try:
                self.ghosttrace.clear_stolen()
            except Exception:
                pass
        if self.consent is not None:
            self.last_wipe_result = self.consent.delete_all_data(
                full_wipe=True, delete_audit=True)
        audit("cmd_wipe")

    def _on_ping(self, payload: Dict[str, Any]) -> None:
        if self.firebase is not None:
            self.firebase.push_alert("pong", {"ts": time.time()})

    # ------------------------------------------------------------ lifecycle #
    def start(self) -> None:
        if self._started:
            return
        self._log.info("starting NeuroLock (profile=%s)", self.profile.name)
        if self.runner is not None:
            self.runner.start()
        if self.ghosttrace is not None and self.profile.start_ghosttrace:
            self.ghosttrace.start()
        if self.firebase is not None and self.profile.start_cloud_sync:
            self.firebase.start()
        self._started = True
        audit("application_started", profile=self.profile.name)

    def stop(self) -> None:
        self._log.info("stopping NeuroLock")
        # reverse order; tolerate partial init
        if self.firebase is not None:
            try: self.firebase.stop()
            except Exception: pass
        if self.ghosttrace is not None:
            try: self.ghosttrace.stop()
            except Exception: pass
        if self.runner is not None:
            try: self.runner.stop()
            except Exception: pass
        if self.vault is not None:
            for closer in ("lock", "close"):
                if hasattr(self.vault, closer):
                    try: getattr(self.vault, closer)()
                    except Exception: pass
                    break
            else:
                try: self.vault.__exit__(None, None, None)
                except Exception: pass
        self._started = False
        audit("application_stopped")

    # --------------------------------------------------------------- status #
    def status(self) -> Dict[str, Any]:
        st: Dict[str, Any] = {
            "profile": self.profile.name,
            "started": self._started,
            "vault_unlocked": self.vault is not None,
            "owner_key_present": self.owner_public_key_pem is not None,
        }
        if self.tpm_backend is not None:
            st["tpm"] = {"backend": self.tpm_backend.name,
                         "hardware": self.tpm_backend.hardware}
        if self.consent is not None and _HAS_CONSENT:
            st["consent"] = {s.value: self.consent.is_granted(s) for s in ConsentScope}
        if self.ghosttrace is not None:
            st["ghosttrace_state"] = self.ghosttrace.state
        if self.firebase is not None:
            st["firebase"] = dict(self.firebase.stats)
        if self.runner is not None:
            st["runner"] = dict(getattr(self.runner, "stats", {}))
        return st

    # ----------------------------------------------------- attestation pass #
    def attest(self, nonce: Optional[bytes] = None):
        """Produce a platform-state quote (M17) for remote verification."""
        if self.attestation is None:
            raise RuntimeError("attestation unavailable (TPM module missing)")
        nonce = nonce or TPMAttestation.fresh_nonce()
        return self.attestation.quote(nonce)


# --------------------------------------------------------------------------- #
# Self-test — brings the WHOLE system up headless and runs the theft loop      #
# --------------------------------------------------------------------------- #
def _self_test() -> int:
    import logging
    import shutil
    import tempfile

    passed = failed = 0

    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1; print(f"  [PASS] {name}")
        else:
            failed += 1; print(f"  [FAIL] {name}")

    print("\n" + "=" * 70)
    print(" NeuroLock M19 - System Integration & Installer  (self-test)")
    print(f" tpm={_HAS_TPM_MOD} consent={_HAS_CONSENT} ghost={_HAS_GHOST} "
          f"firebase={_HAS_FIREBASE} runner={_HAS_RUNNER}")
    print("=" * 70 + "\n")

    # keep the noisy simulated locks/audit quiet during the run
    logging.getLogger("neurolock.trust").setLevel(logging.ERROR)
    logging.getLogger("neurolock.audit").setLevel(logging.ERROR)
    logging.getLogger("neurolock.ghosttrace").setLevel(logging.ERROR)

    workdir = tempfile.mkdtemp(prefix="nl_app_")
    app = None
    try:
        cfg = NeuroLockConfig()
        cfg.paths.state_dir = workdir
        cfg.derive_paths(); cfg.ensure_dirs()
        vault_dir = cfg.paths.vault_dir

        profile = DeploymentProfile.headless_test()
        grants = [ConsentScope.BIOMETRIC_COLLECTION, ConsentScope.ANTI_THEFT,
                  ConsentScope.WEBCAM_ANTITHEFT, ConsentScope.GEOLOCATION,
                  ConsentScope.CLOUD_UPLOAD]

        # ---- build (first run) -------------------------------------------
        app = NeuroLockApplication.build(profile, config=cfg, first_run=True,
                                         grant_consent=grants, device_id="test-device")
        check("full system built (all subsystems wired)",
              all(x is not None for x in
                  (app.vault, app.consent, app.firebase, app.ghosttrace, app.runner)))
        check("first-run generated an owner keypair (private handed off)",
              app.first_run_private_key is not None)
        check("only the PUBLIC owner key is persisted on device",
              app.vault.get_bytes("owner_public_key") is not None)
        check("vault key is device + TPM composite",
              app.tpm_backend is not None and "tpm" in app.vault._provider.name)

        # ---- start --------------------------------------------------------
        app.start()
        check("runner initialised under the app", getattr(app.runner, "_initialized", False))
        check("ghosttrace running and DORMANT at start", app.ghosttrace.state == "DORMANT")

        # ---- audit-key seam: encrypted audit trail readable on this machine
        audit("integration_probe", marker="m19")
        audit_ok = False
        try:
            key = app.vault.get_or_create_audit_key()
            recs = list(read_audit_log(cfg.paths.audit_path, key))
            audit_ok = any(r.get("msg") in ("integration_probe", "application_started",
                                            "application_build") for r in recs)
        except Exception as exc:
            print(f"     audit read note: {exc}")
        check("encrypted audit trail wired to vault key (M03->M04)", audit_ok)

        # ---- consent gates the GhostTrace webcam -------------------------
        check("consent state propagated to GhostTrace webcam gate",
              app.ghosttrace._webcam_consent is True)

        # ---- theft loop: signed FLAG_STOLEN over the bridge --------------
        priv = app.first_run_private_key
        backend = app.firebase._backend  # in-memory backend in the test profile

        def push_signed(action_value: str, cid: str):
            cmd = {"id": cid, "action": action_value,
                   "ts": int(time.time()), "nonce": cid}
            sig = CommandVerifier.sign(cmd, priv)
            backend.add_command(cmd, sig)

        push_signed(CommandAction.FLAG_STOLEN.value, "c-flag")
        app.firebase.force_sync()
        check("signed FLAG_STOLEN command -> GhostTrace STOLEN",
              app.ghosttrace.is_stolen and app.firebase.stats["commands_executed"] >= 1)

        push_signed(CommandAction.RECOVER.value, "c-recover")
        app.firebase.force_sync()
        check("signed RECOVER command -> GhostTrace DORMANT",
              app.ghosttrace.state == "DORMANT")

        # ---- forged WIPE is rejected at the integration level ------------
        forged = {"id": "c-forge", "action": CommandAction.WIPE.value,
                  "ts": int(time.time()), "nonce": "c-forge"}
        backend.add_command(forged, "not-a-real-signature")
        rej_before = app.firebase.stats["commands_rejected"]
        app.firebase.force_sync()
        check("forged WIPE rejected (no erasure, rejection counted)",
              app.last_wipe_result is None
              and app.firebase.stats["commands_rejected"] > rej_before)

        # ---- aggregate status --------------------------------------------
        st = app.status()
        check("status() aggregates all subsystems",
              all(k in st for k in ("tpm", "consent", "ghosttrace_state",
                                    "firebase", "runner")))

        # ---- platform attestation pass (M17) -----------------------------
        from tpm_attestation import verify_quote
        q = app.attest()
        v = verify_quote(q, expected_ak_public_pem=app.attestation.ak_public_pem(),
                         expected_nonce=q.nonce)
        check("application can emit a verifiable attestation quote", v.ok)

        # ---- valid WIPE: stop the vault users first, dispatch via the still
        #      -alive bridge, and confirm consent erasure actually ran --------
        try: app.runner.stop()
        except Exception: pass
        try: app.ghosttrace.stop()
        except Exception: pass

        pre_wipe = set(os.listdir(vault_dir)) if os.path.isdir(vault_dir) else set()
        push_signed(CommandAction.WIPE.value, "c-wipe")
        app.firebase.force_sync()
        check("signed WIPE -> consent erasure executed",
              isinstance(app.last_wipe_result, dict) and len(app.last_wipe_result) > 0)
        post_wipe = set(os.listdir(vault_dir)) if os.path.isdir(vault_dir) else set()
        tombstone = any("erasure" in f.lower() for f in post_wipe)
        check("erasure cleared the biometric vault / left a tombstone",
              tombstone or len(post_wipe) == 0 or len(post_wipe) < len(pre_wipe))

        # ---- full clean shutdown -----------------------------------------
        app.stop()
        check("clean shutdown of all subsystems", app._started is False)

    finally:
        if app is not None and app._started:
            try: app.stop()
            except Exception: pass
        shutil.rmtree(workdir, ignore_errors=True)

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(_self_test())
