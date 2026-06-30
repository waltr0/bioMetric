# NeuroLock — Deployment Guide (M19)

This is the capstone for the 19-module build: how to assemble, package, install,
provision, and remove NeuroLock as a single Windows application.

## What runs where

| Tier | Component | Modules |
|------|-----------|---------|
| **Windows device** | Continuous-auth service + anti-theft agent | M01–M15, M17 |
| **Owner's phone** | Companion app (status, theft response, decryption) | M16 (Flutter) |
| **Cloud** | Firebase Realtime Database + Cloud Messaging | (M15 talks to it) |
| **Dev / research** | Benchmark harness (offline, not shipped) | M18 |

The device process is assembled by **M19 `integration.py`** into one
`NeuroLockApplication`. The entry point `packaging/run_neurolock.py` is what
PyInstaller freezes; the M12 Windows service hosts it under the SCM.

## How the pieces connect

```
            ┌─────────────────────────── Windows device ───────────────────────────┐
 sensors ─► M01 ─► M02 ─► (M05 baseline / M06 STDAT) ─► M07 trust ─► OS lock
                                   ▲           ▲              ▲
                          M08 enrollment   M09 EWC drift   M10/M11 defenses
   M04 config ─ M03 vault ◄─ M17 TPM seal ;  vault audit key ─► M04 encrypted audit
   M14 consent ─gates─► capture & M13 GhostTrace ─encrypted uploads─┐
                                   ▲ status                          ▼ spool
                                   └──────── M15 Firebase bridge ◄────┘
            └───────────────────────────────┬───────────────────────────────────────┘
                         owner-signed commands │ encrypted status/tracking/alerts
                                               ▼
                                       M16 phone app (owner private key)
```

Key integration seams closed in M19:
* **TPM-sealed vault key** — the vault master key is `device fingerprint + TPM`
  (M03 `CompositeKeyProvider` + M17 `TPMKeyProvider`); a copied disk is inert
  off-machine.
* **Audit key → encrypted log** — `vault.get_or_create_audit_key()` (added this
  phase) feeds M04's `EncryptedAuditHandler`, so the audit trail decrypts only on
  the enrolled machine.
* **Theft loop** — M15 verifies owner-signed commands and dispatches
  flag-stolen / recover / wipe to M13 / M14; M13 polls M15's cached cloud status;
  uploads are encrypted to the owner (M13) and the owner decrypts on the phone (M16).
* **Consent gating** — M14 grants gate GhostTrace webcam capture and other
  sensitive collection.

## Build

On a **Windows** machine with Python 3.12 and all runtime deps installed
(`torch`, `scikit-learn`, `cryptography`, `numpy`, `onnxruntime`, `pywin32`, and
optionally `firebase-admin`, `tpm2-pytss`):

```powershell
pip install pyinstaller
pyinstaller packaging\neurolock.spec --noconfirm
# output: dist\NeuroLock\
```

Sign the binaries before distribution (Authenticode):

```powershell
signtool sign /fd SHA256 /a /tr http://timestamp.digicert.com /td SHA256 dist\NeuroLock\NeuroLock.exe
```

## Install & first-run provisioning

Run elevated:

```powershell
python packaging\install.py --owner-key-out C:\neurolock-owner-key.pem
```

This creates the runtime tree, writes a default `config.json`, runs first-run
provisioning, and registers the auto-start service. First-run:

1. Generates the **owner RSA keypair**. The **private** key is written to the
   `--owner-key-out` path (or printed once); the device stores **only the public
   key**, sealed in the vault.
2. Seals the vault master key to the TPM.
3. Records the initial consent grant (biometric collection; anti-theft and webcam
   stay opt-in).

**Pair the phone (M16):** import the private-key file into the NeuroLock app
(see `neurolock_app/README.md`), then **securely delete the file**. The phone can
now decrypt GhostTrace data and sign theft commands.

Start the service:

```powershell
net start NeuroLock
```

Enrollment begins automatically in M08's PASSIVE phase and ramps to ACTIVE over
the first several days (no lockouts during learning).

## Runtime directory layout

```
%LOCALAPPDATA%\NeuroLock\
├── config.json                  # M04 (safe to sign / lock down ACLs)
├── vault\                       # M03 AES-256-GCM store (TPM-bound master key)
│   ├── ...                      #   profile, models, owner_public_key, audit_key, device_salt
│   └── vault_secret.sealed      # M17 sealed blob (useless off this TPM)
├── tpm_sim_state.json           # only if running the software TPM (dev)
├── logs\
│   ├── neurolock.log            # rotating operational log
│   └── audit.nlog               # M04 encrypted, tamper-evident audit trail
├── models\                      # trained baseline / STDAT artifacts
├── spool\                       # M13 encrypted GhostTrace blobs awaiting upload
├── consent.sqlite               # M14 append-only consent ledger
└── firebase_queue.sqlite        # M15 durable offline outbound queue
```

Recommended ACLs: restrict the whole tree to SYSTEM + the owner account.

## Firebase setup

Create the project, drop `firebase-admin` credentials referenced by
`config.json` → `firebase.credentials_path`, and apply the **owner-scoped
security rules** documented in `neurolock_app/README.md` (writes under
`devices/{id}` restricted to the owner UID). The signed-command check is
defense-in-depth on top of those rules.

## Uninstall

```powershell
python packaging\uninstall.py            # remove service, keep data
python packaging\uninstall.py --purge    # also erase data via M14 (logged + tombstone)
```

## Recovery note

If the vault key is TPM-bound and the platform state is later bound to PCRs
(optional, off by default), a firmware/OS update can change the PCRs and make the
key unsealable. Always enrol a **passphrase recovery provider** (M03
`PassphraseKeyProvider`) as a fallback before enabling PCR binding.

## Honest validation status (for the thesis)

* The **full-system integration self-test** (`python integration.py`) brings every
  module up together — TPM-sealed vault, encrypted audit trail, consent gating,
  the signed-command theft loop, attestation, and GDPR erasure — and passes, but
  it runs **headless**: software-simulated TPM, in-memory cloud, capture disabled,
  no real OS lock. It validates the *wiring and lifecycle*, not the hardware path.
* Packaging and service registration are delivered as **scripts for a Windows
  build host**; they are syntax-checked but were not executed in the development
  sandbox (no Windows, no TPM, no Firebase project, no signing identity here).
* The production path swaps in: the hardware TPM (`tpm2-pytss`), the real Firebase
  backend, live M01 capture, the pywin32 service host, and Authenticode signing —
  each of which needs verification on the target machine.
* As throughout the build, absolute model accuracy must be established on a real
  captured corpus via M18; the defensible contributions are STDAT-over-baseline
  and EWC-on/off, which M18 quantifies.
```
