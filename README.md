# NeuroLock

**Continuous behavioural authentication for Windows, with a coupled anti-theft
agent and an owner companion app.**

NeuroLock continuously verifies that the person at the keyboard is the enrolled
owner — from keystroke dynamics, mouse behaviour, gaze/head-pose, ambient audio
level, and app-usage rhythm — and locks the workstation when confidence drops.
Its novel core is **STDAT**, a Spatio-Temporal Dual Attention Transformer that
learns a behavioural embedding. A consent-gated anti-theft component
(*GhostTrace*) and an Android companion app round out the system.

## Keystroke study

**[Trust gated updates and lockouts in continuous keystroke authentication](research/neurolock/README.md)**

[Submitted paper (PDF)](https://portfolio-theta-nine-0he6xfu0m8.vercel.app/papers/NeuroLock.pdf)

[Check the fold averages offline](research/neurolock) · [CMU benchmark](https://www.cs.cmu.edu/~keystroke/) · [Desktop prototype](https://github.com/waltr0/bioMetric/tree/2a98db6694a680caf0a63f4949f48b74e1e77ae3)

The research study used 20,400 recorded samples from 51 typists. Gated updates lowered mean equal error rate from 7.16% to 6.08%. In a separate replay with eight seconds between scores, every genuine session triggered a lock within ten scores. The study used numerical routines extracted for offline evaluation.

**Desktop demo.** The M18 demo uses synthetic inputs. Its values are separate from the study results above. Integration tests used a simulated TPM, an in-memory cloud and no live capture or lock. The production path requires Windows, a TPM 2.0, a Firebase project and code signing. See [deployment notes](DEPLOYMENT.md).

## Architecture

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

## Module map

| # | File | Role |
|---|------|------|
| M01 | `collector.py` | Privacy-preserving multi-sensor capture (timing only; no raw text) |
| M02 | `feature_extractor.py` | Fixed 106-dim feature windows |
| M03 | `vault.py` | AES-256-GCM device-bound key/value vault |
| M04 | `config.py`, `logger.py` | Config + rotating log & encrypted audit trail |
| M05 | `ml_baseline.py` | Isolation Forest + One-Class SVM baseline (ablation floor) |
| M06 | `stdat.py` | **STDAT** dual-attention transformer (the core contribution) |
| M07 | `trust_engine.py` | Dynamic Probability Trust Model + OS lock |
| M08 | `enrollment.py` | 3-phase cold-start enrolment (accessibility-aware) |
| M09 | `drift_adapter.py` | EWC continual learning (trust-gated) |
| M10 | `acoustic_defense.py` | Keystroke-acoustic binding (anti replay/injection) |
| M11 | `liveness.py` | Statistical bot / synthetic-input detector |
| M12 | `service.py` | Windows service host + runtime pipeline wiring |
| M13 | `ghosttrace.py` | Consent-gated anti-theft (owner-encrypted uploads) |
| M14 | `consent.py` | Append-only consent ledger + GDPR data rights |
| M15 | `firebase_bridge.py` | Cloud bridge; owner-signed command verification |
| M16 | `neurolock_app/` | **Flutter** Android companion app |
| M17 | `tpm_attestation.py` | TPM 2.0 key sealing + platform attestation |
| M18 | `evaluation.py` | FAR/FRR/EER/ROC/DET, TTD, latency, ablation harness |
| M19 | `integration.py` | Top-level system assembly (+ `packaging/` installer) |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Each module self-tests when run directly, e.g.:
python vault.py            # M03  -> 10 passed
python stdat.py            # M06  -> STDAT triplet training + ONNX export
python integration.py      # M19  -> full headless system bring-up
python evaluation.py       # M18  -> metrics + figures into eval_demo/
```

The companion app is built with Flutter — see `neurolock_app/README.md`.
End-to-end deployment (build, install, pairing, uninstall) is in `DEPLOYMENT.md`.

## Privacy & security by design

* Keystroke **timing** only — raw text is never captured or stored.
* The vault master key is bound to the device (and, with M17, sealed to the TPM);
  a copied disk is useless on another machine.
* GhostTrace uploads are encrypted to the owner's public key — **the device
  cannot decrypt its own location/camera data**; only the phone app can.
* Sensitive capture is gated by an explicit, revocable consent ledger (M14) with
  GDPR export/erasure.

## License

No license is set yet. Until a `LICENSE` file is added, this code is "all rights
reserved" by default — add an OSI license (e.g. MIT, Apache-2.0) if you intend
others to reuse it.
