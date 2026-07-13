# NeuroLock — Code Quality Audit & Modernization Review

> Independent static + dynamic review of the NeuroLock behavioural-biometric authentication system, covering all Python device modules (M01–M19). Prepared as part of a code-quality / market-readiness upgrade — **no core functionality was changed by the analysis itself**.

## 1. Executive summary

The codebase is, overall, **well-engineered for a final-year project**: it is consistently typed, uses `from __future__ import annotations`, ships genuine AES-256-GCM cryptography (not the weaker Fernet the original spec named), and every module carries a self-test. The review therefore focuses on *real* defects and modernization — not cosmetic churn.

Across 16 auto-audited modules the review surfaced **208 findings**:

| Severity | Count |
|---|---|
| 🔴 CRITICAL | 4 |
| 🟠 HIGH | 35 |
| 🟡 MEDIUM | 71 |
| ⚪ LOW | 98 |

Three modules (`trust_engine.py`, `liveness.py`, `evaluation.py`) were validated **dynamically** (their self-tests pass on Windows/Python 3.11) but not auto-audited because the parallel review hit a session usage limit; they are individually strong and low-priority for rewrite. The Flutter app and `packaging/` scripts are flagged for a follow-up pass for the same reason.

## 2. Cross-cutting themes (fix these once, everywhere)

### Unsafe model deserialization (RCE)  🔴/🟠
**Problem.** `drift_adapter.py`, `stdat.py`, `acoustic_defense.py` call `torch.load(..., weights_only=False)`, and `ml_baseline.py` uses `joblib.load` — both route through **pickle**, which executes arbitrary code embedded in a crafted artifact. Vault-stored artifacts are AES-GCM authenticated (safe), but any `load()`/`from_bytes()` from a file path or untrusted blob is an arbitrary-code-execution sink.

**Fix.** Load weights with `weights_only=True` (state-dict only); for joblib, verify an HMAC/GCM tag before unpickling and only ever load through the vault. Document the trust boundary.

### Broad `except Exception: pass` hides real failures  🟠
**Problem.** 224 `except Exception` sites; several swallow the error entirely (`enrollment._enter_active`, config `load()`, consent `_wipe_dir`, collector optional-import probes, gaze pose block). A genuine bug becomes indistinguishable from an expected miss, and for a security product a silently-discarded corrupt config is a silent security downgrade.

**Fix.** Catch the narrowest exception that applies (`ImportError`, `OSError`, `InvalidTag`, `KeyError`); log at `debug`/`warning` with the exception; never `pass` on a security-relevant path.

### Pre-PEP 585/604 typing throughout  🟡
**Problem.** All 19 modules import `Optional`/`List`/`Dict`/`Tuple` from `typing` despite already having `from __future__ import annotations`. This is the stated modernization target.

**Fix.** Adopt builtin generics (`list`, `dict`, `tuple`) and `X | None`. This is mechanical and can be applied repo-wide and safely by `ruff check --fix` (pyupgrade rules) — see the new `pyproject.toml`.

### Duplicated per-module self-test harness  🟡
**Problem.** ~14 modules copy-paste the same `passed/failed` + nested `check(label, cond)` scaffold in a `_selftest()` run under `if __name__ == '__main__'`. It cannot run in CI and asserts nothing a test runner can collect.

**Fix.** Migrate to a `tests/` package with `pytest`; keep a thin `__main__` demo where a manual entry point is genuinely useful. A shared harness removes ~14 copies of boilerplate.

### Concurrency assumptions left implicit  🟠
**Problem.** `FeatureExtractor.process_event`, `enrollment.add_window/tick`, and `firebase_bridge.force_sync` mutate shared state from multiple threads (capture thread + timer thread) without a lock or a documented single-thread contract.

**Fix.** Guard shared mutable state with the existing `RLock` pattern used elsewhere (e.g. `trust_engine`), or funnel events through a single-consumer queue.

### Non-atomic on-disk writes  🟠
**Problem.** `config.save()` writes with `open(path,'w')` (a crash mid-write truncates the file, which `load()` then silently discards); `vault.rekey()` rewrites metadata before re-encrypting items, so a crash mid-rekey can leave an unopenable vault.

**Fix.** Reuse the atomic temp+fsync+rename pattern the vault already has for items; stage rekey items then swap. Treat these as durability-critical.

## 3. Prioritized remediation roadmap

Ordered by rewrite priority (impact × current risk), as scored per module:

| # | Module | Prio | 🔴 | 🟠 | Headline issue |
|---|--------|------|----|----|----------------|
| 1 | `enrollment.py` | 7 | 1 | 3 | Every model step in activation is wrapped in a bare try/except that swallows the exception… |
| 2 | `firebase_bridge.py` | 7 | 0 | 3 | A handler exception is caught and logged, but the code then unconditionally increments com… |
| 3 | `tpm_attestation.py` | 7 | 1 | 2 | For a hardware quote (quote.hardware == True) the entire signature/statement branch is ski… |
| 4 | `acoustic_defense.py` | 6 | 0 | 1 | Model artifacts are deserialized with torch.load(..., weights_only=False), which routes th… |
| 5 | `drift_adapter.py` | 6 | 1 | 2 | torch.load(..., weights_only=False) unpickles the persisted bundle. Pickle deserialization… |
| 6 | `logger.py` | 6 | 0 | 3 | The documented plaintext-fallback path is broken. When there is no key or no cryptography,… |
| 7 | `service.py` | 6 | 0 | 2 | When liveness (M11) or acoustic (M10) flags a window as synthetic/spoofed, it submits a 0.… |
| 8 | `config.py` | 5 | 0 | 3 | When stdat_n_heads == 0, positive() appends an error string but does NOT short-circuit, so… |
| 9 | `consent.py` | 5 | 0 | 3 | With full_wipe=True the code records the erasure tombstone (line 391) and then immediately… |
| 10 | `feature_extractor.py` | 5 | 0 | 2 | connect() subscribes process_event directly to a live SensorCollector. M01 drives its five… |
| 11 | `ghosttrace.py` | 5 | 0 | 2 | When no OwnerKeyEncryptor is provisioned, the agent only logs a warning at construction an… |
| 12 | `integration.py` | 5 | 0 | 3 | vault.unlock() opens/unseals the vault early, then ~80 lines of subsystem construction fol… |
| 13 | `ml_baseline.py` | 5 | 0 | 2 | Model artifacts are deserialized with joblib.load, which uses Python pickle. from_bytes() … |
| 14 | `stdat.py` | 5 | 0 | 1 | torch.load(..., weights_only=False) unpickles an arbitrary object graph. Any .pt file or v… |
| 15 | `vault.py` | 5 | 1 | 1 | rekey() is not crash-atomic across the vault directory. It writes the new metadata (new sa… |
| 16 | `collector.py` | 4 | 0 | 2 | _pending_press is a plain dict keyed by key id, entries are only removed on the matching r… |

## 4. Per-module findings

### `enrollment.py` — M08 3-phase cold-start enrollment state machine that ramps a fresh install from passive data collection to full continuous-auth enforcement, with vault-backed resume.
*Rewrite priority: **7/10** · quality: good · 14 findings*

- **🔴 CRITICAL** · `error-handling` · __enter_active (lines 283-327), effort M_
  - **Problem:** Every model step in activation is wrapped in a bare try/except that swallows the exception (baseline.fit at 286-289 uses `except Exception: pass`; STDAT re-enroll warns only; set_known_devices/reset/set_enforcement swallowed). Regardless of whether ANY scorer actually trained, the method unconditionally sets self._completed=True and calls self._trust.set_enforcement(True). If fit/enroll fail (bad data, shape mismatch, torch OOM), enforcement is turned ON with an unfitted or stale scorer, so continuous auth will either lock the legitimate user out or accept everyone — the worst possible outcome for an auth system, and it happens silently.
  - **Fix:** Make activation transactional: attempt training/enroll first, verify at least one scorer is fitted/enrolled (baseline.is_fitted or stdat.is_enrolled) AND that set_enforcement succeeded, and only then set _completed and flip enforcement ON. On failure, log an error/audit event and remain in LEARNING (warn-only) rather than enforcing. Do not use `except Exception: pass` around enforcement toggling.
- **🟠 HIGH** · `bug` · _add_window (lines 175-177), effort M_
  - **Problem:** The storage cap does `self._windows.pop(np.random.randint(0, len(self._windows) - 1))`. Three issues: (1) it deletes a RANDOM interior window, which corrupts the temporal contiguity that windows_to_sequences() and SequenceBuffer rely on — STDAT is a spatio-temporal model, so holes in the ordered window stream degrade the learned template; (2) np.random.randint's high bound is exclusive and set to len-1, so the newest element is never eligible for eviction (off-by-one bias), and the comment calling this 'reservoir-style' is inaccurate — true reservoir sampling keeps a uniform sample, this just drops one element per insert; (3) it relies on the un-seeded global numpy RNG, making enrollment non-deterministic and not thread-safe.
  - **Fix:** Use a collections.deque(maxlen=_MAX_STORED_WINDOWS) so the OLDEST window is evicted in O(1), preserving temporal order and bounding memory without random holes. If downsampling is truly desired, do true reservoir sampling with a dedicated seeded np.random.Generator, not the global RNG.
- **🟠 HIGH** · `concurrency` · _add_window / tick / observe_context / _maybe_transition (lines 171-241), effort M_
  - **Problem:** In a continuous-auth system, feature windows are typically produced on a capture thread while tick() runs on a timer thread, yet all mutate shared state (self._windows, self._scores, self._wifi_counts, self._phase) with no lock. Two threads can both pass the PASSIVE->LEARNING or LEARNING->ACTIVE gate before either flips self._phase, causing _enter_learning/_enter_active to run twice — double fit(), double enroll(), double set_enforcement, duplicate saves. List append/pop and Counter updates are also racy under free-threaded builds.
  - **Fix:** Guard the public mutators and _maybe_transition with a threading.Lock (or re-check the phase invariant inside a lock before performing a transition so it is idempotent). Document the threading contract in the class docstring.
- **🟠 HIGH** · `error-handling` · _load_state (lines 418-461), effort S_
  - **Problem:** Only the vault.get_json call is inside try/except; the subsequent unpacking uses hard subscripts — state["phase"], state["start_time"], state["completed"] — and EnrollmentPhase(state["phase"]) / float(...) will raise KeyError or ValueError on a truncated or corrupt state blob. That exception propagates out of load_state, aborting resume (and likely crashing startup) instead of the intended graceful 'no valid state -> start fresh' behavior signaled by the bool return.
  - **Fix:** Wrap the whole parse/restore in try/except, use .get with defaults, validate the phase value, and return False (logging a warning) on any malformed field so the system falls back to a clean PASSIVE enrollment rather than crashing.
- **🟡 MEDIUM** · `error-handling` · _multiple: __init__ 163-166, _score_and_submit 216-219, observe_context 195-199, _enter_learning 276-279, save_state 401-410, effort M_
  - **Problem:** Pervasive `except Exception: pass` / warn-and-continue around trust engine calls (set_enforcement, submit, update_context) and model saves. Real failures — e.g. trust.submit raising every call, or save_to_vault silently failing so resume loses the model — are indistinguishable from success. This hides exactly the kind of integration bug that matters most for an auth pipeline.
  - **Fix:** Catch specific exceptions, log at WARNING/ERROR with the exception, and emit an audit event. For enforcement-critical calls (set_enforcement), treat failure as a hard error rather than swallowing it. Avoid bare `pass`.
- **🟡 MEDIUM** · `api-design` · ___init__ (line 149), _enter_active (line 300), effort S_
  - **Problem:** The orchestrator reaches into another module's private attribute: it reads getattr(self._stdat, "_threshold_k", 2.0) and later writes self._stdat._threshold_k = self._base_threshold_k * multiplier. Mutating a leading-underscore attribute across a module boundary is fragile — a refactor of STDATEngine silently breaks the variance-adaptive threshold with no error (the getattr default 2.0 masks it).
  - **Fix:** Add a public method/property on STDATEngine (e.g. set_threshold_k()/threshold_k) and use it. If STDAT can't be changed, at least assert the attribute exists so a rename fails loudly instead of silently reverting to 2.0.
- **🟡 MEDIUM** · `performance` · _add_window (176-177) and _score_and_submit (221-222), effort S_
  - **Problem:** self._windows is a list evicted via .pop(random_index) (O(n) shift) and self._scores via .pop(0) (O(n) shift) on every insert past the cap. Both are on the hot per-window path, turning steady-state ingestion into O(n) per window.
  - **Fix:** Replace both with collections.deque(maxlen=...) for O(1) bounded appends and automatic oldest-eviction; drop the manual cap logic entirely. np.vstack still works on a deque.
- **🟡 MEDIUM** · `outdated-pattern` · _imports/type hints (line 60, and throughout signatures), effort S_
  - **Problem:** Despite `from __future__ import annotations`, signatures use typing.Optional/List/Dict/Callable/Any (pre-PEP 585/604). This is inconsistent with a market-ready 3.10+ codebase and the file even relies on deferred annotations already.
  - **Fix:** Switch to built-in generics and X | None (e.g. np.ndarray | None, list[np.ndarray], dict[str, Any], Callable[[], float] | None) and drop the typing imports that become unused.
- **🟡 MEDIUM** · `testability` · __selftest (lines 499-635), effort L_
  - **Problem:** A ~140-line module-level self-test with print-based PASS/FAIL bookkeeping and no assertions runs under __main__. It duplicates the per-module self-test harness pattern (the check() counter, banner printing) presumably present across M01-M07, and can't be collected by CI, produces no exit code on failure, and inspects private attrs (trust._enforcement, trust._known_wifi).
  - **Fix:** Port to pytest test functions with real assert statements and fixtures for the synthetic STDAT/vault setup; share the common harness scaffolding via a conftest/helper instead of copy-pasting it into every module. Have CI fail on assertion, not just print 'FAIL'.
- **⚪ LOW** · `bug` · __enter_active (lines 294-304) vs _score_and_submit (208-212), effort S_
  - **Problem:** On re-enroll in ACTIVE the SequenceBuffer is NOT recreated (it is only rebuilt in _enter_learning, line 272). After activation the buffer still holds windows accumulated during LEARNING, so the first ACTIVE score is emitted from a sequence that straddles the enroll boundary rather than a clean post-activation window stream. Minor scoring artifact but not obviously intended.
  - **Fix:** Recreate self._seq_buffer = SequenceBuffer(self._stdat.seq_len) after a successful ACTIVE re-enroll (or document that carrying the buffer across is intentional).
- **⚪ LOW** · `api-design` · __compute_variance_multiplier (lines 335-344), effort S_
  - **Problem:** The score-spread mapping band [0.05, 0.25] and the <5-score fallback are hardcoded magic numbers, while the multiplier min/max ARE config-driven. This asymmetry makes the accessibility behavior partly untunable and undocumented.
  - **Fix:** Move lo_s/hi_s and the minimum-score count into the enrollment config (with the current values as defaults) and reference them by name.
- **⚪ LOW** · `bug` · _get_progress (lines 359-365), effort S_
  - **Problem:** time_pct uses total_days = passive_days + semiactive_days (=4 by default) but ACTIVE also requires calibration_min_days and can be forced only at calibration_max_days (=7). So percent_complete can report 100% of the time component (and thus overall, if data is met) while still in LEARNING and not yet enforcing — a misleading progress indicator.
  - **Fix:** Base the time fraction on the actual gate that triggers ACTIVE (max(passive+semiactive, calibration_min_days)) and clamp overall below 100% until self._completed.
- **⚪ LOW** · `redundancy` · _module import guards (lines 62-95) and logger fallback (79-89), effort M_
  - **Problem:** The try/except optional-import blocks for numpy, config, logger, and stdat helpers plus the inline get_logger/audit fallback definitions are the kind of boilerplate almost certainly duplicated verbatim across M01-M08, and the audit fallback is a silent no-op that discards audit events during enrollment.
  - **Fix:** Factor the optional-import + logger/audit fallback into a shared _compat/bootstrap module imported by every module, and have the audit no-op at least log at DEBUG so lost audit events are observable.
- **⚪ LOW** · `docs` · _class EnrollmentOrchestrator (line 114), effort S_
  - **Problem:** The class docstring does not state the threading contract (which methods are safe to call concurrently) nor the failure semantics of activation (what happens if training fails). Given the concurrency and enforcement findings above, these omissions are load-bearing for a maintainer.
  - **Fix:** Document that instances are not thread-safe (or add locking and document it), and document that activation only enables enforcement when a scorer is verified fitted.

  _Top functions to rewrite: `_enter_active`, `add_window`, `load_state`, `_score_and_submit`, `_maybe_transition`_

  _Cross-module: Tight coupling to sibling internals: reads/writes STDATEngine._threshold_k (private) and depends on duck-typed attrs baseline.is_fitted / stdat.is_enrolled / stdat.seq_len / score_obj.normality and trust methods set_enforcement/submit/reset/set_known_devices/update_context — none are formalized via an interface/Protocol, so a rename in M05/M06/M07 breaks M08 silently (getattr defaults mask it). load_state hardcodes concrete classes (ml_baseline.BaselineEngine, stdat.STDATEngine), contradicting the injected-engine design in __init__ and preventing alternate implementations. The print-based _selftest harness and the optional-import/logger/audit fallback boilerplate appear to be copy-pasted across modules and should be consolidated. The audit() no-op fallback means enrollment phase-change audit events are silently dropped whenever logger.py is unavailable._

### `firebase_bridge.py` — M15 cloud bridge: durable offline alert queue, GhostTrace spool drain, and owner-signed (RSA-PSS) remote command verification/dispatch.
*Rewrite priority: **7/10** · quality: good · 13 findings*

- **🟠 HIGH** · `bug` · __handle_command (lines 428-438), effort M_
  - **Problem:** A handler exception is caught and logged, but the code then unconditionally increments commands_executed, logs 'executed owner command', audits success, and acks (deletes) the command server-side. For a critical action like WIPE or RECOVER, a handler that raises is recorded as a success and the command is deleted from the cloud, so it is never redelivered/retried. A failed destructive command silently looks successful.
  - **Fix:** Only count/log/audit/ack on handler success. On exception, do NOT ack (leave for redelivery) or route to an explicit failure path with a distinct audit event and stats['commands_failed']. Also handle a verified action that has no registered handler (currently still acks and counts as executed).
- **🟠 HIGH** · `concurrency` · _force_sync (lines 370-417) + _loop (451-457), effort M_
  - **Problem:** force_sync is both the loop body and a public method used by callers/tests, with no re-entrancy guard. The pending()->push()->mark_sent() drain sequence spans multiple lock acquisitions and is not atomic: if the background thread and an external force_sync() run concurrently, both can fetch the same pending rows via pending(50) and both push them, producing duplicate uploads before either marks them sent.
  - **Fix:** Add a single-flight lock around force_sync (non-blocking try-acquire that returns early if a sync is in progress), or claim rows atomically (mark in-flight in one UPDATE before pushing). Document force_sync as single-flight.
- **🟠 HIGH** · `security` · __handle_command reject branch (lines 422-427), effort M_
  - **Problem:** On verification failure the code calls self._backend.ack_command(cid), which in FirebaseBackend deletes commands/{cid}. An attacker able to write to the command channel who can guess/observe a pending command id can submit a forged command reusing that id; the device rejects it (bad signature) then deletes the node, destroying the legitimate owner command before it executes. Ack-on-reject turns a forgery into denial of the real command. Also cid may be None, and ack_command(None) deletes commands/None.
  - **Fix:** Do not delete on signature failure; suppress re-dispatch via a local rejected-id set or move to a quarantine path keyed differently from the legitimate id, and guard against cid is None before any ack.
- **🟡 MEDIUM** · `security` · _CommandVerifier _seen (lines 116-133), effort M_
  - **Problem:** Replay protection is an in-memory set that grows unbounded for process lifetime (one id per executed command forever) and is lost on restart. After a reboot a captured command still inside the 300s freshness window can be replayed and re-executed because _seen no longer holds its id. Replay protection is therefore best-effort within a single process run only.
  - **Fix:** Persist seen ids with their ts (e.g. in the SQLite DB), prune entries older than max_age, and reload in-window ids on startup. This bounds memory and closes the reboot-replay gap.
- **🟡 MEDIUM** · `error-handling` · _force_sync spool/status/commands blocks (lines 402-403, 408-409, 415-416), effort S_
  - **Problem:** Three swallow-all blocks (bare 'except Exception: pass' in the spool drain, plus silent swallows for status refresh and command fetch) hide all failure detail. A permission error, disk-full, corrupt spool file, or malformed command list are all ignored with no log line; the spool drain can retry the same failing file every cycle with zero visibility.
  - **Fix:** Catch narrowly and log at warning/debug with filename/exception. Keep retry semantics but emit a throttled log so persistent failures are observable.
- **🟡 MEDIUM** · `bug` · _OutboundQueue.mark_failed / force_sync (lines 290-293, 386-388), effort M_
  - **Problem:** attempts is incremented on failure but never consulted. A permanently poisoned item (payload the backend always rejects) is retried every sync cycle forever, and because pending() orders by id ASC with a LIMIT, a cluster of poison rows at the head starves newer items from being attempted within the limit window.
  - **Fix:** Add a max-attempts threshold that dead-letters (or drops with an audit event) failed items, and/or have pending() skip/deprioritize rows above an attempt threshold so poison items cannot starve the queue.
- **🟡 MEDIUM** · `security` · _push_alert (lines 349-358), effort S_
  - **Problem:** When no encryptor is configured the alert payload (trust scores, reason, device id) is enqueued and uploaded in plaintext base64 with only a warning. Sensitive behavioral-biometric telemetry can leave the device unencrypted if the owner key is missing or misconfigured.
  - **Fix:** Make unencrypted upload an explicit config opt-in rather than a silent default; otherwise refuse to enqueue and surface an error, or hold locally until a key is available.
- **⚪ LOW** · `error-handling` · _CommandVerifier.verify (line 130), effort S_
  - **Problem:** 'except (InvalidSignature, Exception)' is redundant since Exception subsumes InvalidSignature, and catching bare Exception around verify()/b64decode() swallows programming errors as ordinary verification failures with no logging.
  - **Fix:** Catch InvalidSignature (reject) and (binascii.Error, ValueError) for malformed base64 separately; let unexpected exceptions propagate or log distinctly so they are not misclassified as forgeries.
- **⚪ LOW** · `concurrency` · _force_sync status refresh + status_provider (lines 406-409, 361-363), effort S_
  - **Problem:** _cached_status is reassigned by the sync thread and read by status_provider() from the M13 polling thread with no synchronization; it works only by implicit reliance on the GIL and is undocumented. Also get_device_status() returning {} (FirebaseBackend when the status node is absent) silently clears the stolen flag.
  - **Fix:** Document the single-writer/single-reader contract or guard with a lock; update the cached stolen flag only from an authoritative non-empty status so a missing/empty node cannot clear a prior stolen=True.
- **⚪ LOW** · `testability` · __selftest (lines 473-579), effort M_
  - **Problem:** Correctness is validated by a print-based self-test under __main__ rather than pytest: it cannot be collected by CI, has no assertions (failures print but exit 0), and duplicates the check() harness pattern presumably repeated across every M-module.
  - **Fix:** Port to pytest with real asserts and fixtures (tmp_path, keypair) and extract the shared check()/self-test scaffold into one test utility instead of copy-pasting per module.
- **⚪ LOW** · `api-design` · _OutboundQueue (lines 257-303) + FirebaseBridge.stop, effort S_
  - **Problem:** OutboundQueue holds a long-lived sqlite connection closed only via FirebaseBridge.stop(); if start() is never called or stop() is skipped on an error path, the connection/file handle leaks. There is no context-manager support and no journal-mode/durability configuration despite the 'durable' promise (default rollback journal).
  - **Fix:** Support the context-manager protocol on OutboundQueue and/or close() via try/finally; consider PRAGMA journal_mode=WAL and an explicit synchronous setting.
- **⚪ LOW** · `outdated-pattern` · _typing imports + annotations (line 51, throughout), effort S_
  - **Problem:** Uses Optional[X], Dict, List, Tuple despite 'from __future__ import annotations', which already defers annotations and makes PEP 585/604 built-in generics safe everywhere.
  - **Fix:** Switch to X | None and dict/list/tuple generics, dropping the typing imports (keep Callable/Any as needed). Stylistic but aligns with the market-ready goal.
- **⚪ LOW** · `security` · _CommandVerifier.verify ordering (lines 119-123), effort S_
  - **Problem:** Freshness/replay checks read command.get('id')/('ts') from the unverified dict before signature verification. The id-seen check precedes signature check, so accept/reject behavior can be used to enumerate which command ids have already been executed (information leak about executed ids).
  - **Fix:** Verify the signature first, then apply freshness and replay checks on authenticated commands only, so pre-auth checks cannot enumerate executed ids.

  _Top functions to rewrite: `FirebaseBridge._handle_command`, `FirebaseBridge.force_sync`, `CommandVerifier.verify`, `OutboundQueue (retry/dead-letter + lifecycle)`_

  _Cross-module: Tightly coupled to ghosttrace.OwnerKeyEncryptor (encrypt/decrypt/generate_owner_keypair) and to config.get_config()/logger.get_logger+audit via guarded optional imports — the same try/except optional-import scaffold and the print-based check() self-test harness are near-certainly duplicated across every M-module and should be centralized. status_provider() is the contract M13 polls; its threading/empty-status semantics affect M13 behavior. Encryption is applied here (push_alert) while decryption lives in M13, so the alert-encryption contract is split across two modules and should be covered by an integration test rather than each module's isolated self-test._

### `tpm_attestation.py` — M17: TPM 2.0 key sealing + platform attestation, with a software simulation backend and the M03 KeyProvider seam.
*Rewrite priority: **7/10** · quality: good · 12 findings*

- **🔴 CRITICAL** · `security` · _verify_quote, lines 578-594, effort M_
  - **Problem:** For a hardware quote (quote.hardware == True) the entire signature/statement branch is skipped; the else-branch only appends the note 'hardware quote: parse TPMS_ATTEST...' and never sets ok=False. `ok` starts True and is only flipped by the optional AK-pin/nonce/PCR checks. So verify_quote returns VerifyResult(ok=True) for a hardware quote whose signature was never verified — an attacker can forge any hardware=True quote (set nonce to the challenge, set arbitrary pcr_digest, garbage signature) and it passes. This defeats the entire remote-attestation guarantee whenever the hardware path is exercised.
  - **Fix:** Fail closed: for the hardware branch set ok=False (or raise NotImplementedError) until the TPMS_ATTEST unmarshal + extraData==nonce + PCR-digest + AK-signature verification is actually implemented. Never return ok=True on a code path that performed no cryptographic check.
- **🟠 HIGH** · `security` · _HardwareTPMBackend.seal, lines 399-412, effort L_
  - **Problem:** The `bind_pcrs` argument is accepted and recorded in the blob (pcr_bound=bind_pcrs) but is never used: the keyedhash object is created with USERWITHAUTH and no PCR policy (no policy digest, no authPolicy). On real hardware, sealing with bind_pcrs=True therefore produces a blob that unseals regardless of platform state — a silent no-op that gives a false sense of PCR-bound tamper protection, while the blob/status claim it is bound.
  - **Fix:** Either implement a real PCR policy session (policy_pcr over self._pcr_selection()) and attach its digest as the object authPolicy + gate unseal through a policy session, or raise NotImplementedError when bind_pcrs=True on hardware so the false claim can't be made.
- **🟠 HIGH** · `concurrency` · _HardwareTPMBackend.__init__ / no close(), lines 355-443, effort M_
  - **Problem:** ESAPI() opens a TCTI connection and _create_primary/_create_ak load transient TPM objects (self._primary, self._ak), but there is no close()/__enter__/__exit__/__del__ and no flush_context of the transient handles. Repeated backend construction (e.g. make_tpm_backend retry, or per-request creation) leaks TPM transient object slots (very limited, ~3) and the ESAPI handle, eventually causing TPM2_RC_OBJECT_MEMORY / out-of-memory failures.
  - **Fix:** Make the backend a context manager (or add close()) that flush_context()es _primary and _ak and closes the ESAPI, and document one-backend-per-process lifecycle. Consider persisting the AK to a persistent handle instead of recreating per instance.
- **🟡 MEDIUM** · `error-handling` · _SoftwareTPMBackend._load_or_create_state, lines 240-255, effort S_
  - **Problem:** State file loading (json.load + load_pem_private_key + base64 decodes) has no error handling. A truncated/corrupted state file (crash mid-write, or manual edit) raises an opaque JSONDecodeError/ValueError from deep inside init, and because the code only branches on os.path.exists it will never re-mint — the backend becomes permanently un-constructable and the sealed vault is bricked with a confusing traceback.
  - **Fix:** Wrap the load in try/except, log a clear error identifying the state path, and either fail with a domain-specific exception or (if policy allows) treat a corrupt file as first-run. Validate required keys ('seed','ak_priv') explicitly.
- **🟡 MEDIUM** · `security` · _SoftwareTPMBackend._persist, lines 257-272, effort M_
  - **Problem:** The simulated endorsement seed and AK private key are written to disk (json.dump) with default permissions (0644 on POSIX, inherited ACL on Windows) and no fsync. While the docstring disclaims this backend as not a security boundary, the wrap-key seed being world-readable means any local user can unseal every blob — worth hardening for a 'market-ready' bar, and the missing fsync means os.replace can commit a zero-length/partial file after a crash.
  - **Fix:** Create the temp file with 0600 (os.open with mode, or os.chmod before replace), fsync the file handle and the directory before os.replace for durability, and note the platform caveat. At minimum chmod 0600 on the seed/AK material.
- **🟡 MEDIUM** · `bug` · _TPMKeyProvider.status, lines 523-525, effort S_
  - **Problem:** status() hardcodes pcr_selection=_DEFAULT_PCRS regardless of the backend's actual pcr_selection (HardwareTPMBackend can be built with a custom tuple) and omits whether the sealed blob is actually PCR-bound (self._bind_pcrs). It also reports `sealed` purely from os.path.exists, not whether the blob is loadable. The status object therefore misreports configuration for any non-default setup.
  - **Fix:** Expose the real pcr_selection from the backend (add a property) and surface self._bind_pcrs; derive `sealed` from a successful _load_blob() (or at least document the exists-only semantics).
- **🟡 MEDIUM** · `security` · _verify_quote, lines 572-573, effort S_
  - **Problem:** AK-pin comparison uses `!=` on the PEM bytes (with .strip()), not a constant-time compare, whereas the nonce and PCR checks use hmac.compare_digest. The AK public key is not secret so the timing leak is low-impact, but the inconsistency is a review smell and .strip() only trims leading/trailing whitespace — differing internal PEM formatting (line wrapping, embedded trailing newline) would spuriously reject a legitimately-pinned key.
  - **Fix:** Normalise by parsing both PEMs to key objects and comparing canonical DER (public_bytes), or compare DER with hmac.compare_digest. Avoid whitespace-sensitive string compare of PEM.
- **⚪ LOW** · `api-design` · _verify_quote, lines 549-596, effort S_
  - **Problem:** Anti-replay depends entirely on the caller passing expected_nonce, but it is Optional and defaults to None, in which case no freshness/replay check happens at all yet the function can still return ok=True. A relying party that forgets expected_nonce silently loses replay protection with no warning.
  - **Fix:** Make expected_nonce required for a positive verdict (or emit a reason/raise when it is None), so 'ok' can never be True without a freshness check. At minimum document that omitting it disables anti-replay.
- **⚪ LOW** · `outdated-pattern` · _module typing imports, line 61 and throughout, effort S_
  - **Problem:** Despite `from __future__ import annotations`, the module uses typing.Dict/List/Optional/Tuple (SealedBlob.payload: Dict[str,str], verify_quote Optional[bytes], VerifyResult.reasons: List[str]) instead of PEP 585/604 builtins (dict/list/X | None). For a market-ready upgrade this is the low-hanging modernization.
  - **Fix:** Drop the typing imports and use dict[str,str], list[str], bytes | None, tuple[int, ...]. Runtime-safe here because annotations are stringized by the future import.
- **⚪ LOW** · `redundancy` · _local `import base64` in ~8 methods (lines 144,157,241,258,296,310,400,415), effort S_
  - **Problem:** base64 is imported locally inside nearly every serialization method (to_dict, from_dict, _load_or_create_state, _persist, seal, unseal, ...). Repeated boilerplate with no benefit — base64 is stdlib and always available.
  - **Fix:** Import base64 once at module top alongside the other stdlib imports and remove the ~8 local imports.
- **⚪ LOW** · `testability` · __self_test, lines 613-753, effort M_
  - **Problem:** The 130-line hand-rolled check/print harness with an int return code duplicates the same per-module self-test pattern across NeuroLock, cannot be collected by pytest, gives no assertion diagnostics, and mixes optional M03 vault integration into unit coverage. It also swallows all failure detail behind bare `except Exception` (lines 663,733) so a genuine bug in unseal is indistinguishable from the intended tamper failure.
  - **Fix:** Port to pytest test functions (parametrize backend, use tmp_path fixtures), assert on the specific expected exception (InvalidTag) instead of bare Exception, and keep the __main__ runner thin. Factor the shared harness out of every module.
- **⚪ LOW** · `error-handling` · _optional-import guards, lines 64-93, effort S_
  - **Problem:** The optional-import blocks use bare `except Exception:` to set _HAS_CRYPTO/_HAS_TPM/logger-fallback. This also swallows unrelated errors (partially-installed cryptography, AttributeError from a version mismatch), making misconfiguration look like 'package absent' and silently degrading to no-crypto.
  - **Fix:** Narrow to `except ImportError` so genuine breakage surfaces, and log at debug level which optional dependency was unavailable.

  _Top functions to rewrite: `verify_quote (hardware path must fail closed; constant-time AK compare; mandatory nonce)`, `HardwareTPMBackend.seal/unseal (implement real PCR policy for bind_pcrs or reject)`, `HardwareTPMBackend lifecycle (add close/context-manager + flush_context to fix handle/TCTI leak)`, `SoftwareTPMBackend._load_or_create_state / _persist (corruption handling, 0600 perms, fsync)`, `TPMKeyProvider.status (report real pcr_selection and bind_pcrs)`, `_self_test (migrate to pytest, assert specific exceptions)`_

  _Cross-module: TPMKeyProvider is structurally (duck-typed) coupled to M03 vault.KeyProvider (name + get_secret_material) and composes with vault.CompositeKeyProvider/DeviceKeyProvider; there is no shared ABC/Protocol, so signature drift in M03 only surfaces at runtime. verify_quote / AttestationQuote is the contract consumed by the M15 cloud verifier, and its hardware branch is a stub that returns ok=True, so any M15 code trusting a hardware quote verdict is currently unsafe. The per-module _self_test print/check harness, the `try: import ... except: _HAS_x=False` optional-import blocks, the get_logger fallback shim, and the repeated local `import base64` are patterns almost certainly duplicated across the other NeuroLock modules and should be centralized (shared test util + capabilities/deps module + module-level base64)._

### `acoustic_defense.py` — M10 keystroke-acoustic binding: triplet network that scores joint timing+acoustic embeddings to catch replay/injection spoofs.
*Rewrite priority: **6/10** · quality: good · 12 findings*

- **🟠 HIGH** · `security` · _from_bytes (line 385), effort M_
  - **Problem:** Model artifacts are deserialized with torch.load(..., weights_only=False), which routes through pickle and executes arbitrary code embedded in the artifact. load()/load_from_vault() feed this from a file path or vault blob, so any tampered/attacker-supplied artifact is remote code execution in an authentication component. This is the single most serious defect in the file.
  - **Fix:** The persisted bundle contains only a plain state_dict (tensors), an arch dict, a JSON-serializable template (lists/floats) and scalars — none require arbitrary pickle. Switch to weights_only=True (PyTorch>=2.x safe-tensor unpickler) for state_dict loading, and store centroid/threshold/scale/arch as JSON alongside the tensor blob. If weights_only is not viable, verify an HMAC over the bytes (keyed from the vault) before torch.load.
- **🟡 MEDIUM** · `error-handling` · _module-level (audit imported line 85 / defined 96) and score()/score_batch(), effort S_
  - **Problem:** This is a security defense module yet it never emits an audit event. The audit() hook is imported/stubbed but never called, so detected spoof/injection decisions (is_spoofed=True) produce no security-observability trail — a market-ready auth system needs these logged.
  - **Fix:** Call audit('acoustic_spoof_detected', binding=b, distance=d, kind=...) when is_spoofed flips true in score()/score_batch(), and audit enroll/train lifecycle events. Otherwise drop the unused audit import to avoid implying coverage that does not exist.
- **🟡 MEDIUM** · `bug` · __synthesize_spoofs (lines 262-270), effort M_
  - **Problem:** Replay negatives are only synthesized from OTHER-identity samples (np.where(labels != labels[i])). If train_population is called with a single identity (or a degenerate batch where all labels are equal) others.size==0 for every row, so NO replay/mismatched-acoustic negatives are generated — only zeroed-injection ones. The model then never learns to reject replay (foreign acoustics), silently defeating the module's primary purpose, with no warning raised.
  - **Fix:** Detect len(unique(labels))<2 and either raise/log a clear error, or additionally synthesize replay negatives by permuting acoustics within the batch (shuffle acoustic rows) so a coherent-vs-incoherent contrast always exists.
- **🟡 MEDIUM** · `performance` · __synthesize_spoofs (lines 262-270), effort M_
  - **Problem:** For each of n samples it calls np.where(labels != labels[i]) — an O(n) scan inside an O(n) loop, giving O(n^2) plus per-row Python-level np.array appends. On a realistic population-training set this dominates the pre-training cost unnecessarily.
  - **Fix:** Precompute a dict of label->indices once, or vectorize: build the 'other-identity' candidate pool via grouped indices and draw all replay partners with a single rng call; stack acoustics/timing with np.vstack instead of per-row list.append.
- **🟡 MEDIUM** · `concurrency` · _score()/score_batch()/enroll()/train_population(), effort M_
  - **Problem:** Every scoring call mutates shared self.model state via model.eval()/model.train(). If the engine is used from a request-serving context, a concurrent train_population() (or two scorers) can flip the module into train mode mid-inference, changing dropout/batchnorm behavior and producing wrong bindings. The engine is silently non-reentrant/non-thread-safe with no documentation of that constraint.
  - **Fix:** Set eval mode once after training/enrollment and rely on torch.no_grad() at call sites without per-call train()/eval() toggling, or guard scoring with a lock; document the threading contract explicitly.
- **⚪ LOW** · `performance` · _score_batch (lines 357-361) and binding_values (line 363), effort S_
  - **Problem:** score_batch computes the sigmoid binding one element at a time in a Python loop via math.exp, and binding_values builds full AcousticScore objects only to discard everything but .binding. Both are avoidable allocations/loops in the inference hot path.
  - **Fix:** Vectorize _binding over the distance tensor with numpy (compute z and 1/(1+exp(-clip(z))) on the whole array), and give binding_values a direct vectorized path that skips AcousticScore construction.
- **⚪ LOW** · `redundancy` · _score() vs score_batch() (lines 340-361), effort S_
  - **Problem:** score() duplicates the embed→distance→binding logic of score_batch() for the single-sample case, so any future change to the scoring math must be kept in sync in two places.
  - **Fix:** Implement score() as a thin wrapper that calls score_batch() with a 1-row input and returns element 0 (or factor the shared distance/binding step into one private helper).
- **⚪ LOW** · `outdated-pattern` · _typing imports (line 54) and annotations throughout, effort S_
  - **Problem:** Uses Optional[X]/List/Dict/Tuple/Sequence despite `from __future__ import annotations`. The task targets PEP585/604 modernization; the current style is inconsistent with a market-ready 3.10+ codebase.
  - **Fix:** Replace with X | None, list[...], dict[...], tuple[...]; import Sequence from collections.abc. Purely annotational so no runtime risk.
- **⚪ LOW** · `outdated-pattern` · _save()/load() (lines 401-408), effort S_
  - **Problem:** Manual open(path,'wb')/open(path,'rb') with str paths instead of pathlib; no parent-directory creation, so save() to a non-existent dir raises a raw FileNotFoundError.
  - **Fix:** Accept str|Path, use pathlib.Path, and Path.parent.mkdir(parents=True, exist_ok=True) before writing; use Path.write_bytes/read_bytes.
- **⚪ LOW** · `testability` · __selftest / _make_identities / _sample_genuine (lines 421-536), effort M_
  - **Problem:** ~115 lines of assertions live in a print-based module-level self-test invoked under __main__ rather than as pytest cases. Failures print PASS/FAIL but never set a non-zero exit code, so CI cannot gate on them, and the harness is duplicated per-module across the project.
  - **Fix:** Move the checks into tests/test_acoustic_defense.py as pytest functions with real assert statements; if a runnable demo is wanted keep a thin __main__ that calls the tests. Factor the shared PASS/FAIL harness into a common test utility.
- **⚪ LOW** · `error-handling` · ___init__ cfg load (lines 207-211), effort S_
  - **Problem:** A bare `except Exception: cfg=None` swallows any failure in get_config().acoustic_defense, including real misconfiguration (typo'd attribute, malformed config), silently falling back to hardcoded defaults 1.0/0.5 for security thresholds with no log line.
  - **Fix:** Narrow to expected exceptions (AttributeError/KeyError) and log at WARNING when falling back so a broken config for liveness_threshold does not silently weaken the defense.
- **⚪ LOW** · `api-design` · _train_population rng (line 280), effort S_
  - **Problem:** The RNG seed is hardcoded to np.random.default_rng(0) for both spoof synthesis and batch sampling, so every training run is identical and callers cannot inject a seed for reproducible experiments or vary it across runs.
  - **Fix:** Add a seed/rng parameter (default 0 to preserve current behavior) and thread it through _synthesize_spoofs and the epoch loop.

  _Top functions to rewrite: `from_bytes / to_bytes (safe deserialization)`, `_synthesize_spoofs (O(n^2) + single-identity edge case)`, `score_batch / _binding (vectorize inference)`, `score (dedupe against score_batch)`, `_selftest (convert to pytest)`_

  _Cross-module: Assumes stdat.batch_hard_triplet_loss has signature (emb, labels, margin) matching the local _fallback_triplet; if the real one differs the primary training path breaks silently at import boundary — verify against stdat.py. compute_acoustic_signature returns 2*n_mfcc=26 dims which must equal M02's reserved MFCC slots and the engine's acoustic_dim default (26); a mismatch there is a cross-module contract break. AcousticScore.normality aliases binding for M07 consumption — confirm M07 expects [0,1] where 1=genuine. The print-based _selftest harness (and the optional-import try/except stubs for config/logger/stdat/vault) appear to be copy-pasted across modules and should be centralized. weights_only=False deserialization risk likely repeats in every module's from_bytes — audit project-wide._

### `drift_adapter.py` — EWC + replay continual-learning drift adaptation wrapped around the M06 STDAT engine to track behavioural drift without catastrophic forgetting.
*Rewrite priority: **6/10** · quality: good · 13 findings*

- **🔴 CRITICAL** · `security` · _load_bytes (line 352) / load_from_vault (378-382), effort M_
  - **Problem:** torch.load(..., weights_only=False) unpickles the persisted bundle. Pickle deserialization is arbitrary-code-execution: any tampering with the vault blob (or a malicious 'drift_state' entry) runs code at load time inside the authentication process. This is the highest-value attack surface in a security product, and load_from_vault then swallows every exception with `except Exception: return False`, so a corrupted/forged blob is indistinguishable from a missing one.
  - **Fix:** Stop persisting raw Python objects with torch.save/pickle. Serialize star/fisher/replay as named numpy/tensor arrays (np.savez or a tensor-only format) and reload with weights_only=True (or numpy load with allow_pickle=False). In load_from_vault catch only the specific missing-key case; log and re-raise integrity/deserialization failures instead of returning False.
- **🟠 HIGH** · `bug` · ___init__ line 132 + _compute_fisher lines 205,260, effort S_
  - **Problem:** self._fisher_samples is read from config/args and stored, but _compute_fisher hardcodes n_batches=16 and is always invoked as self._compute_fisher(X, y) with no override. The entire fisher_samples knob is dead code — Fisher accuracy silently ignores the configured value, so tuning it does nothing.
  - **Fix:** Pass n_batches=self._fisher_samples in _consolidate's call to _compute_fisher (or delete the field). Add a self-test asserting the batch count actually used matches the configured value.
- **🟠 HIGH** · `bug` · _initialize lines 159-166 + replay deque line 144, effort M_
  - **Problem:** self._replay is deque(maxlen=cap). initialize() appends ALL user positives first, then population negatives. When len(user)+len(pop) > cap the deque evicts from the left, so the user's own enrolment positives are dropped first, potentially leaving a replay buffer that is mostly/entirely negatives. Consolidation and every future triplet batch then lack the identity anchor, degrading adaptation and biasing toward forgetting.
  - **Fix:** Reserve capacity for positives (separate bounded pools for positives/negatives, or interleave so positives survive eviction). At minimum warn when cap < number of user positives and evict negatives preferentially.
- **🟡 MEDIUM** · `error-handling` · _observe 172-181 / _pending list line 146, effort S_
  - **Problem:** self._pending is an unbounded list. If allow_calibrate is False, or the time-based interval is never reached (large interval or a stalled time_fn), accepted windows accumulate forever with no cap — unbounded memory growth in a long-running on-device process. Unlike _replay it has no maxlen.
  - **Fix:** Cap _pending (deque(maxlen=...)) or drop/aggregate oldest windows beyond a limit, expose the cap in status(), and consider triggering calibration on size as well as elapsed time.
- **🟡 MEDIUM** · `bug` · _micro_calibrate loop lines 276-288, effort M_
  - **Problem:** self._last_task/_last_ewc are assigned only inside the loop body, which is skipped via `continue` whenever the sampled P/K batch has <2 labels. If every iteration is skipped (small/imbalanced replay) no optimizer step runs, yet the method still re-enrolls, absorbs pending, re-consolidates and returns calibrated=True with stale loss values — reporting a successful calibration that did no learning.
  - **Fix:** Count effective steps; if zero ran, return calibrated=False with reason 'no valid PK batches' and skip re-enroll/absorb. Report actual steps taken in the result dict.
- **🟡 MEDIUM** · `performance` · __compute_fisher line 223 and micro_calibrate 277-282, effort S_
  - **Problem:** _model_params() (a fresh comprehension over named_parameters()) is recomputed inside the per-batch loop in _compute_fisher, and torch.tensor([...labels...]) plus _pk_indices' by-label dict are rebuilt every step. For n_batches=16 and steps=40 this is repeated O(params)/O(batch) Python work in the training hot path.
  - **Fix:** Hoist params = self._model_params() once before the loop, precompute the label array as a torch tensor and index it with idx, and cache the by-label index groups instead of rebuilding the dict each _pk_indices call.
- **🟡 MEDIUM** · `api-design` · ___init__ lines 140-141, effort S_
  - **Problem:** self._margin and self._device are read via getattr(self.engine, "_margin", 1.0) / getattr(self.engine, "_device", "cpu") — reaching into M06's private attributes. If M06 renames these internals the adapter silently falls back to defaults, which can put Fisher/EWC tensors on the wrong device or use a mismatched triplet margin with no error.
  - **Fix:** Have STDATEngine expose public engine.margin / engine.device / engine.model and consume those; fail loudly if absent rather than defaulting silently.
- **🟡 MEDIUM** · `concurrency` · _observe / micro_calibrate over _pending, _replay, effort M_
  - **Problem:** No synchronization around _pending and _replay. observe() mutates _pending and may trigger micro_calibrate(), which iterates and clears both, while another thread may call observe() or status(). In an always-on authenticator ingesting windows from an I/O thread this is a real data race (list mutated during iteration / lost windows).
  - **Fix:** Either document a single-thread assumption explicitly, or guard mutation of _pending/_replay and the calibration critical section with a threading.Lock.
- **⚪ LOW** · `redundancy` · _micro_calibrate user_seqs rebuild lines 291-294, effort S_
  - **Problem:** The user_seqs comprehension zips `[s for s,_ in self._replay] + self._pending` against a separately reconstructed parallel labels list just to filter l==user_label — hard to read and allocation-heavy, when the replay already knows which entries are user_label.
  - **Fix:** Build positives directly: user_seqs = [s for s,l in self._replay if l==self.user_label] + list(self._pending); then np.asarray once. Clearer and avoids the parallel-list zip.
- **⚪ LOW** · `outdated-pattern` · _typing import line 50 and annotations throughout, effort S_
  - **Problem:** Uses typing.Optional/List/Dict/Tuple/Deque despite `from __future__ import annotations`, plus string-quoted forward refs like "np.ndarray"/"torch.Tensor". Pre-PEP585/604 style adds import noise and quoted-annotation workarounds.
  - **Fix:** Switch to built-in generics and X | None (dict[str, torch.Tensor], list[np.ndarray], Callable[[], float] | None); with the future import the quoted annotations can be unquoted.
- **⚪ LOW** · `testability` · __selftest lines 388-497, effort M_
  - **Problem:** Validation lives in a module-level print/hand-rolled pass-fail harness rather than pytest: it cannot be collected by CI, uses no real assertions, depends on live M06/M02/vault, and duplicates the _selftest scaffolding found in the other NeuroLock modules.
  - **Fix:** Move to tests/test_drift_adapter.py with pytest fixtures and skipif markers for missing torch/M06, and factor the repeated check()/banner harness into a shared test util instead of copy-pasting per module.
- **⚪ LOW** · `error-handling` · ___init__ config resolution lines 120-136, effort S_
  - **Problem:** cfg = getattr(config, "drift", config) then repeated `cfg.ewc_lambda if cfg else default`. If a config object exists but lacks a `drift` attribute, cfg becomes the whole config and cfg.ewc_lambda may raise AttributeError instead of defaulting; a partially-populated drift config (missing one field) also throws rather than defaulting per-field.
  - **Fix:** Resolve each field with getattr(cfg, 'ewc_lambda', default) so a missing sub-attribute degrades to the documented default, and only treat cfg as present when it actually carries the drift fields.
- **⚪ LOW** · `docs` · _micro_calibrate line 263 / _compute_fisher line 205, effort S_
  - **Problem:** steps=40, lr=1e-4 and Fisher P=8/K=4 are hardcoded magic numbers not surfaced in config/status, and the docstring says re-enroll uses 'enrolment + newly-accepted windows' while the code actually re-enrolls on all surviving user-label replay entries (some enrolment sequences may have been evicted). Minor doc/behaviour drift.
  - **Fix:** Promote steps/lr/P/K to config or constructor args and correct the docstring to state re-enrollment uses surviving user-label replay plus pending.

  _Top functions to rewrite: `load_bytes / load_from_vault (remove pickle, weights_only=True, precise error handling)`, `_compute_fisher (wire fisher_samples, hoist params, vectorize label handling)`, `micro_calibrate (fix stale-metric/no-effective-step edge case, simplify user_seqs rebuild)`, `initialize (fix replay-deque eviction dropping user positives)`, `_selftest (convert to pytest)`_

  _Cross-module: Tightly coupled to M06 STDATEngine private internals (engine.model, engine._margin, engine._device, engine.enroll, engine.score_values) via getattr fallbacks that fail silently if M06 renames attributes — M06 should expose public margin/device/model. Depends on stdat.batch_hard_triplet_loss and stdat test helpers (_make_users/_sample/windows_to_sequences). Persistence couples to the vault contract (put_bytes/get_bytes with content_type='torch') and uses pickle-based torch.save, so the vault's integrity guarantees are load-bearing for load_bytes' safety. The optional-import try/except blocks (numpy, torch, config, logger, stdat) and the _selftest harness (check()/banner/pass-fail counter) are duplicated verbatim across NeuroLock modules and should be centralized. config.drift schema (ewc_lambda, replay_buffer_size, fisher_samples, micro_calibration_interval_hours) is consumed here but fisher_samples is silently ignored — a cross-module config/behaviour inconsistency._

### `logger.py` — Centralised logging: operational rotating-file/console log plus an AES-256-GCM-sealed append-only audit trail (M04b Telemetry Logger).
*Rewrite priority: **6/10** · quality: good · 12 findings*

- **🟠 HIGH** · `bug` · _EncryptedAuditHandler.emit / __init__, lines 102, 134-135, effort S_
  - **Problem:** The documented plaintext-fallback path is broken. When there is no key or no cryptography, __init__ opens the file in TEXT mode (mode = 'a', line 102), but emit's plaintext branch writes BYTES: `self._fh.write(data + b"\n" ...)` where data is always bytes from _record_payload (it returns .encode('utf-8')). Writing bytes to a text-mode handle raises TypeError on every record, swallowed by handleError, so the plaintext fallback silently drops 100% of audit records. The `isinstance(data, bytes)` ternary is dead because data is never str.
  - **Fix:** Open in binary ('ab') unconditionally (all payloads are bytes) and simplify the plaintext branch to `self._fh.write(data + b"\n")`. Add a self-test covering the plaintext path.
- **🟠 HIGH** · `error-handling` · _read_audit_log, lines 166-171, effort S_
  - **Problem:** Truncated / deleted trailing records are silently ignored: on a short length header (`len(length_bytes) < 4`) or short body (`len(body) < n`) the loop just breaks and returns cleanly. The module advertises the trail as 'tamper-evident', but truncating the file (a classic anti-forensic move) produces no error, only fewer records. Only per-record bit-flips are detected via GCM, not deletion/truncation.
  - **Fix:** Raise ValueError('audit log truncated / corrupt tail') when a partial header or partial body is hit mid-stream (after at least the first record). Only a clean EOF at a record boundary should terminate the iterator.
- **🟠 HIGH** · `security` · _EncryptedAuditHandler.emit AAD & read_audit_log, lines 130-133, 172-177, effort M_
  - **Problem:** Records are sealed independently with a CONSTANT AAD (_AUDIT_AAD) and no sequence number or inter-record chaining. An attacker with write access can delete, reorder, or truncate records with no authentication failure — GCM only protects each record's own bytes. The 'tamper-evident at rest' claim is overstated for deletion/reordering.
  - **Fix:** Bind ordering into each record: put a monotonic record counter in the AAD (or sealed payload) and verify contiguity on read, or maintain a rolling HMAC/hash chain (record AAD = hash of previous record). Update the docstring to state the exact tamper model until done.
- **🟡 MEDIUM** · `bug` · _setup_logging, lines 202-203, 234-235, effort S_
  - **Problem:** On reconfiguration (force=True or re-entry) handlers are detached with removeHandler() but never close()d. The old EncryptedAuditHandler's file descriptor and the RotatingFileHandler's fd leak; repeated setup_logging(force=True) (as the self-test does) accumulates open handles and leaves the audit writer unflushed/unclosed.
  - **Fix:** Before removing, close each detached handler: `for h in list(root.handlers): h.close(); root.removeHandler(h)` (same for the audit logger). close() flushes and releases the fd.
- **🟡 MEDIUM** · `error-handling` · _EncryptedAuditHandler.__init__, lines 98-106, effort S_
  - **Problem:** os.makedirs and open are wrapped in bare `except Exception: pass` / _fh=None with no diagnostic. If the audit path is unwritable the entire security audit trail becomes a silent no-op — emit() just returns at line 123 with no warning ever emitted. Failing open silently is dangerous for a security-audit component.
  - **Fix:** Log the failure to stderr (as the no-key branch already does) or to the operational logger, and record the error so operators know audit capture is disabled; do not swallow it silently.
- **🟡 MEDIUM** · `bug` · _audit() and setup ordering, lines 262-264, 231-233, effort S_
  - **Problem:** audit() resolves the audit logger directly, but propagate is only set False inside setup_logging (line 233). If audit() runs before setup_logging(), the audit logger still has default propagate=True, so the security event NAME propagates to the 'neurolock' root and can print to the bootstrap console handler created by get_logger — sensitive events leak to the operational console and are never sealed to the audit file.
  - **Fix:** Set audit_logger.propagate=False at import time (module level), or have audit() short-circuit/buffer when setup hasn't run. At minimum document that setup_logging must precede any audit() call.
- **🟡 MEDIUM** · `bug` · __record_payload, lines 110-111, effort S_
  - **Problem:** Audit timestamps use local time (time.localtime) with no timezone suffix. Forensic / GDPR records should be UTC and unambiguous; local time is non-monotonic across DST and not comparable across hosts, undermining the compliance use case the docstring cites.
  - **Fix:** Use UTC with explicit offset, e.g. datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(); keep the raw epoch 'ts' as source of truth.
- **⚪ LOW** · `security` · _EncryptedAuditHandler.emit, line 129, effort M_
  - **Problem:** AES-GCM uses fresh random 96-bit nonces per record under one long-lived audit key. Random 96-bit nonces have a birthday collision risk (~2^-32 after ~2^32 records); a GCM nonce collision is catastrophic (leaks plaintext XOR, enables forgery). Worth acknowledging for an append-forever audit key.
  - **Fix:** Rotate the audit key periodically (per file/day), use a persisted counter-based nonce, or AES-GCM-SIV for nonce-misuse resistance; at minimum document the per-key message-count limit.
- **⚪ LOW** · `outdated-pattern` · _imports & signatures, lines 48, 90-91, 108-109, 157, 183, 262, effort S_
  - **Problem:** Pre-PEP585/604 typing throughout (Optional[bytes], Dict[str,Any], List[...], Iterator[...]) despite `from __future__ import annotations` being present, which makes the modern spelling free at runtime.
  - **Fix:** Use `bytes | None`, `dict[str, Any]`, `list[...]`, and `collections.abc.Iterator`; drop the now-unused typing imports.
- **⚪ LOW** · `testability` · __selftest, lines 270-345, effort M_
  - **Problem:** The self-test is an ad-hoc module-level harness with a hand-rolled pass/fail counter (duplicated across modules per the project pattern) and leaks file handles: open(audit_path,'rb').read() (lines 314, 326) and open(tampered,'wb').write(...) (line 329) are never closed.
  - **Fix:** Port to pytest (assert-based, tmp_path fixture, parametrized crypto/plaintext cases) so it runs in CI and shares one harness; use `with open(...)` or Path.read_bytes/write_bytes.
- **⚪ LOW** · `api-design` · _read_audit_log, lines 160-161, 175-176, effort S_
  - **Problem:** Inconsistent error contract: missing crypto/key raises RuntimeError, tampering raises ValueError, and truncation raises nothing. Callers cannot reliably distinguish 'cannot read' from 'log is compromised'.
  - **Fix:** Define a small exception hierarchy (e.g. AuditUnavailableError vs AuditIntegrityError) or document the contract precisely, and make truncation raise the integrity error.
- **⚪ LOW** · `error-handling` · _optional-import blocks, lines 50-66, effort S_
  - **Problem:** Two bare `except Exception:` optional-import guards catch everything (including unrelated bugs in config import) and are duplicated verbatim across modules; a real error inside config import would be masked as 'config unavailable'.
  - **Fix:** Narrow to `except ImportError:`; consider a shared helper for optional imports to remove the copy-paste across modules.

  _Top functions to rewrite: `EncryptedAuditHandler.emit / __init__ (binary-mode + plaintext fix, fail-loud on open error)`, `read_audit_log (detect truncation/reordering, integrity exception model)`, `setup_logging (close handlers on reconfigure to fix fd leak)`, `_record_payload (UTC timestamps)`, `_selftest (port to pytest, close file handles)`_

  _Cross-module: Audit key is supplied by M03's vault at wiring time; the nonce-reuse/key-rotation concern (finding 8) can only be resolved jointly with M03's key-lifecycle policy. The per-module _selftest harness and the duplicated optional-import try/except blocks are copy-pasted across modules — consolidate into a shared test/util helper. config.py (M04a) owns LoggingConfig attributes (audit_path, audit_encrypt, audit_allow_plaintext_fallback, derive_paths); setup_logging reads them defensively via getattr, so a rename in config silently falls back to defaults rather than erroring — keep the two in sync._

### `service.py` — Windows service host + platform-independent runtime pipeline that wires M01-M11 into a capture thread, an inference worker, session lifecycle handling, and profile persistence.
*Rewrite priority: **6/10** · quality: good · 14 findings*

- **🟠 HIGH** · `bug` · _process_window (lines 333-359), effort S_
  - **Problem:** When liveness (M11) or acoustic (M10) flags a window as synthetic/spoofed, it submits a 0.0 score to trust but then STILL calls self.enrollment.add_window(fw) on that same window. Per the docstring, enrollment scores the window and 'submits to M07 internally', so the attacker's window produces a second, legitimate-looking score that can immediately counteract the 0.0 the defense just injected. Worse, during enrolment ramp the synthetic window is added to the user's training/baseline data, poisoning the model. The two defenses are effectively neutered on the exact windows they are meant to stop.
  - **Fix:** On any defense flag, short-circuit the rest of the pipeline for that window: set a `flagged` bool, and skip enrollment.add_window and _maybe_drift (or feed the window to enrollment as a known-negative). At minimum do not add flagged windows to enrolment training data.
- **🟠 HIGH** · `api-design` · __wire_capture / extractor callback (line 242) vs process_window (lines 322-354), effort M_
  - **Problem:** In production, windows arrive via `on_window(lambda fw: self.submit_window(fw))` with raw=None. process_window's context (M07/enrolment context update), the mouse/keys liveness path, and the entire acoustic (M10) defense all require `raw` to contain 'context'/'mouse'/'keys'/'timing'/'acoustic'. Because live capture never supplies raw, in the real service liveness only ever runs check_feature_window, and acoustic + contextual signals are DEAD CODE exercised only by the self-test. A core advertised defense layer never runs in deployment.
  - **Fix:** Extend the extractor contract so on_window delivers (fw, raw) (or a window object carrying raw context/acoustic), and wire SensorCollector's acoustic/context streams through. Add an integration assertion that the acoustic branch is reachable from live capture.
- **🟡 MEDIUM** · `error-handling` · _audit() fallback stub (lines 77-78), effort S_
  - **Problem:** When the `logger` module import fails, the fallback `audit()` is `pass` — a silent no-op. For a security product every audit event (liveness_block, acoustic_spoof, session_logon/unlock, profile_saved, service_started/stopped) is silently discarded with no warning that the tamper-evident audit trail is disabled. A missing/renamed dependency turns off security logging invisibly.
  - **Fix:** Have the fallback audit() at least emit via the standard logger at WARNING/INFO so events are not lost, and log once at startup that the real audit sink is unavailable.
- **🟡 MEDIUM** · `concurrency` · _session handlers vs _worker_loop (lines 288-292, 415-429, 316-363), effort M_
  - **Problem:** The inference worker thread calls self.trust.* and self.enrollment.* while the service/session thread concurrently calls trust.stop(), trust.reset(), trust.start() (on_session_lock/unlock) and flips self._paused. process_window only checks self._paused at entry; a window already in-flight will call trust.submit_score/enrollment.add_window concurrently with trust.reset()/stop(). There is no lock, so unless TrustEngine/EnrollmentOrchestrator are documented thread-safe this is a data race (e.g. unlock resets trust to full while a mid-flight synthetic window simultaneously submits 0.0 — order undefined).
  - **Fix:** Guard trust/enrollment interaction and the pause flag with a single re-entrant lock shared between process_window and the session handlers, or drain/quiesce the worker before mutating trust state on session change. Document the threading contract of the injected engines.
- **🟡 MEDIUM** · `error-handling` · __handle_session_change (lines 536-539), effort S_
  - **Problem:** Session-change dispatch wraps the handler in `except Exception: pass`. If on_session_unlock fails (e.g. trust.reset raises), the failure is silent: the runner may stay paused, or trust may be left in the pre-unlock (low/locked) state with no log and no audit. Silent swallowing of security-lifecycle transitions hides real failures in exactly the path that governs lock/unlock behavior.
  - **Fix:** Log the exception (self.runner._log.exception / servicemanager.LogErrorMsg) and audit a 'session_handler_error' event; do not swallow silently.
- **🟡 MEDIUM** · `error-handling` · _initialize (lines 186-187), effort S_
  - **Problem:** `self.vault = SecureVault(self._config.vault, DeviceKeyProvider()).unlock()` is not guarded. Unlike every other engine construction here, an unlock failure (bad device key, corrupt vault, IO error) propagates out of initialize() -> start() -> SvcDoRun and crashes the service at boot with no graceful degradation, defeating the 'degrades gracefully' design stated in the module docstring.
  - **Fix:** Wrap vault construction/unlock in try/except, log+audit the failure, and decide an explicit policy (fail-closed lock vs. run without persistence) rather than an unhandled crash.
- **🟡 MEDIUM** · `error-handling` · __maybe_drift (lines 384-389), _feed_event (250-254), _enrollment_sequences (400-401), initialize load_state (212-215), effort S_
  - **Problem:** Multiple bare `except Exception: pass` blocks swallow all errors with no logging. stdat.score/drift.observe failures, extractor.process_event failures, and enrolment state-load failures vanish silently, so a persistently broken drift/capture path looks healthy. This is the classic 'hides real failures' anti-pattern the review targets.
  - **Fix:** Replace `except Exception: pass` with `except Exception: self._log.warning(...)` (or debug for truly-expected cases), and consider a rate-limited log to avoid spam in the per-window hot path.
- **🟡 MEDIUM** · `testability` · __selftest + __main__ (lines 603-744), effort M_
  - **Problem:** A 140-line integration harness lives in the module and, critically, runs by DEFAULT when the file is executed with no recognized args (line 743 `else: _selftest()`). For a file that is also the PyInstaller entry point (service.py), invoking it without the exact expected argv silently runs the test suite instead of the service, and the harness prints pass/fail to stdout rather than asserting. This is fragile and duplicates the per-module self-test pattern across the codebase.
  - **Fix:** Move _selftest into a pytest module (test_service.py) using real asserts; make the default __main__ branch print usage or run the service, never the tests.
- **⚪ LOW** · `concurrency` · _stop (lines 281-284), effort S_
  - **Problem:** `self._worker.join(timeout=3.0)` return value is ignored. If process_window is stuck (slow ML / blocked engine), the worker never terminates, no warning is logged, and the code proceeds to trust.stop()+save_profile() while the daemon thread may still be touching trust/enrollment — a shutdown-time race and a silently leaked thread.
  - **Fix:** Check `self._worker.is_alive()` after join and log a warning; ensure save_profile isn't racing a still-running worker (join first, or hold the shared lock).
- **⚪ LOW** · `concurrency` · _stats dict updates (lines 341, 351, 363, 438, 444) vs status()/reads, effort S_
  - **Problem:** self.stats counters are mutated from the worker thread (windows_processed, liveness_flags, acoustic_flags) and from session/lock threads (profile_saves, locks) while status() reads them, with no synchronization. `dict[k] += 1` is not atomic across threads; increments can be lost and status() can read a torn snapshot. Low impact (metrics only) but a genuine concurrency defect.
  - **Fix:** Use a lock around stats mutation, or collections of atomic counters; at minimum copy under lock in status().
- **⚪ LOW** · `outdated-pattern` · _imports / type hints (line 51 and throughout), effort S_
  - **Problem:** Despite `from __future__ import annotations` (line 43) enabling PEP 604/585, the module uses Optional[X], Dict[...], Callable[...], and `"queue.Queue"` string hints. `List` is imported (line 51) but never used, and `NeuroLockConfig` (line 57) is imported/aliased but unused. Dead imports and pre-3.10 typing style.
  - **Fix:** Switch to `X | None`, `dict[...]`, `list[...]`; drop the unused List and NeuroLockConfig imports; `queue.Queue` no longer needs to be a string literal under future-annotations.
- **⚪ LOW** · `error-handling` · _SvcDoRun / run_console (lines 507-512, 463-470), effort S_
  - **Problem:** SvcDoRun calls self.runner.start() with no try/except; any exception during pipeline start leaves the service reporting started but WaitForSingleObject blocks forever on a half-initialized runner. run_console only handles KeyboardInterrupt, not SIGTERM, so a `kill` leaves the pipeline un-stopped and the profile unsaved.
  - **Fix:** Wrap start() in SvcDoRun with error reporting (ReportServiceStatus SERVICE_STOPPED + LogErrorMsg on failure); install a signal handler for SIGTERM in run_console to call stop().
- **⚪ LOW** · `redundancy` · _optional-import guard blocks (lines 56-127), effort M_
  - **Problem:** Nine near-identical `try: from X import ...; _HAS_X=True / except Exception: _HAS_X=False` blocks. This pattern is duplicated verbatim here and (per the module role) across every module's self-test/import preamble. Copy-paste maintenance burden and easy to get an inconsistent flag.
  - **Fix:** Factor a small helper (e.g. `mod, ok = optional_import('vault', ['SecureVault',...])`) or a shared capabilities module so the availability flags are computed once.
- **⚪ LOW** · `bug` · _submit_window (lines 298-301), effort S_
  - **Problem:** On a full queue (maxsize=1000) windows are dropped with only a warning. For a continuous-auth product, silently dropping the newest window under load means the defense can be blinded by flooding input faster than inference; there is no metric/counter for drops, so operators can't detect it.
  - **Fix:** Add a `dropped_windows` stat counter and audit/rate-limited warning; consider dropping the oldest (bounded deque) so freshest signal is retained, and surface backpressure in status().

  _Top functions to rewrite: `process_window (defense short-circuit + raw-context wiring)`, `_wire_capture (deliver raw context/acoustic to submit_window)`, `initialize (guard vault unlock, log optional-engine failures)`, `session handlers + _worker_loop (add shared lock for thread safety)`, `_selftest (extract to pytest)`_

  _Cross-module: Tight coupling to unstated contracts of sibling modules: this file assumes FeatureExtractor exposes on_window/process_event, SensorCollector exposes subscribe/start/stop, and that TrustEngine/EnrollmentOrchestrator are thread-safe and that enrollment.add_window internally submits scores to TrustEngine — none verified here, and the enrollment-submits-internally assumption is what makes the defense-bypass bug (finding 1) real. The extractor's on_window callback passes only fw, but process_window/submit_window are built around a (fw, raw) pair, so the acoustic (M10) and context defenses depend on a raw-delivery channel that live capture does not provide (finding 2). The nine optional-import guard blocks and the print-based _selftest harness are the same pattern repeated in every M0x module and should be unified project-wide. audit() fallback being a silent no-op means audit-trail integrity depends on the logger module importing cleanly across all modules._

### `config.py` — Central dataclass configuration for NeuroLock: typed defaults, JSON load/save, env overrides, path derivation, validation, and a process-wide singleton.
*Rewrite priority: **5/10** · quality: good · 12 findings*

- **🟠 HIGH** · `bug` · _validate(), lines 399-402, effort S_
  - **Problem:** When stdat_n_heads == 0, positive() appends an error string but does NOT short-circuit, so execution falls through to `stdat_embed_dim % stdat_n_heads` on line 401, raising an uncaught ZeroDivisionError instead of the intended clean ValueError. An env override NEUROLOCK_MODEL__STDAT_N_HEADS=0 crashes with a confusing traceback rather than the validation message.
  - **Fix:** Guard the modulo (`if self.model.stdat_n_heads > 0 and embed_dim % n_heads != 0:`). More generally ensure no individual check can raise before the aggregated ValueError is thrown.
- **🟠 HIGH** · `error-handling` · _load() lines 426-431; also ensure_dirs 299-302, _apply_env 353-356, effort M_
  - **Problem:** A corrupt/partial config.json is caught by `except Exception: pass` and silently discarded, reverting to built-in defaults. For a security product this is a silent security downgrade: an on-disk file that tightened lock_threshold/warn_threshold becomes unreadable and the system quietly runs weaker defaults with no log or caller signal. The same blanket swallow hides ensure_dirs OSErrors (dirs never created -> later cryptic failures) and _apply_env coercion errors (operator believes an override applied when it did not).
  - **Fix:** Distinguish 'file absent' (fine) from 'present but corrupt' (log WARNING or raise). Log via logging.exception at minimum; consider a strict flag that re-raises. Do not silently swallow makedirs failures the product depends on.
- **🟠 HIGH** · `security` · _save(), lines 308-313, effort M_
  - **Problem:** Config is written with `open(path,'w')` + json.dump: (1) non-atomic -- a crash or concurrent read mid-write leaves a truncated file, which load() then silently discards, causing a security-relevant settings reset; (2) no restrictive permissions -- the file lives in the user state dir and references firebase.credentials_path, database_url, salt_path and audit settings, yet is created world-readable under the default umask on POSIX.
  - **Fix:** Write atomically: json.dump to a temp file in the same dir, flush + os.fsync, then os.replace() onto the target. Create it owner-only (os.open with 0o600, or os.chmod after write).
- **🟡 MEDIUM** · `error-handling` · __merge_dict(), lines 315-323, effort M_
  - **Problem:** Values loaded from JSON are set onto dataclass fields with no type checking or coercion. A hand-edited config with `"lock_threshold": "0.4"` (string) or `"iterations": 1.5` is stored as-is. validate() then evaluates `0.0 <= "0.4" <= 1.0`, raising TypeError (not the intended ValueError) OUTSIDE load()'s try/except, so the process dies with an unhelpful traceback. Wrong-typed values also silently persist for fields validate() does not type-check.
  - **Fix:** Coerce each merged value to the field's current/declared type (reuse a typed helper like _coerce), skipping/logging mismatches, so JSON loading is as robust as the env-override path.
- **🟡 MEDIUM** · `concurrency` · _get_config()/set_config(), lines 447-463, effort L_
  - **Problem:** The lock only guards assignment of _CONFIG; it returns the shared, fully-mutable dataclass graph. Every module (M07 trust loop, M19 config UI, ...) gets the same object and can mutate nested sections (cfg.trust.lock_threshold = ...) concurrently with no synchronization. Direct attribute writes bypass validate() entirely (only set_config revalidates), so an out-of-range value edited by the UI can silently be in force.
  - **Fix:** Make set_config the single mutation entry point and either freeze sections (`@dataclass(frozen=True)`) or return copies from get_config; at minimum document that direct field mutation is unsupported and unvalidated.
- **🟡 MEDIUM** · `api-design` · _get_config(), lines 447-454, effort S_
  - **Problem:** On the first call `path` is honored and cached; every later call ignores its `path` argument and returns the cached instance. A caller doing get_config(path='/a') after some earlier get_config() elsewhere silently gets config from the wrong file with no error.
  - **Fix:** If the requested path differs from the cached load path, reload or raise. Track the load path on the instance, or drop `path` from get_config and require reload_config(path) for explicit changes.
- **🟡 MEDIUM** · `testability` · __selftest(), lines 473-536, effort M_
  - **Problem:** The module ships an ad-hoc print-based self-test under __main__ instead of pytest, and it leaks side effects: it sets/deletes os.environ keys (not restored on early failure) and calls get_config(), populating the process-wide _CONFIG singleton as a side effect of 'testing'. The header notes this harness is duplicated across every M0x module, so it is both non-standard and copy-pasted.
  - **Fix:** Port to tests/test_config.py with pytest, using tmp_path and monkeypatch.setenv for isolation and pytest.raises for the validation cases; remove singleton population from tests and consolidate the repeated per-module harness into shared utilities.
- **⚪ LOW** · `outdated-pattern` · _typing import line 50 and field/annotation types (141, 224, 305, 308, 327, 359), effort S_
  - **Problem:** Despite `from __future__ import annotations`, the code uses pre-PEP585/604 typing: Optional[str], Dict[str, Any], List[str], List[int]. Inconsistent with the '2026-ready' build target and adds unnecessary imports.
  - **Fix:** Use `str | None`, `dict[str, Any]`, `list[str]`, `list[int]` and drop the Optional/Dict/List imports; mechanical with the future import already present.
- **⚪ LOW** · `outdated-pattern` · _path handling: _default_state_dir/default_config_path/derive_paths/save (55-63, 272-313), effort M_
  - **Problem:** All path construction uses os.path string joins + os.makedirs and stores paths as bare strings. pathlib.Path would make derivation, parent-dir creation, and atomic writes cleaner and less error-prone.
  - **Fix:** Adopt pathlib.Path internally (expose str via property if the M01/M03 drop-in contract requires strings). Optional but aligns with the market-ready goal.
- **⚪ LOW** · `error-handling` · __coerce()/_apply_env(), lines 326-356, effort S_
  - **Problem:** int()/float() coercion failures in _apply_env are swallowed silently, so a typo like NEUROLOCK_COLLECTOR__GAZE_FPS=fast yields the default with no warning -- a config that appears applied but isn't. Also _coerce infers list element type from current[0], so an override of an empty-default list field always yields strings.
  - **Fix:** Log a WARNING when an env override fails to coerce (key, value, expected type) instead of passing; carry the declared element type for list fields instead of inferring from current[0].
- **⚪ LOW** · `redundancy` · _derive_paths() vs section defaults (72-105, 217-292), effort M_
  - **Problem:** Derived-path knowledge is split: sections declare empty-string 'derived' fields with comments and derive_paths() re-encodes the same relationships. audit_path lives in three places (paths.audit_path, logging.audit_path, plus the derivation) that must be kept in sync manually and can diverge if one is set via JSON/env but not the other.
  - **Fix:** Centralize derived paths (computed @property on PathsConfig, or one source the sections reference) so audit_path/vault_dir aren't duplicated and can't drift.
- **⚪ LOW** · `docs` · _module docstring vs behavior, lines 23-24 and load(), effort S_
  - **Problem:** The documented load order ('defaults -> JSON -> env -> derive -> validate') and validate()-as-safety-net don't mention that a corrupt JSON file silently skips the JSON stage, so the effective config can differ from the file the operator edited with no indication.
  - **Fix:** Document the corruption-fallback behavior and (per the error-handling finding) log it so the discrepancy is discoverable.

  _Top functions to rewrite: `validate (fix ZeroDivisionError, make each check non-raising)`, `save (atomic write + 0o600 permissions)`, `load / _merge_dict (typed coercion, distinguish corrupt-vs-absent, stop silent fallback)`, `get_config / set_config (path handling + mutation/validation contract)`, `_selftest (port to pytest with env/singleton isolation)`_

  _Cross-module: CollectorConfig/FeaturesConfig/VaultConfig are declared as field-for-field drop-in mirrors of M01/M02/M03 with no shared schema, so any field rename in those modules silently diverges here and _merge_dict/env overrides will drop the now-unknown field with no error. The print-based _selftest harness is explicitly copy-pasted across all M0x modules and should be consolidated into a shared pytest suite. audit_path/vault_dir are mirrored into multiple sections for other modules' convenience and can drift if set independently via JSON/env. The singleton hands the same mutable object to the M07 trust loop and M19 config UI concurrently, so mutation/validation ownership must be coordinated across those modules._

### `consent.py` — M14 append-only consent ledger with GDPR export/erasure and capability enforcement over a SQLite store.
*Rewrite priority: **5/10** · quality: good · 14 findings*

- **🟠 HIGH** · `bug` · _delete_all_data, lines 389-397, effort S_
  - **Problem:** With full_wipe=True the code records the erasure tombstone (line 391) and then immediately calls self._ledger.clear() (line 396), which DELETEs every row including the tombstone just written. The docstring promises the tombstone is 'a permanent record that erasure happened', but full_wipe destroys exactly that proof while summary still reports erasure_recorded_at and ledger_cleared. The append-only/provable-history guarantee is broken in the one path that matters most legally.
  - **Fix:** Do not clear the ledger, or if a fresh DB is truly required, re-insert the tombstone after clear() (or write the tombstone to a separate immutable erasure log). At minimum reorder so the tombstone survives, and reconsider whether full_wipe should exist at all for an append-only compliance ledger.
- **🟠 HIGH** · `error-handling` · __wipe_dir, lines 403-415; delete_all_data audit-log branch 382-387, effort M_
  - **Problem:** The GDPR right-to-erasure path swallows every per-file OSError with `except OSError: pass`. If a biometric file is locked/permission-denied, it is silently skipped, the returned count under-reports, and the caller/user is told erasure succeeded while sensitive data physically remains. A partial erasure that reports success is a real compliance failure.
  - **Fix:** Collect failures into a list, include them in the returned summary (e.g. summary['errors']), log at warning/error level per failure, and have delete_all_data signal overall success/partial-failure. Consider raising or returning a distinct status when any file could not be removed.
- **🟠 HIGH** · `bug` · _is_granted / require, lines 267-282, effort S_
  - **Problem:** require() (and therefore @requires) calls is_granted(scope) with the default strict_version=False. After a policy_version bump, a scope granted under the old version still returns granted, so capabilities keep executing on stale consent even though needs_reconsent() reports True. This defeats the module's own versioning/re-consent mechanism for the enforcement path.
  - **Fix:** Make enforcement version-aware: have require() call is_granted(scope, strict_version=True) (or add an explicit enforce_version flag defaulting True), so a policy bump actually blocks capabilities until re-consent. Document the chosen semantics clearly.
- **🟡 MEDIUM** · `bug` · _ConsentLedger.record, lines 187-188; export_all_data line 343; tombstone line 390, effort S_
  - **Problem:** ts is UTC epoch (time.time()) but iso is computed with time.localtime(), so the two columns describe the same instant in different, unlabelled reference frames; export 'generated_at' and the tombstone timestamp use time.strftime() with no tz either. A legal consent ledger with timezone-naive local timestamps is ambiguous across DST/host-tz changes and cannot be reliably ordered or compared with M04's audit records.
  - **Fix:** Use timezone-aware UTC consistently: datetime.now(timezone.utc).isoformat() (or strftime with '%z' on time.gmtime), store epoch as UTC, and make export/tombstone use the same helper. Add a single _now() helper returning (epoch, iso_utc).
- **🟡 MEDIUM** · `performance` · _ConsentLedger current/history schema, lines 171-203; consent_status 300-310, effort S_
  - **Problem:** No index on scope. current() runs `WHERE scope=? ORDER BY id DESC LIMIT 1`, a full-table scan on an append-only table that grows without bound. consent_status() calls current() for all 8 scopes AND needs_reconsent() re-calls current() for each (16 scans per status call). On a long-lived ledger this degrades linearly.
  - **Fix:** Add `CREATE INDEX IF NOT EXISTS idx_scope_id ON consent_ledger(scope, id)`. In consent_status(), fetch current() once per scope and derive needs_reconsent from that record instead of re-querying (see separate finding). Optionally fetch latest-per-scope in a single grouped query.
- **🟡 MEDIUM** · `redundancy` · _consent_status, lines 300-310, effort S_
  - **Problem:** Inside the loop it calls self._ledger.current(s.value) and then self.needs_reconsent(s), and needs_reconsent internally calls current(s.value) again — doubling DB round-trips per scope for data already in hand.
  - **Fix:** Compute needs_reconsent inline from the already-fetched `cur`: `bool(cur and cur.granted and cur.policy_version != self.policy_version)`. Halves the query count and removes the redundant call.
- **🟡 MEDIUM** · `security` · _export_all_data, lines 340-360, effort M_
  - **Problem:** The export bundle contains the DECRYPTED M04 audit trail and full consent PII, but is written to a plaintext JSON file with default permissions (world/group-readable depending on umask) and non-atomically (a crash mid json.dump leaves a truncated file). Sensitive special-category data is left unprotected on disk.
  - **Fix:** Create the file with restrictive permissions (os.open with 0o600, or os.chmod after creation), write to a temp file and os.replace() for atomicity, and document that the caller is responsible for secure handling/deletion of the export. Consider offering encrypted export given the decrypted audit content.
- **🟡 MEDIUM** · `error-handling` · _delete_all_data, lines 382-401, effort M_
  - **Problem:** Erasure is non-atomic and non-transactional: consent is withdrawn first, then directories wiped, then audit removed, then tombstone written. A failure partway (e.g. audit removal raises something other than OSError, or process killed) leaves an inconsistent state with no rollback and possibly no tombstone. Also os.remove only unlinks files; on GDPR erasure the underlying bytes remain recoverable and empty directories are left behind.
  - **Fix:** Wrap the sequence so the tombstone is guaranteed via try/finally, record partial progress, and document that this is best-effort. If true erasure is a requirement, overwrite file contents before unlink or delegate to a secure-delete routine, and remove now-empty directories.
- **⚪ LOW** · `api-design` · _ComplianceManager (line 236) and ConsentLedger (line 165), effort S_
  - **Problem:** Both classes expose close() but implement no context-manager protocol, so the SQLite connection leaks if an exception occurs between construction and an explicit close() (the self-test itself relies on manual mgr.close()).
  - **Fix:** Add __enter__/__exit__ to both classes (ledger closes the connection; manager delegates) so callers can use `with ComplianceManager(...) as mgr:` and guarantee cleanup.
- **⚪ LOW** · `error-handling` · _ConsentLedger.close, lines 226-230, effort S_
  - **Problem:** `except Exception: pass` blindly swallows any error closing the SQLite connection, hiding genuine problems (e.g. corruption, pending transaction) with no logging.
  - **Fix:** Narrow to sqlite3.Error and log at debug/warning rather than silently passing.
- **⚪ LOW** · `concurrency` · _ComplianceManager.policy_version, lines 252, 256, 506, effort M_
  - **Problem:** policy_version is a plain mutable public attribute read on the record() path and reassigned at runtime (the self-test does `mgr.policy_version = '2.0'`). Under multithreaded use (the ledger is explicitly built for check_same_thread=False) a concurrent grant could observe a torn/stale version relative to needs_reconsent checks.
  - **Fix:** Guard version reads/writes with the ledger lock or make version changes go through a method that snapshots consistently; at minimum document that policy_version must only be changed while quiescent.
- **⚪ LOW** · `outdated-pattern` · _imports and annotations, line 47 (Optional/List/Dict/Any/Callable), effort S_
  - **Problem:** Despite `from __future__ import annotations`, the module uses pre-PEP585/604 typing (Optional[str], List[ConsentRecord], Dict[str, Any]) throughout, and the requires() decorator returns a bare Callable with no ParamSpec, losing the wrapped signature.
  - **Fix:** Switch to built-in generics and unions (str | None, list[ConsentRecord], dict[str, Any]) and type the decorator with typing.ParamSpec/TypeVar so wrapped functions keep their signatures.
- **⚪ LOW** · `testability` · __selftest, lines 424-537 (esp. 445-447, 516), effort M_
  - **Problem:** The module-level self-test is a hand-rolled pass/fail harness rather than pytest, and it leaks file handles: `open(...,'wb').write(os.urandom(...))` (445-447) and `json.load(open(out))` (516) never close their files, which on Windows can also block the subsequent TemporaryDirectory cleanup.
  - **Fix:** Port to pytest (assert-based, fixtures for the temp dirs) or at least use `with open(...)` / pathlib write_bytes/read_text everywhere. Consolidate with the project-wide test harness noted in cross-module notes.
- **⚪ LOW** · `redundancy` · __manifest (313-328) and _wipe_dir (403-415), effort S_
  - **Problem:** Both methods independently walk the same three directories (vault/model/spool) with near-identical os.walk loops; export and erasure duplicate the traversal logic and the directory-tuple list is repeated in delete_all_data (376-378) and export_all_data (348-351).
  - **Fix:** Extract a single helper that yields (path, size) for a directory tree, and a single source-of-truth mapping of label->directory used by both manifest and wipe paths.

  _Top functions to rewrite: `delete_all_data`, `ComplianceManager._wipe_dir`, `ConsentLedger.record`, `ComplianceManager.consent_status`, `ComplianceManager.is_granted/require`_

  _Cross-module: Enforcement gate (require/@requires) is what other modules (GhostTrace webcam, M04 audit) depend on, so the strict_version=False default silently lets capabilities keep running on stale consent after a policy bump — verify callers actually pass strict_version. The per-module _selftest harness with its own check()/pass-fail counter is duplicated across modules and should be consolidated into a shared pytest conftest. The optional-import try/except blocks for config/logger and the read_audit_log feature flag are boilerplate repeated in every module. Timestamp representation (naive local ISO vs UTC epoch) must be made consistent with M04's audit log format, since export_all_data stitches both trails together._

### `feature_extractor.py` — M02: windows the M01 SensorEvent stream into fixed 106-dim behavioral feature vectors plus a per-user z-score normalizer.
*Rewrite priority: **5/10** · quality: good · 12 findings*

- **🟠 HIGH** · `concurrency` · _FeatureExtractor.process_event / connect (lines 560-575), effort M_
  - **Problem:** connect() subscribes process_event directly to a live SensorCollector. M01 drives its five sensor layers from separate threads, so process_event can be invoked concurrently. The method does a compound read-modify-write on shared state (`if not self._window: self._window_start=...`, `self._window.append`, `self._ks_count += 1`, then `_maybe_close` which mutates `_window`, `_ks_count`, `_window_start` and appends to `self.windows`). None of this is guarded by a lock. Concurrent keystroke+mouse threads will race: lost `_ks_count` increments (non-atomic +=), interleaved window resets, and `_close_window` running twice on overlapping event sets. Windows silently drift in size/content.
  - **Fix:** Add a threading.Lock and wrap the whole process_event body (and flush) in `with self._lock:`. Alternatively document that connect() requires the collector to dispatch on a single thread, and have it push to a thread-safe queue drained by one consumer.
- **🟠 HIGH** · `bug` · __extract_keystroke, digraph features (lines 310, 293, 683), effort M_
  - **Problem:** `digraph_mean`/`digraph_std` are computed as `_mean(flight)`/`_std(flight)` — literally the flight array again. The actual per-event `digraph` payload (collected at line 684 as `[None, tok]`, read via e.data) is never used. Two of the 106 feature dims are therefore perfectly collinear with flight_mean/flight_std, contributing zero information and mildly distorting z-scoring / any model that assumes non-degenerate columns. This is a copy-paste feature bug, not intentional aggregation.
  - **Fix:** Either compute genuine digraph (bigram) timing from the digraph payload, or delete the two redundant slots and adjust the schema/FEATURE_DIM. If kept as a placeholder, document explicitly that they intentionally mirror flight so downstream doesn't treat them as independent.
- **🟡 MEDIUM** · `error-handling` · _FeatureExtractor._maybe_close (lines 585-594), effort S_
  - **Problem:** window_mode is a free-form str with no validation. A typo (e.g. "hybird") matches none of the ('keystroke','hybrid')/('time','hybrid') branches, so `close` stays False forever and no window ever closes. `self._window` (the in-progress deque, unlike self.windows) has no maxlen and grows without bound — a silent unbounded-memory condition in a long-running auth process.
  - **Fix:** Validate window_mode in FeatureConfig.__post_init__ (raise on unknown), or use an Enum. Optionally cap the in-progress deque and force-close on overflow.
- **🟡 MEDIUM** · `api-design` · _FeatureWindow.feature_names default (line 485), effort S_
  - **Problem:** `field(default_factory=lambda: FEATURE_NAMES)` hands every FeatureWindow a reference to the same module-global list, not a copy. Any consumer that mutates fw.feature_names (sort, append, rename) corrupts the global schema and all other windows. It also wastes nothing but invites action-at-a-distance bugs.
  - **Fix:** Store the schema as a module-level tuple (immutable) and reference it, or use `default_factory=lambda: tuple(FEATURE_NAMES)`. `as_named` should not depend on a per-instance mutable copy.
- **🟡 MEDIUM** · `error-handling` · _FeatureExtractor._close_window on_window callback (lines 616-620), effort S_
  - **Problem:** Consumer exceptions from on_window are caught and logged only at DEBUG level (`self._log.debug(...)`). Since get_logger defaults to INFO, a persistently failing downstream consumer (M04/M06/M07) is completely invisible in normal operation — features silently stop reaching the model while extraction appears healthy.
  - **Fix:** Log at WARNING/ERROR with the traceback (logger.exception), and consider a failure counter that escalates. Swallowing to protect the extractor is fine; hiding it at DEBUG is not.
- **⚪ LOW** · `bug` · __synthetic_events flight assignment (line 683), effort S_
  - **Problem:** `"flight_ms": round(flight, 2) if flight else None` treats a legitimately-zero flight time as None (falsy), dropping it from the flight array. Same falsy trap could bite if this idiom is copied to real ingestion. Test-only today, but it makes the synthetic self-test subtly misrepresent the data distribution.
  - **Fix:** Use `if flight is not None else None`.
- **⚪ LOW** · `performance` · __extract_keystroke line 295; _extract_cognitive lines 419,421, effort S_
  - **Problem:** `counts = {t: tokens.count(t) for t in set(tokens)}` and `methods.count(name)` / `cats.count(c)` are O(n^2) — each .count rescans the list once per distinct value. Windows are ~50 events so impact is small now, but this runs on every window in the hot inference path and scales poorly if window_size grows.
  - **Fix:** Use collections.Counter once (`counts = Counter(tokens)`), then index it O(1).
- **⚪ LOW** · `outdated-pattern` · _imports and signatures throughout (line 68, Optional/List/Dict/Tuple usage), effort S_
  - **Problem:** With `from __future__ import annotations` already present, the code still uses typing.Optional/List/Dict/Tuple/Any everywhere instead of PEP 585/604 built-in generics (list, dict, tuple, X | None). Inconsistent with a market-ready 3.10+ target.
  - **Fix:** Migrate annotations to builtin generics and `| None`; drop the typing imports that become unused. Purely mechanical.
- **⚪ LOW** · `testability` · __demo_synthetic / __main__ self-test (lines 737-826), effort M_
  - **Problem:** The correctness guarantees (fixed FEATURE_DIM, no length drift, normalizer round-trip) are asserted inside a print-heavy _demo_synthetic run behind `if __name__=='__main__'`. There's no pytest surface, so CI cannot catch schema drift or a regression in _assemble/_build_window without running the demo and eyeballing output. The `assert` at line 771 also disappears under `python -O`.
  - **Fix:** Extract the invariants into pytest tests (test_feature_dim, test_no_length_drift, test_normalizer_roundtrip, test_absent_layer_zeros) sharing _synthetic_events; keep the demo as a thin CLI wrapper.
- **⚪ LOW** · `redundancy` · _optional-import blocks (lines 73-121) and get_logger (124-131), effort M_
  - **Problem:** The try/except optional-import scaffolding for numpy/librosa/scipy, the M01-schema fallback, and get_logger are near-certainly duplicated verbatim across M01-M10 modules. Divergence between copies (e.g. one module's fallback SensorEvent drifting from another's) is a real cross-module hazard.
  - **Fix:** Factor the optional-import flags, the get_logger factory, and the standalone SensorEvent/SensorLayer fallback into a shared _common/_compat module imported by every module.
- **⚪ LOW** · `bug` · __extract_mouse linearity (lines 338-340), effort S_
  - **Problem:** When moves exist but none carry turn_angle_deg, `turn` is empty so curv_mean=0 and `linearity = 1/(1+0) = 1.0`, the max 'straight/bot-like' value — i.e. missing curvature data is indistinguishable from perfectly linear (bot) motion, which could bias the trust engine toward flagging legitimate users whose driver simply omits turn angles.
  - **Fix:** Guard on turn.size: emit a neutral value (e.g. 0.0) or set a separate curv_present flag when no turn data exists, rather than defaulting to the bot-like extreme.
- **⚪ LOW** · `error-handling` · _compute_mfcc_features (lines 214-218), effort S_
  - **Problem:** `except Exception: return None` swallows every librosa failure (bad sr, malformed audio, version mismatch) indistinguishably from 'librosa unavailable'. Callers in M01/M10 get None with no signal about why, making field debugging of the acoustic path hard.
  - **Fix:** Log the exception (logger.debug/warning with the error) before returning None, so failures are diagnosable while still failing soft.

  _Top functions to rewrite: `FeatureExtractor.process_event / _maybe_close / _close_window (thread-safety + window_mode validation)`, `_extract_keystroke (fix digraph duplication, Counter)`, `FeatureWindow (immutable schema reference)`_

  _Cross-module: Tightly coupled to M01's SensorEvent schema by stringly-typed e.type / e.data keys ('keystroke','mouse_move','turn_angle_deg','db_fs','category_presence', etc.) and to M01's token vocabulary — prop('alpha'/'digit'/...) and _ERASE_TOKENS silently yield all-zero features if M01 emits keycodes instead of categories; there is no schema contract test spanning M01->M02. The optional-import blocks, get_logger, and the fallback SensorEvent/SensorLayer are almost certainly copy-pasted across M01-M10 and should be one shared compat module (divergence risk). FEATURE_DIM/FEATURE_NAMES/FEATURE_GROUPS are the public contract consumed by M04/M06/M07 and the normalizer dict is stored by M03's vault, so any schema edit (e.g. dropping the redundant digraph slots) is a coordinated multi-module change._

### `ghosttrace.py` — M13 consent-gated anti-theft agent: owner-public-key-encrypted geolocation/webcam uploads with a DORMANT/STOLEN state machine and watchdog.
*Rewrite priority: **5/10** · quality: good · 14 findings*

- **🟠 HIGH** · `security` · _GhostTraceAgent._capture_and_upload (lines 437-446), __init__ (375-377), effort S_
  - **Problem:** When no OwnerKeyEncryptor is provisioned, the agent only logs a warning at construction and then, in the hot path, sets blob = payload (raw JSON with GPS lat/lon, hostname, and base64 webcam JPEG) and uploads/spools it in PLAINTEXT. The module's entire security premise is that a thief cannot read what the device produces; a misconfigured/absent key silently defeats that and writes readable location+camera data to disk and to M15.
  - **Fix:** Make encryption mandatory in STOLEN mode: if self._encryptor is None, refuse to capture/upload (raise or skip and log an error) rather than emitting plaintext. Fail closed, not open.
- **🟠 HIGH** · `security` · _GeoLocator._post (lines 254-259), effort S_
  - **Problem:** The provider API key is concatenated into the request URL as a query parameter (f"?key={self._api_key}"). Secrets in URLs leak into proxy logs, server access logs, and browser/agent history, and violate the project's own 'never put secrets in query strings' posture. Naive string concat also corrupts any provider URL that already contains a '?'/query, and there is no scheme allow-listing (urllib will happily open file:// or other schemes from config).
  - **Fix:** Pass the key in an Authorization header (or provider-specified header) instead of the URL; build the URL with urllib.parse to preserve existing query params; validate the URL scheme is http(s) before opening.
- **🟡 MEDIUM** · `concurrency` · _GhostTraceAgent.stop (503-511) vs _watchdog_check/_start_tracking_thread (485-494, 461-466), effort M_
  - **Problem:** Thread lifecycle is unsynchronized. The watchdog can read self._running as True, then stop() sets _running=False, sets _tracking_stop, and joins the (old) tracking thread; the watchdog then proceeds to _start_tracking_thread(), spawning a NEW tracking thread whose stop Event nobody ever sets. Result: a leaked daemon tracking thread that keeps pinging/uploading after stop(). flag_stolen/clear_stolen/_poll_status also mutate _state from multiple threads with no lock.
  - **Fix:** Guard start/stop/watchdog-restart and state transitions with a threading.Lock; in _watchdog_check re-check self._running while holding the lock before restarting; have stop() take the lock so a restart cannot interleave.
- **🟡 MEDIUM** · `error-handling` · _WifiScanner._scan_windows/_scan_linux/_scan_macos (171, 187, 205), effort S_
  - **Problem:** subprocess.check_output is called with no timeout. netsh/nmcli/airport can hang (driver stalls, no adapter). Because scan() runs inside GeoLocator.locate() on the tracking thread, a hung scanner blocks the entire tracking/ping loop indefinitely and also makes stop()'s 3s join time out, leaving the thread running.
  - **Fix:** Pass timeout= (e.g. 5s) to every check_output and catch subprocess.TimeoutExpired, returning [] so geolocation falls back to IP-based location.
- **🟡 MEDIUM** · `bug` · _GhostTraceAgent._poll_status (405-414), effort S_
  - **Problem:** self._status_provider() is invoked twice per poll (once in the if, once in the elif). If the provider is a network/cloud call this doubles the work, and worse, a value change between the two calls yields inconsistent branching (e.g. returns True then False -> neither branch taken, or a transient flip). The transition logic should observe a single snapshot.
  - **Fix:** Call flag = self._status_provider() once, then branch on flag; this also halves the remote calls in the hot loop.
- **🟡 MEDIUM** · `testability` · __selftest (536-657) and __main__ (660-661), effort M_
  - **Problem:** Verification is a bespoke print-based harness run under __main__ with real time.sleep(0.2) and a thread/watchdog race, making it slow, flaky (timing-dependent assertions like uploader.pending() length after sleep), and uncollectable by CI. This pattern is duplicated per-module across the project.
  - **Fix:** Port to pytest functions with assert; replace time.sleep with deterministic waits (poll on an Event/condition or inject time_fn and drive the loop manually). Factor the shared self-test scaffolding out of every module.
- **⚪ LOW** · `error-handling` · _WebcamCapture.capture (288-289) and WifiScanner.scan (165-167), effort S_
  - **Problem:** Both swallow all exceptions with a bare except returning None/[] and no logging. A genuinely broken camera or scanner (permission denied, driver error) is indistinguishable from 'nothing found', hiding real failures during an active theft when the data matters most.
  - **Fix:** Log the exception at warning/debug (self._log or module logger) before returning the fallback; narrow the except where practical.
- **⚪ LOW** · `concurrency` · _GhostTraceAgent (whole class), stats dict (372-373), effort M_
  - **Problem:** self.stats and self._state are read/written from the tracking thread, watchdog thread, and caller threads with no synchronization. status() does a non-atomic {**self.stats} read that can race with in-place increments. Not corrupting in CPython due to the GIL for simple += on distinct keys, but it is fragile and unsound as a documented API.
  - **Fix:** Protect stats mutation/read and state transitions with the same lock introduced for lifecycle; or use atomic counters.
- **⚪ LOW** · `outdated-pattern` · _imports and all annotations (line 59 and throughout), effort S_
  - **Problem:** Uses pre-PEP585/604 typing: Optional[X], List[...], Dict[...], despite from __future__ import annotations already being present, which makes X | None / list / dict safe on the targeted Pythons.
  - **Fix:** Replace Optional[X] with X | None and List/Dict/Any-generics with builtin list/dict; drop the typing imports that become unused.
- **⚪ LOW** · `redundancy` · __selftest (line 584), effort S_
  - **Problem:** from dataclasses import replace is imported inside the self-test but never used (the config is built directly via _FallbackGhostConfig(...)). Dead import.
  - **Fix:** Remove the unused import.
- **⚪ LOW** · `api-design` · _OwnerKeyEncryptor.encrypt/decrypt (112-145), effort S_
  - **Problem:** The wire format has no version/algorithm tag. If crypto parameters ever change (key size, AEAD, OAEP hash), old and new blobs are indistinguishable, and decrypt has no way to reject/route by version. Also generate_owner_keypair defaults to RSA-2048, adequate but modest for a 'market-ready' long-lived owner key.
  - **Fix:** Prepend a 1-byte format/version marker to the blob and check it in decrypt; consider defaulting keypair generation to 3072 bits.
- **⚪ LOW** · `error-handling` · _LocalSpoolUploader.upload (310-315), effort S_
  - **Problem:** Spooled encrypted records are written with a plain open()+write() and no flush/fsync or atomic rename. A crash or power loss mid-write (plausible during a theft) can leave a truncated .gtb file that M15 will later try to decrypt/upload. pending() also relies on lexical filename sort for ordering, which is only coincidentally chronological.
  - **Fix:** Write to a temp file then os.replace() into place, and optionally fsync; consider embedding a sortable sequence/timestamp explicitly rather than depending on filename string order.
- **⚪ LOW** · `bug` · _GhostTraceAgent._capture_and_upload (438) and start-time guard, effort S_
  - **Problem:** If start() is called while enabled but _capture_and_upload runs before _cfg attributes exist, float(self._cfg.stolen_ping_interval_s) in _tracking_loop (474/476) accesses attributes directly on a config object that may lack them (real injected config vs _FallbackGhostConfig). Unlike watchdog_heartbeat_s (getattr with default), these two use hard attribute access and will raise AttributeError inside the tracking thread, killing it (then watchdog thrash-restarts it every heartbeat).
  - **Fix:** Use getattr with sane defaults for stolen_ping_interval_s/normal_ping_interval_s as is done for watchdog_heartbeat_s, or validate config completeness at construction.
- **⚪ LOW** · `performance` · _GeoLocator.locate (236-237), effort S_
  - **Problem:** Builds the wifiAccessPoints payload with a Python list comprehension over scan results each ping; minor, but combined with per-ping json.dumps and base64 of webcam frames in _capture_and_upload it allocates repeatedly in the hot loop. Not a correctness issue.
  - **Fix:** Acceptable at current ping rates; only worth addressing if ping interval drops or AP counts grow. Note for completeness.

  _Top functions to rewrite: `GhostTraceAgent._capture_and_upload (fail-closed on missing encryptor)`, `GhostTraceAgent.stop / _watchdog_check / _start_tracking_thread (locked lifecycle)`, `GeoLocator._post (header auth, URL/scheme handling)`, `GhostTraceAgent._poll_status (single status snapshot)`, `WifiScanner._scan_* (subprocess timeouts + logging)`, `_selftest (port to pytest, deterministic timing)`_

  _Cross-module: Depends on M14 (consent), M15 (Firebase spool drain), M12 (Windows service) and optional siblings config.get_config and logger.get_logger/audit via try/except fallback shims. The per-module _selftest print harness and the duplicated optional-import try/except blocks (crypto, cv2, config, logger) are patterns almost certainly copy-pasted across every NeuroLock module; consolidate the self-test scaffolding into a shared test package and the optional-import handling into a small compat/util module. The owner-key wire format (2-byte length prefix, no version tag) and the AAD constant _GT_AAD must stay in lockstep with the owner-side decryptor on the phone (M14/companion app); document the format as a shared contract so the two sides cannot drift._

### `integration.py` — M19 top-level assembly: wires config, TPM vault, audit logging, consent, cloud bridge, GhostTrace and the runtime pipeline into one start/stop/status application.
*Rewrite priority: **5/10** · quality: good · 14 findings*

- **🟠 HIGH** · `error-handling` · _build() classmethod, vault.unlock() at ~line 218 through return at ~line 303, effort M_
  - **Problem:** vault.unlock() opens/unseals the vault early, then ~80 lines of subsystem construction follow (TPM, consent DB open, Firebase backend, runner). If ANY of those raises, the exception propagates out of build() and the app object is never returned, so the caller can never call stop() to lock/close the vault, the consent SQLite handle, or the firebase queue DB. The unlocked master key and open file handles leak for the process lifetime. This is a real resource/secret leak on the error path.
  - **Fix:** Wrap the body of build() after vault.unlock() in try/except that, on failure, best-effort locks/closes the vault and any partially-constructed subsystem (consent, firebase) before re-raising. Alternatively build subsystems first and unlock the vault last, or make build() a context manager.
- **🟠 HIGH** · `security` · _module-level import guards, lines 81-110 (tpm_attestation block 81-85) and downgrade at 213-215, effort M_
  - **Problem:** Every optional-subsystem import is guarded with `except Exception: _HAS_X = False`. A genuine bug INSIDE tpm_attestation (SyntaxError, AttributeError, a failed transitive import) is indistinguishable from 'module absent' and silently sets _HAS_TPM_MOD=False. The vault key then silently downgrades to device-fingerprint-only (line 214), removing TPM binding — a silent security regression that only logs a warning. Same pattern can silently disable command verification and consent.
  - **Fix:** Catch only ImportError/ModuleNotFoundError in the guards so real defects surface. Additionally, treat a missing TPM module in a `production` profile as fatal (raise) rather than downgrading the key derivation silently; only allow the device-only fallback for explicitly test/dev profiles.
- **🟠 HIGH** · `security` · _build(), encryptor/verifier construction lines 238-240 and FirebaseBridge wiring 266-269, effort M_
  - **Problem:** When no owner public key is present yet (owner_pub is None — e.g. not first_run, or _HAS_GHOST False on first run so no keypair is minted), `verifier` is None and FirebaseBridge is constructed with command_verifier=None. Whether inbound cloud commands (including the irreversible WIPE handler registered at line 300) are then executed WITHOUT signature verification depends entirely on how FirebaseBridge treats a None verifier. If it fails open, an unpaired/attacker-injected command could trigger WIPE. The code only emits a warning (241-243) and proceeds to register the destructive handlers regardless.
  - **Fix:** Do not register destructive command handlers (WIPE/FLAG_STOLEN/RECOVER) when verifier is None, or have build() refuse to start the cloud bridge until a verifier exists. Confirm FirebaseBridge fails CLOSED on a None verifier; assert it explicitly here.
- **🟡 MEDIUM** · `bug` · _status(), line 377, effort S_
  - **Problem:** `"vault_unlocked": self.vault is not None` reports object existence, not lock state. After stop() locks/closes the vault (lines 360-368) the vault attribute is still set, so status() will keep reporting vault_unlocked=True even though the vault is locked/closed. Callers relying on this for health/telemetry get a wrong answer.
  - **Fix:** Query real state, e.g. `getattr(self.vault, 'is_unlocked', None)` or track an internal flag toggled in stop(); fall back to False when the vault is None or locked.
- **🟡 MEDIUM** · `error-handling` · _start(), lines 335-346, effort M_
  - **Problem:** start() calls runner.start(), ghosttrace.start(), firebase.start() with no try/except and no rollback. If ghosttrace.start() throws after runner.start() succeeded, the runner is left running, _started stays False, and there is no cleanup — a partially-started system with a misleading state flag. Symmetric with stop() which does guard each call.
  - **Fix:** Guard each subsystem start; on failure, stop the already-started subsystems (reuse stop()'s logic) before re-raising, and only set _started=True once all succeed. Consider a started-components list for precise rollback.
- **🟡 MEDIUM** · `security` · ___init__ storing first_run_private_key (line 160) and build() (line 233), effort M_
  - **Problem:** The owner private key is minted in-process and held as `self.first_run_private_key` (a Python bytes/immutable object). The docstring says 'Callers must clear it after provisioning', but nothing in this module ever zeroes or drops it, and bytes are immutable so a caller cannot actually scrub the memory. The most sensitive secret in the system lingers on the heap indefinitely.
  - **Fix:** Store it in a mutable bytearray so it can be zeroed, expose a `consume_first_run_private_key()` that returns and then clears the reference (and zeroes the bytearray), and null the attribute after provisioning. Document that GC does not guarantee scrubbing.
- **🟡 MEDIUM** · `error-handling` · __on_wipe(), lines 318-328, effort S_
  - **Problem:** If self.consent is None, the destructive WIPE command does nothing to erase data yet still audits 'cmd_wipe' (line 328) and leaves last_wipe_result as None, indistinguishable from a wipe that ran with empty results. Also the clear_stolen() call is wrapped in `except Exception: pass` (323-324), silently swallowing failures of the anti-theft state reset during a security-critical operation.
  - **Fix:** When consent is None, log/audit an explicit 'wipe_unavailable' outcome rather than a plain cmd_wipe. Record the clear_stolen exception (log it) instead of pass. Include a success/failure field in last_wipe_result.
- **⚪ LOW** · `outdated-pattern` · _imports/typing throughout: line 45 and all Optional/Dict/List annotations, effort S_
  - **Problem:** `from __future__ import annotations` is present but the code still imports and uses Optional[...], Dict[...], List[...] (lines 45, 145-146, 161, 170-171, 373-374, 394). With PEP 585/604 available these should be dict/list and `X | None`, and the typing import largely dropped.
  - **Fix:** Replace with builtin generics and `|` unions (e.g. `Optional[bytes]` -> `bytes | None`, `Dict[str, Any]` -> `dict[str, Any]`), keeping only Any/Callable from typing.
- **⚪ LOW** · `redundancy` · __try() helper, lines 48-55, effort S_
  - **Problem:** The `_try(import_fn, label)` helper is defined but never called anywhere in the file; the actual optional imports all use inline try/except blocks (58-110). Dead code that also duplicates the guarded-import intent inconsistently.
  - **Fix:** Either route all optional imports through `_try` for a single consistent pattern (and narrow its except to ImportError) or delete it.
- **⚪ LOW** · `testability` · __self_test() and __main__, lines 405-554, effort L_
  - **Problem:** A ~150-line hand-rolled test harness with a local check()/nonlocal counter lives in the module and is the only test surface. It is not collectable by pytest, mixes fixtures (tempdir), assertions, and printing, and reaches into privates (app.vault._provider, app.firebase._backend, app.ghosttrace._webcam_consent) making it brittle. This is duplicated as a per-module pattern across the codebase.
  - **Fix:** Port to a pytest module with fixtures for the headless app and tmp_path; assert on public accessors instead of private attributes (add read-only properties where needed). Keep a thin __main__ that shells to pytest if a CLI entry is desired.
- **⚪ LOW** · `bug` · _build(), directory creation line 200-201 vs consent_db/queue_path/tpm paths 195-199, effort S_
  - **Problem:** os.makedirs is called only for vault_dir, spool_dir, model_dir and the audit dir. consent_db, queue_path, tpm_state and tpm_blob are placed directly under state_dir (or config-derived dirs) whose existence is only guaranteed if config.ensure_dirs() exists and created them. When config is a bare object without ensure_dirs (the getattr fallbacks at 187-197 handle a config lacking .paths), opening the consent SQLite / firebase queue can fail with 'no such directory'.
  - **Fix:** Ensure the parent directory of consent_db, queue_path, tpm_state and tpm_blob exists (add os.path.dirname of each to the makedirs loop), or centralize path creation.
- **⚪ LOW** · `api-design` · _build(), device_id passing lines 262-269, effort S_
  - **Problem:** device_id handling is inconsistent: FirebaseBackend gets `device_id or ""` (real) or `device_id or "test-device"` (in-memory), while FirebaseBridge is passed the raw `device_id` (possibly None). The bridge and backend can thus disagree on the device identity, and a None device_id in production silently becomes empty string.
  - **Fix:** Resolve device_id once at the top of build() (from config/param with a clear default or a hard error in production) and pass the single resolved value to both backend and bridge.
- **⚪ LOW** · `outdated-pattern` · _path handling throughout build(), lines 187-199, effort S_
  - **Problem:** Manual os.path.join/os.path.dirname string plumbing for all runtime paths; mixing config-derived attributes and ad-hoc joins is error-prone and hard to read.
  - **Fix:** Use pathlib.Path for state_dir and derive children via the `/` operator; pass str() only at the subsystem boundary if required.
- **⚪ LOW** · `concurrency` · _start()/stop() and _started flag, lines 335-369, effort S_
  - **Problem:** _started is a plain bool checked-then-set with no lock. If start()/stop() can be called from the cloud command thread and the main thread concurrently (the bridge runs a background sync loop that invokes handlers), the guard at line 336 is racy and subsystems could be double-started or stopped mid-start.
  - **Fix:** Guard lifecycle transitions with a threading.Lock (or document single-threaded lifecycle ownership explicitly).

  _Top functions to rewrite: `build (add error-path vault/subsystem cleanup, narrow import guards, resolve device_id/paths once, gate destructive handlers on verifier presence)`, `start (add per-subsystem guarding and rollback so _started reflects reality)`, `status (report true vault lock state, not object existence)`, `_on_wipe (handle consent-None, stop swallowing clear_stolen errors, richer result)`, `_self_test (port to pytest, drop private-attribute reach-ins)`_

  _Cross-module: The `except Exception: _HAS_* = False` optional-import pattern (and the unused _try helper) is a project-wide idiom that masks real import-time bugs and, uniquely here, silently downgrades vault-key derivation from device+TPM to device-only — an integration-level security regression that other modules cannot see. This module depends on undocumented contracts it does not verify: FirebaseBridge's behavior when command_verifier is None (fail-open vs fail-closed) is security-critical for the WIPE path; vault's lock/close/`__exit__` surface is probed defensively (stop(), lines 360-368) implying inconsistent APIs across vault versions; and it reaches into privates of vault/firebase/ghosttrace in the self-test, indicating missing public status/introspection accessors on those modules. The per-module hand-rolled _self_test harness is duplicated across the codebase and should be consolidated into a shared pytest suite._

### `ml_baseline.py` — M05 IsolationForest + One-Class SVM baseline anomaly detector with calibrated [0,1] normality scoring, joblib persistence, and EER utility.
*Rewrite priority: **5/10** · quality: good · 13 findings*

- **🟠 HIGH** · `security` · _from_bytes / _restore / load (lines 296-321, 327-330), effort M_
  - **Problem:** Model artifacts are deserialized with joblib.load, which uses Python pickle. from_bytes() and load() accept arbitrary bytes or a filesystem path with no integrity check, so a tampered or attacker-supplied artifact executes arbitrary code on unpickling. This is the trust boundary for the whole auth model; the vault path is encrypted/authenticated but plain load()/from_bytes() are not, and nothing enforces that models arrive only via the vault.
  - **Fix:** Enforce that untrusted artifacts are never unpickled: gate load()/from_bytes() behind an HMAC/signature verified before joblib.load, or restrict deserialization to the M03 vault which already provides AEAD. At minimum add a security note and validate bundle version + a MAC before unpickling.
- **🟠 HIGH** · `performance` · _score / score_batch / score_values (lines 256-277), effort M_
  - **Problem:** score() calls decision_function on a single 1xd row, and score_batch/score_values invoke score() once per item, making 2N separate sklearn decision_function calls for N windows instead of two vectorized calls over an NxD matrix. This is the hot path used by M18 evaluation and the M07 fallback, so it is the main throughput bottleneck.
  - **Fix:** Add a vectorized internal path: vstack all vectors once, call each pipeline's decision_function on the full matrix once, vectorize the sigmoid/fusion over the arrays, then build BaselineScore objects from the columns. Keep score() as the single-item wrapper.
- **🟡 MEDIUM** · `concurrency` · _fit vs score (lines 226-247, 256-264), effort M_
  - **Problem:** fit() reassigns self._if_pipe/_oc_pipe/_if_scale/_oc_scale/_fitted with no lock while score() reads them. The M07 trust engine can score concurrently while enrollment re-fits or a model is hot-swapped, so a reader can observe a half-updated engine (new pipe with stale scale, or _fitted True before pipes are set on restore) producing wrong or crashing scores.
  - **Fix:** Document the engine as single-writer requiring external synchronization, or build the new pipelines/scales into locals and swap them under a threading.Lock (or publish a new immutable instance) so readers always see a consistent snapshot.
- **🟡 MEDIUM** · `performance` · _compute_eer (lines 342-363), effort M_
  - **Problem:** EER is computed with a Python loop over 1001 thresholds, each doing two np.mean reductions over the score arrays (O(steps * n)) and allocating a new dict every iteration. For large genuine/impostor sets this is needlessly slow.
  - **Fix:** Vectorize: sort scores once and derive FAR/FRR across thresholds via searchsorted/cumulative counts, or broadcast (scores[:,None] >= thresholds[None,:]).mean(0), then argmin |FAR-FRR|. Reduces to O((n+steps) log n).
- **🟡 MEDIUM** · `redundancy` · _score_values (lines 275-277), effort S_
  - **Problem:** score_values() calls score_batch(), which constructs a full BaselineScore dataclass for every item and then discards everything except .normality. In the M18 evaluation path this allocates thousands of throwaway objects.
  - **Fix:** Compute normality directly from the vectorized decision_function output without building BaselineScore instances (share the vectorized core with score_batch, returning only the fused array).
- **🟡 MEDIUM** · `error-handling` · _fit min_windows lookup (lines 217-221); __init__ config load (lines 162-166), effort S_
  - **Problem:** Multiple bare except Exception blocks silently swallow config-access failures (min_windows_for_training read, get_config().model). A genuine misconfiguration or attribute error is hidden and training silently proceeds with the hardcoded fallback (50 / 0.05) with no log line, making bad-config bugs invisible.
  - **Fix:** Catch narrowly (AttributeError/KeyError) and log at debug/warning when falling back, so a real config failure is observable rather than indistinguishable from 'config module absent'.
- **🟡 MEDIUM** · `error-handling` · __restore (lines 296-308), effort S_
  - **Problem:** _restore reads the bundle but never checks bundle['version'] against _ARTIFACT_VERSION, and load never validates the pickled sklearn version against the running one (metadata records it at save time but does not enforce it). A model pickled under a different sklearn or older schema loads silently and can score wrongly or raise deep inside sklearn.
  - **Fix:** On restore, compare bundle['version'] to _ARTIFACT_VERSION and raise a clear error on mismatch; store and check the sklearn version, warning loudly on divergence; handle missing required keys explicitly.
- **🟡 MEDIUM** · `testability` · __selftest / __main__ (lines 384-463), effort M_
  - **Problem:** Correctness checks (separation, EER<25%, save/load determinism, dimension guard, vault round-trip) live in a print-based module-level _selftest run only via __main__. There is no assertion-based, CI-collectable test; failures print but do not fail a build, and this harness is duplicated per module across the project.
  - **Fix:** Port the checks to pytest test functions with real asserts; keep a thin __main__ if desired. Factor the shared synthetic-data and check harness into a common test util to remove per-module duplication.
- **⚪ LOW** · `outdated-pattern` · _imports and annotations (line 55, throughout), effort S_
  - **Problem:** Uses Optional[X], List, Dict, Sequence from typing despite `from __future__ import annotations` being active, i.e. pre-PEP 604/585 style.
  - **Fix:** Switch to X | None, list[...], dict[...]; import Sequence from collections.abc. Mechanical change that improves consistency for a market-ready codebase.
- **⚪ LOW** · `outdated-pattern` · _save / load (lines 323-330), effort S_
  - **Problem:** Persistence uses str path + raw open() rather than pathlib, with no parent-directory creation or path-type flexibility.
  - **Fix:** Accept str | os.PathLike, wrap with pathlib.Path, use Path.write_bytes/read_bytes, and optionally mkdir(parents=True) on save.
- **⚪ LOW** · `performance` · _score sigmoid calls (lines 262-263), effort S_
  - **Problem:** if_df and oc_df are Python floats but are wrapped as np.array(...) before _sigmoid and unwrapped with float(), allocating two 0-d arrays per score call for a scalar computation.
  - **Fix:** Compute the sigmoid on the scalar directly (math.exp with clipping) or vectorize at batch level to avoid per-call 0-d array allocation.
- **⚪ LOW** · `redundancy` · _fit IsolationForest pipeline (lines 226-231), effort S_
  - **Problem:** IsolationForest is wrapped in a StandardScaler pipeline even though the docstring states IF is scale-robust; the scaler adds fit/transform cost and a stored artifact component with no benefit (only OC-SVM needs it).
  - **Fix:** Feed IsolationForest raw X (drop its scaler) or document explicitly why scaling is retained; removes dead work and artifact bloat.
- **⚪ LOW** · `error-handling` · _compute_eer empty-input handling (lines 355-363), effort S_
  - **Problem:** When im or g is empty, far/frr default to 0.0, so gap is 0 at threshold 0.0 and the function reports eer=0.0, a spuriously perfect result for degenerate input rather than an error or NaN.
  - **Fix:** Guard against empty inputs explicitly (raise ValueError or return NaN) instead of silently reporting a 0% EER.

  _Top functions to rewrite: `score / score_batch / score_values (introduce a shared vectorized decision path)`, `compute_eer (vectorize threshold sweep, handle empty inputs)`, `from_bytes / _restore / load (version + sklearn checks, deserialization trust boundary)`, `fit (thread-safe atomic model swap, narrower exception handling)`_

  _Cross-module: The joblib/pickle artifact is a shared trust boundary with M03 (vault): its security depends on the vault being the only load source, yet plain load()/from_bytes() bypass that and should be reconciled with M03's threat model. The print-based _selftest harness and the try/except optional-import blocks (config/logger/feature_extractor) appear copy-pasted across modules and should be factored into shared test and bootstrap utilities. The [0,1] normality contract is intentionally shared with M06 (STDAT) and consumed by M07/M18, so any change to fusion or sigmoid calibration must stay compatible with that interface._

### `stdat.py` — Spatio-temporal dual-attention transformer: population triplet training, one-class enrollment/scoring, ONNX export, and torch-bundle persistence for behavioral biometric auth.
*Rewrite priority: **5/10** · quality: good · 14 findings*

- **🟠 HIGH** · `security` · _STDATEngine.from_bytes (line 514); reached by load (541), load_from_vault (551), effort S_
  - **Problem:** torch.load(..., weights_only=False) unpickles an arbitrary object graph. Any .pt file or vault blob fed to load()/from_bytes()/load_from_vault() can execute arbitrary code during deserialization (classic pickle RCE). For an authentication system whose whole point is trust, loading a model artifact from disk or an interchange path is a full code-execution sink. The bundle only contains a state_dict (tensors) plus plain dict/list/float metadata, all loadable under weights_only=True.
  - **Fix:** Use weights_only=True (torch>=2.x) and, if custom types are ever needed, register them via torch.serialization.add_safe_globals rather than opening the full pickle. Validate bundle['version'] before trusting contents. Document that only vault-sealed (authenticated) blobs may be loaded from untrusted origins.
- **🟡 MEDIUM** · `performance` · _STDATEngine.train_population (line 373), effort M_
  - **Problem:** X = torch.from_numpy(np.asarray(sequences)).to(self._device) copies the ENTIRE population dataset onto the (GPU) device up front and keeps it resident for all epochs. For a realistic multi-user corpus (N sequences x T x 106 float32) this can OOM on modest GPUs and forces a large host->device transfer even when only PK mini-batches are used each step.
  - **Fix:** Keep X on CPU (pinned memory) and move only the sampled mini-batch (X[idxs]) to device inside the step loop, or wrap in a Dataset/DataLoader. This bounds device memory by batch size, not dataset size.
- **🟡 MEDIUM** · `error-handling` · _STDATEngine.from_bytes / _bundle (lines 487-532), effort S_
  - **Problem:** _ARTIFACT_VERSION is written into every bundle but from_bytes never reads or validates bundle['version']; arch keys are accessed via hard KeyError. A bundle from a future/older schema either loads silently with mismatched semantics or dies with an opaque KeyError instead of a clear 'unsupported artifact version' error.
  - **Fix:** At the top of from_bytes, read version = bundle.get('version') and raise a clear ValueError if it is missing or > _ARTIFACT_VERSION; guard required arch keys with a helpful message. This makes persistence forward/backward-compatible and debuggable.
- **🟡 MEDIUM** · `bug` · _STDATEngine.train_population PK sampling (lines 378, 391-396), effort S_
  - **Problem:** users is filtered with len(idx) >= 1, but batch-hard triplets need >=2 sequences per user. A user with a single sequence is sampled K times with replace=True, producing K identical rows; the eye mask only removes exact self-index i==i, not the duplicated copies, so the 'hardest positive' for that user is distance ~0 between identical embeddings. Such users contribute trivial (uninformative) positives that quietly weaken the triplet signal instead of being excluded.
  - **Fix:** Filter users to len(idx) >= 2 for triplet formation (or explicitly document/skip singletons), and de-duplicate sampled indices per user when the pool is smaller than K rather than replicating rows.
- **🟡 MEDIUM** · `redundancy` · _OnnxScorer.score (lines 577-578) vs STDATEngine._normality_from_distance (lines 435-437), effort S_
  - **Problem:** The distance->normality sigmoid calibration (z = (threshold - d)/scale; 1/(1+exp(-clamp(z)))) is copy-pasted between the torch engine and the ONNX scorer. Any change to the calibration curve (clamp bounds, scale flooring) must be edited in two places, and they can silently drift, breaking the 'ONNX matches torch' guarantee the self-test checks.
  - **Fix:** Extract a single module-level pure function normality_from_distance(d, threshold, scale) and call it from both STDATEngine and OnnxScorer.
- **⚪ LOW** · `typing` · _module-wide (imports line 60; signatures throughout), effort M_
  - **Problem:** Despite `from __future__ import annotations`, the file uses legacy typing (Optional[X], List[X], Dict[K,V], Tuple[...]) instead of PEP 604/585 forms (X | None, list[X], dict[K,V], tuple[...]). Inconsistent with a market-ready modern codebase and adds an unnecessary typing import surface.
  - **Fix:** Modernize to built-in generics and | unions; drop the typing imports that become unused. Purely mechanical given the future-annotations import already defers evaluation.
- **⚪ LOW** · `api-design` · _OnnxScorer.__init__ / score (lines 561-579), effort S_
  - **Problem:** The onnxruntime InferenceSession is created and held but never released, and OnnxScorer is not a context manager. In a long-running edge service that re-exports/reloads graphs this leaks native sessions/threads. The exported ONNX graph also fixes T (only batch is a dynamic axis), so score() silently requires the exact seq_len used at export — a mismatch raises an opaque ORT shape error.
  - **Fix:** Add close()/__enter__/__exit__ (or __del__) to release the session, and either add T to dynamic_axes in export_onnx or validate the input T against the graph and raise a clear message.
- **⚪ LOW** · `error-handling` · _STDATEngine.__init__ config load (lines 300-304), effort S_
  - **Problem:** cfg = get_config().model is wrapped in a bare `except Exception: cfg = None`, silently swallowing any real configuration error (typo in config, partially-initialized config object) and falling back to hardcoded defaults. A misconfigured model would train/score with wrong hyperparameters and no warning.
  - **Fix:** Narrow the except (e.g. AttributeError for the standalone/no-config case) and log at WARNING when falling back so a genuine config failure is visible.
- **⚪ LOW** · `testability` · __selftest and helpers (lines 585-706), effort M_
  - **Problem:** Correctness is validated only through a print-based module-level _selftest run under __main__ (checks are print('PASS'/'FAIL') with counters, never a nonzero exit). CI cannot detect regressions, and the harness duplicates the per-module self-test pattern used across the other M0x modules.
  - **Fix:** Port the checks to pytest test functions with real assertions and skip markers for missing torch/onnxruntime, and have __main__ exit nonzero when failed>0 so scripted runs surface failures.
- **⚪ LOW** · `performance` · _STDATEngine.score_batch (lines 457-461) and score_values (464), effort S_
  - **Problem:** After a vectorized GPU distance computation, normality is computed by a per-element Python loop calling math.exp via _normality_from_distance, and score_values re-wraps into STDATScore objects only to pull .normality back out. In a batched scoring hot path this is unnecessary object churn and scalar math.
  - **Fix:** Vectorize the sigmoid over the distance tensor/np array (single expression), and give score_values a direct numeric path that skips constructing STDATScore instances.
- **⚪ LOW** · `bug` · _batch_hard_triplet_loss fallback (line 242), effort S_
  - **Problem:** When no row is valid (valid.any() is False) the function returns loss[full].mean(), i.e. the mean over rows that had no positive and/or no negative — where hardest_pos was set to -1 or hardest_neg to +inf. The returned scalar is a meaningless mix rather than a well-defined zero-gradient value.
  - **Fix:** Return a proper zero-loss tensor tied to the graph (e.g. emb.sum()*0.0) so a degenerate batch yields a defined, differentiable 0 instead of arbitrary numbers.
- **⚪ LOW** · `outdated-pattern` · _save/load and _selftest file handling (lines 534-542, 660-695), effort S_
  - **Problem:** Persistence paths are plain str with manual open()/os.path.join rather than pathlib.Path; export_onnx/save take str paths and do no parent-directory or extension validation.
  - **Fix:** Accept str | os.PathLike, use pathlib.Path for joins and mkdir(parents=True, exist_ok=True) on save/export.
- **⚪ LOW** · `concurrency` · _STDATEngine.score / score_batch / enroll / train_population (train()/eval() toggling), effort M_
  - **Problem:** Scoring calls self.model.eval() and training sets self.model.train() on shared self.model with no synchronization. Concurrent scoring during/after a background train_population (or two scorers) races on the module's train/eval flag and dropout state, and score never restores prior mode. Not a bug for the single-threaded self-test but unsafe for a served deployment.
  - **Fix:** Document single-threaded ownership, or wrap inference in torch.inference_mode() and guard model mutation with a lock; avoid relying on persistent global train/eval state across public methods.
- **⚪ LOW** · `docs` · _enroll threshold calibration (lines 422-427), effort S_
  - **Problem:** The calibration (threshold = mean_d + k*max(std_d,1e-3), scale floored at 1e-3) is undocumented as to its statistical assumption (roughly Gaussian intra-user distances) and behaves poorly with very few enrollment sequences (n<=1 gives std 0 -> scale floor -> extremely steep sigmoid). Callers get no guidance on a minimum n_enroll.
  - **Fix:** Document the calibration model and a recommended minimum enrollment count, and consider a small-sample fallback (shrink toward a population-level scale) so thresholds are stable when n_enroll is tiny.

  _Top functions to rewrite: `STDATEngine.from_bytes (weights_only=True + version validation)`, `STDATEngine.train_population (device-resident dataset + singleton-user PK handling)`, `OnnxScorer + _normality_from_distance (dedup calibration, session lifecycle)`, `_selftest / _sample / _make_users (convert to pytest)`_

  _Cross-module: Persistence uses torch.load(weights_only=False); the same unsafe-pickle load pattern almost certainly recurs in every M0x module that (de)serializes artifacts (M05 baseline, M03 vault-stored blobs) and should be fixed system-wide, not just here. STDATScore deliberately mirrors M05 BaselineScore.normality so M07 can consume either — keep the field set and [0,1] semantics in lockstep if either changes. Depends on M02 feature_extractor FEATURE_GROUPS/FEATURE_DIM (group boundaries must match the 106-dim layout the model was trained on; a mismatch silently mis-tokenizes). Relies on M03 vault contract (put_bytes/get_bytes with content_type) and optionally M05 BaselineEngine.compute_eer. The per-module print-based _selftest harness is duplicated across modules and should be consolidated into one shared pytest-based test utility._

### `vault.py` — AES-256-GCM device-bound per-item encrypted key/value vault with pluggable KDF key providers (device/passphrase/composite) and provider rekeying.
*Rewrite priority: **5/10** · quality: good · 12 findings*

- **🔴 CRITICAL** · `concurrency` · _rekey() ~567-616, effort L_
  - **Problem:** rekey() is not crash-atomic across the vault directory. It writes the new metadata (new salt + new key_check under new_key) via _write_meta FIRST, then loops rewriting every item under new_key. If the process dies after the meta write but before all items are rewritten, unlock() still succeeds (key_check validates under the new key) but every not-yet-rewritten item, still encrypted under the old key, now fails AES-GCM authentication in _open() -> VaultIntegrityError on get_bytes. All un-rewritten items (biometric profile + model weights) become permanently unrecoverable because the old key was zeroed at ~610.
  - **Fix:** Make rekey transactional: stage all re-encrypted item files under temp names (or in a sibling temp dir), fsync, and commit metadata LAST via os.replace; keep the old key until the swap succeeds so a crash leaves the original consistent vault intact.
- **🟠 HIGH** · `bug` · __device_fingerprint() ~156-181 (uuid.getnode at 165), effort S_
  - **Problem:** uuid.getnode() is folded in as stable key material, but when the real MAC cannot be determined Python returns a RANDOM 48-bit value (multicast bit set) that differs on every process start. On containers/VMs/permission-restricted hosts the derived master key then changes each run, so a vault created in one session can never be unlocked again — silent total data loss with the default DeviceKeyProvider.
  - **Fix:** Detect the fallback: if ((node >> 40) & 1) the multicast bit is set, discard getnode() rather than mixing an unstable random value into the fingerprint. Rely on the persistent MachineGuid / /etc/machine-id already collected and refuse to derive a key from near-zero stable entropy.
- **🟡 MEDIUM** · `bug` · _rekey() rewrite loop ~614-615 (put_bytes), effort M_
  - **Problem:** During rekey each item is rewritten via put_bytes(name, plaintext) with no header, so content_type defaults to 'bytes' and created/modified reset to now. This destroys the original content_type (json/npy/salt/audit_key) and creation timestamps recorded in the header; on-disk metadata becomes wrong after any rekey.
  - **Fix:** Preserve each item's original parsed header during rekey and re-seal it under new_key, instead of routing through put_bytes which fabricates a fresh header.
- **🟡 MEDIUM** · `concurrency` · ___init__ _lock (threading.RLock) + all file ops, effort M_
  - **Problem:** Locking is a per-instance threading.RLock, giving no protection across processes or across two SecureVault objects on the same vault_dir. Two processes initializing a fresh vault can both write vault.meta with different salts (last writer wins, the other's key invalid); concurrent put/rekey/delete can interleave. Realistic for an auth system opened by both enrollment and runtime.
  - **Fix:** Add an inter-process lock file (msvcrt.locking on Windows / fcntl.flock on POSIX) around unlock/init/rekey/put/delete, and make _initialize_vault re-check for meta under the lock.
- **🟡 MEDIUM** · `error-handling` · __load_meta() ~291-295 and unlock() ~347-348, effort S_
  - **Problem:** _load_meta calls json.load with no error handling and unlock() indexes meta['kdf']['salt']/['iterations'] and meta['key_check'] directly. A truncated/old/future vault.meta raises an unhandled JSONDecodeError/KeyError/ValueError that is not a VaultError, so callers catching VaultError won't handle it and the failure is opaque.
  - **Fix:** Wrap meta parsing and field extraction in try/except, raise a typed VaultError (e.g. VaultIntegrityError('vault metadata corrupt')) chaining the original, and validate vault_version + required keys.
- **🟡 MEDIUM** · `security` · _unlock() re-entry ~338-367, effort S_
  - **Problem:** unlock() does not guard against being called while already unlocked. A second call derives a fresh key bytearray and reassigns self._key without zeroing the previous one, leaving the prior master key resident in memory (defeating the advertised best-effort wipe) and needlessly re-running 600k-iteration PBKDF2.
  - **Fix:** Early-return self when self._key is not None (or zero the old bytearray before replacing).
- **⚪ LOW** · `bug` · _list_items() ~504-518, effort S_
  - **Problem:** list_items reads only the first 4096 bytes and parses head[8:8+hlen] as header JSON. If a header ever exceeds ~4088 bytes the slice truncates, json.loads fails, and the item is silently dropped (broad except). Latent today but inconsistent with rekey(), which reads the full blob for the same header.
  - **Fix:** Read 8 bytes, parse hlen, then read exactly hlen more, so listing can never miss an item due to header size.
- **⚪ LOW** · `security` · __seal header format; list_items comment ~500-502, effort M_
  - **Problem:** Item names, content_type, and timestamps are stored in the AAD header in CLEARTEXT (authenticated but not encrypted). Documented as a design choice, but for a biometric vault the item names ('profile','model','device_salt','audit_key') and timestamps leak enrollment metadata to anyone with disk read access.
  - **Fix:** Call this out in the module's 'Honest caveats', and consider keeping the plaintext 'item' field out of the header (filenames already derive from an HMAC-like digest) or add an encrypted inner header.
- **⚪ LOW** · `error-handling` · _bare except Exception: _windows_machine_guid ~152, _device_fingerprint ~166/178, _atomic_write chmod ~426, _secure_delete ~441, effort S_
  - **Problem:** Several broad except-Exception clauses swallow all errors. The chmod and fingerprint file-read swallows are benign individually, but combined with the fingerprint fallback issue they mask 'no stable identifier available' (dangerous) versus 'one source missing' (fine).
  - **Fix:** Narrow to OSError/PermissionError where possible, and in _device_fingerprint count how many stable sources actually contributed so the code can refuse to key from near-zero entropy.
- **⚪ LOW** · `outdated-pattern` · _typing import line 64; annotations throughout, effort S_
  - **Problem:** Uses Optional/List/Dict/Any despite 'from __future__ import annotations', so PEP 585/604 built-ins (dict, list, X | None) are available and preferred for a market-ready codebase.
  - **Fix:** Replace Optional[X]->X | None, List[str]->list[str], Dict[str,Any]->dict[str, Any]; drop the now-unneeded typing imports.
- **⚪ LOW** · `testability` · __selftest() ~629-738, effort M_
  - **Problem:** Correctness is validated by a hand-rolled print/pass-fail harness under __main__ rather than pytest, so it is not CI-collected, has no assertions/fixtures, and reaches into private members (vault._item_path). The brief notes this scaffold is duplicated across modules.
  - **Fix:** Port to pytest with tmp_path fixtures and asserts, and extract the shared self-test scaffolding into one common test helper to remove per-module duplication.
- **⚪ LOW** · `api-design` · _exists() ~493-494 and delete() ~496-498, effort S_
  - **Problem:** exists() reports True purely from filename presence without authenticating the blob, so it can disagree with get_bytes() (present but tampered/corrupt). delete() silently ignores a missing item.
  - **Fix:** Document exists() as a cheap filesystem check (optionally add verify=True), and have delete() signal whether anything was removed.

  _Top functions to rewrite: `rekey`, `_device_fingerprint`, `unlock`, `_load_meta`, `list_items`_

  _Cross-module: This vault is the security root that M01 (device salt), M04/M12 (audit_key), and M05/M06 (model weights/normalizer) all depend on, so the rekey-atomicity and uuid.getnode fingerprint-instability defects are project-wide data-loss risks, not module-local. get_or_create_device_salt / migrate_plaintext_salt couple to M01's PrivacyHasher salt format — confirm M01 reads the salt as raw bytes of the same length (32) it previously wrote. get_or_create_audit_key couples to M04's EncryptedAuditHandler key length (32) — keep these lengths centralized. The per-module _selftest harness is duplicated across modules and should be consolidated into one shared pytest scaffold. The KeyProvider ABC is the intended M17/TPM seam; ensure a TPM provider returns stable material or that rekey (not re-derive) is used to migrate._

### `collector.py` — M01 privacy-preserving multi-sensor capture: threads per behavioral layer emitting a unified event stream into a bounded ring buffer.
*Rewrite priority: **4/10** · quality: good · 13 findings*

- **🟠 HIGH** · `bug` · _KeystrokeCollector._on_press/_on_release (~504, 562, 571), effort S_
  - **Problem:** _pending_press is a plain dict keyed by key id, entries are only removed on the matching release. In a long-running background service, any press whose release is missed (listener starts mid-press, key released while another app has focus / an OS hook drops the release, sticky modifiers) leaves a permanent entry. Over days the dict grows unbounded — a slow memory leak in exactly the always-on deployment target.
  - **Fix:** Bound and age out pending presses: cap the dict size, evict entries older than a few seconds on each press, or key on vk with a periodic sweep. Also guard against negative flight/dwell values that arise from n-key rollover (release B may precede release-based last_release_ts).
- **🟠 HIGH** · `api-design` · _SensorCollector._on_event (~1157) and pynput listener callbacks, effort M_
  - **Problem:** Subscriber callbacks are invoked synchronously on the emitting sensor thread. For KeystrokeCollector/MouseCollector these run inside the pynput OS input-hook callback, so a slow or blocking subscriber (M02 feature extraction, disk I/O) applies backpressure directly to the OS input hook and can visibly degrade system-wide keyboard/mouse responsiveness. The buffer exists but fan-out bypasses its decoupling benefit.
  - **Fix:** Decouple delivery from capture: have _on_event only append to the buffer (and optionally a queue), and dispatch to subscribers from a dedicated worker thread draining that queue, so no user callback ever runs on the input-hook thread.
- **🟡 MEDIUM** · `security` · _PrivacyHasher._load_or_create (~266-274), effort M_
  - **Problem:** The per-device salt is the sole secret anonymizing SSIDs, BT MACs, app names and (in HASHED mode) keystrokes. It is written to LOCALAPPDATA and 'protected' with os.chmod(path, 0o600), which is effectively a no-op on Windows (the primary target) — NTFS ACLs are unchanged, leaving the file readable by the user's other processes. Because the hashed inputs are extremely low-entropy, an attacker who reads this salt can brute-force every 'anonymized' identifier, defeating the module's core privacy claim.
  - **Fix:** On Windows protect the salt with DPAPI (win32crypt.CryptProtectData) or set a restrictive ACL via icacls/pywin32; document that plain chmod is insufficient. Consider HMAC-SHA256(salt, value) instead of SHA256(salt||value) for a standard keyed construction.
- **🟡 MEDIUM** · `error-handling` · _AcousticCollector.run (~921-923), effort S_
  - **Problem:** Any exception from _sd.rec/_sd.wait causes 'return', permanently killing the acoustic thread for the rest of the process lifetime. A single transient glitch (device briefly grabbed by another app, temporary WASAPI error) disables Layer C forever with no recovery, even though the next sample would likely succeed.
  - **Fix:** Log and continue (backoff-and-retry) on transient errors; only disable after N consecutive failures. Distinguish 'no input device' (disable) from transient sampling errors (retry).
- **🟡 MEDIUM** · `error-handling` · __get_current_ssid (~212-240), effort M_
  - **Problem:** SSID detection shells out to netsh/airport/iwgetid and parses locale-dependent stdout ('SSID' prefix match). On non-English Windows, or when the airport binary is absent (removed in recent macOS), or nmcli-only Linux, parsing silently fails and returns None, so Layer E reports 'not connected' even when it is. A blanket except returns None, hiding the cause. It also spawns a subprocess every aura_wifi_interval_s (20s).
  - **Fix:** Prefer library-based detection where possible; on parse-miss log at debug with the raw first lines; on macOS fall back to the CoreWLAN/system_profiler path; cache the interface handle rather than spawning netsh every 20s.
- **🟡 MEDIUM** · `outdated-pattern` · _module imports and all annotations (~75, Optional/List/Dict/Tuple throughout), effort S_
  - **Problem:** Despite `from __future__ import annotations`, the file uses typing.Optional/List/Dict/Tuple everywhere instead of PEP 585/604 builtins (list/dict/tuple, X | None). This is the stated 'market-ready' modernization target and the deque field (self._dq: deque) is untyped.
  - **Fix:** Replace with builtin generics and `| None`, drop the typing imports that become unused, and parametrize deque[SensorEvent]. Mechanical but should be done consistently.
- **🟡 MEDIUM** · `testability` · __demo and `if __name__ == __main__` (~1273-1330), effort M_
  - **Problem:** The module's only verification is an interactive _demo harness that starts real OS listeners and prints — it cannot run in CI, asserts nothing, and (per the audit brief) is a per-module self-test pattern duplicated across M01–M07. Pure, testable logic (_app_category, _segment_turn_angle, _token categorization, EventBuffer semantics, acoustic level math, _euler_from_rvec) has no unit coverage.
  - **Fix:** Extract deterministic unit tests (pytest) for the pure helpers and EventBuffer; keep _demo as an optional manual entry point only. Centralize the demo/self-test scaffolding rather than copy-pasting per module.
- **⚪ LOW** · `bug` · _Optional-dependency probes (~80-132), effort S_
  - **Problem:** Every optional import uses `except Exception`, which swallows not just ImportError but genuine errors inside a partially-installed package (e.g. a DLL load error or a bug in the package's __init__), silently marking the layer unavailable and making misconfiguration hard to diagnose.
  - **Fix:** Catch ImportError (and OSError for native-lib load failures) specifically, and log the caught exception at debug so 'installed but broken' is distinguishable from 'not installed'.
- **⚪ LOW** · `error-handling` · _GazeCollector.run pose block (~830-831) and _mesh.process wrapper (~799-800), effort S_
  - **Problem:** Two broad `except Exception: pass` blocks silently discard solvePnP/landmark errors and FaceMesh processing errors. Real failures (bad landmark indices, numpy shape mismatch) are indistinguishable from occasional detection misses, so a systematic bug would be invisible.
  - **Fix:** Log at debug with the exception; consider a rate-limited warning if the failure rate stays high, so persistent breakage surfaces.
- **⚪ LOW** · `performance` · _CognitiveCollector._ecosystem_snapshot (~995-997) and SensorCollector.stats (~1256-1260), effort S_
  - **Problem:** _ecosystem_snapshot builds category_presence with a nested any-any substring scan over every process name for every category (O(procs × categories × needles)) every 30s, and stats() copies the entire (up to 20k-element) buffer under lock to count by layer. Neither is hot, but both re-do avoidable work.
  - **Fix:** Precompute a single lowercased needle→category lookup and scan each process name once; maintain per-layer counts incrementally in EventBuffer.append instead of scanning the whole buffer in stats().
- **⚪ LOW** · `concurrency` · _KeystrokeCollector/MouseCollector shared mutable state, effort S_
  - **Problem:** _last_release_ts/_last_token/_pending_press (keystroke) and _last_pos/_prev_pos/_last_vel (mouse) are mutated only from the pynput callback thread, which is correct today — but this single-thread assumption is undocumented. If capture is ever refactored to multiple listeners or callbacks are dispatched off-thread, these become races.
  - **Fix:** Add a comment asserting single-callback-thread invariance, or guard the small state with a lock, to make the concurrency contract explicit.
- **⚪ LOW** · `bug` · _PrivacyHasher._load_or_create (~264), effort S_
  - **Problem:** If the salt file exists but is shorter than 16 bytes (partial/corrupt write), the code silently generates and overwrites a NEW salt. This invalidates all previously stored 'known device' hashes without any warning, breaking cross-session matching that the class docstring promises.
  - **Fix:** Log a warning when replacing an existing-but-invalid salt, and write the salt atomically (temp file + os.replace) to avoid producing short files in the first place.
- **⚪ LOW** · `api-design` · _AuraCollector._do_bt (~1086-1092), effort S_
  - **Problem:** asyncio.run(_scan()) is called every aura_bt_interval_s, creating and tearing down a fresh event loop each time inside a worker thread; on Windows this repeatedly constructs Proactor loops and can conflict with other asyncio usage in the host service.
  - **Fix:** Create one persistent event loop for the aura thread (or use BleakScanner in a long-lived loop) and reuse it across scans.

  _Top functions to rewrite: `SensorCollector._on_event (decouple subscriber fan-out from the capture/input-hook thread via a queue+worker)`, `KeystrokeCollector._on_release / _pending_press lifecycle (bound pending presses, sanitize negative flight/dwell)`, `PrivacyHasher._load_or_create (Windows-safe salt protection via DPAPI/ACL, atomic write, HMAC)`, `_get_current_ssid (robust, locale-independent, non-subprocess-per-poll SSID detection)`, `_demo -> pytest unit tests for pure helpers and EventBuffer`_

  _Cross-module: Several scaffolding pieces here are explicitly self-contained placeholders that M04 will supersede and that are almost certainly copy-pasted across M01-M07: the get_logger factory, the optional-dependency try/except import probes, PrivacyHasher, the _ThreadCollector base, and the per-module _demo self-test harness. These should be lifted into shared modules (a common logging/config core, a deps-probe utility, a crypto/hashing module, and a shared test harness) to remove duplication and ensure the salt/hashing contract is identical everywhere. SensorEvent.as_dict implies a JSON schema shared with M02/M06/M07 — the digraph field emits [None, token] and dwell/flight may be null or (in rollover) negative, so the downstream contract must document nullable/negative handling. key_privacy_mode and capture_window_title are stored as raw strings in CollectorConfig rather than the KeyPrivacyMode enum, so any consumer comparing modes must match the string form._

## 5. Modules validated dynamically (not in the auto-audit batch)

- `trust_engine.py` (M07) — 11/11 self-test checks pass; thread-safe DPTM state machine with a mockable lock handler. **No changes required.**
- `liveness.py` (M11) — 11/11 self-test checks pass.
- `consent.py` (M14) — 18/18 self-test checks pass, but the auto-audit still found two real bugs (tombstone self-wipe, version scoping) — see §4.
- `evaluation.py` (M18) — metrics harness; runs; not yet line-audited.

---

_Generated from a 16-agent parallel static review plus dynamic self-test execution on Windows 11 / Python 3.11.9. Raw machine-readable findings: `docs/audit_findings.json`._