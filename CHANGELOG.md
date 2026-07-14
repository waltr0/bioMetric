# Changelog

All notable changes to NeuroLock are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] — Code-quality & security hardening

A code-quality, security, and market-readiness upgrade. **No core functionality
or public API changed**; every fix preserves module behaviour and each affected
module's self-test / the new pytest suite passes on Windows 11 + Python 3.11.9.

### Security (fixes)

- **Model deserialization RCE (4 modules).** `stdat.py`, `acoustic_defense.py`,
  and `drift_adapter.py` now load model artifacts with
  `torch.load(..., weights_only=True)`, and `drift_adapter.py` persists its
  replay/pending buffers as plain lists so the safe unpickler accepts them.
  `torch.load(weights_only=False)` / pickle can execute arbitrary code embedded
  in a tampered artifact — this closes that sink.
- **TPM hardware-quote verification now fails closed** (`tpm_attestation.py:
  verify_quote`). Previously a quote flagged `hardware=True` skipped the entire
  signature/statement check and still returned `ok=True`, so any unverified
  hardware quote passed. It now refuses to accept a quote it cannot verify.
- **Vault device-binding stability** (`vault.py: _device_fingerprint`). Ignore
  `uuid.getnode()` when it returns the RFC-4122 *random* multicast fallback
  (real MAC unavailable); folding that changing value into the key material
  would have made the device-bound vault unopenable after a reboot.
- **Corrupt config is no longer silently discarded** (`config.py: load`). A
  security product reverting to defaults on a torn/corrupt `config.json` can
  quietly disable protections; it is now logged loudly (and `save()` is atomic —
  see below — so a torn write cannot happen in the first place).

### Bug fixes

- **Windows file-handle leak** (`logger.py`). Added `shutdown_logging()` and
  call it so rotating/audit log handles are closed before cleanup. The module
  self-test previously **crashed on Windows** with `PermissionError [WinError 32]`
  (it was only ever validated in a Linux sandbox); it now passes.
- **Broken audit plaintext fallback** (`logger.py: EncryptedAuditHandler`). The
  handler opened the file in text mode but wrote `bytes`; it now always uses
  binary mode, so the documented no-crypto fallback actually works.
- **Enrollment dropped a *random* window** (`enrollment.py: add_window`). The
  storage cap used `pop(np.random.randint(...))`, corrupting the temporal
  contiguity that STDAT training sequences depend on (and never evicting the
  newest). It is now FIFO (`pop(0)`).
- **Silent baseline-refit failure at activation** (`enrollment.py: _enter_active`).
  A failing `baseline.fit` was swallowed, so enforcement could turn ON with a
  stale/unfitted detector. It now logs the failure.
- **GDPR erasure destroyed its own tombstone** (`consent.py: delete_all_data`).
  With `full_wipe=True` the erasure record was written and then immediately
  deleted by `clear()`; the order is fixed so the tombstone survives.
- **GDPR erasure silently under-reported failures** (`consent.py: _wipe_dir`).
  Per-file `OSError` was swallowed, so a locked biometric file survived erasure
  with no signal; failures are now logged.
- **Config `ZeroDivisionError`** (`config.py: validate`). `stdat_embed_dim %
  stdat_n_heads` ran even when `n_heads == 0`, masking the real validation
  message with a crash. Guarded.

### Performance

- **`feature_extractor.py`** — token/category tallies use `collections.Counter`
  (O(n)) instead of `{t: tokens.count(t) for t in set(tokens)}` (O(n·k)).
  Identical output.
- **`ml_baseline.py`** — `compute_eer` is vectorized over the whole threshold
  grid (was a 1001-iteration Python loop of `np.mean`), and `score_batch` makes
  two `decision_function` calls instead of two per item. Identical results.

### Reliability / durability

- **Atomic config writes** (`config.py: save`) via temp-file + `fsync` +
  `os.replace`, matching the vault's existing item-write pattern.

### Tooling & project structure (added)

- `pyproject.toml` — packaging metadata, pinned/optional dependency groups
  (`eval`, `cloud`, `windows`, `tpm`, `capture`, `dev`), and configuration for
  Ruff (lint + format, incl. `UP` rules that mechanically modernize typing to
  PEP 585/604), Mypy, and Pytest.
- `tests/` — a real Pytest suite (import smoke tests + vault, trust-engine, and
  feature-extractor coverage) that replaces the copy-pasted per-module
  `_selftest()` harness. 32 tests, all green.
- `.github/workflows/ci.yml` — lint + format-check + type-check + tests on
  Windows across Python 3.11/3.12.
- `.pre-commit-config.yaml`, `.editorconfig`.
- `docs/CODE_REVIEW.md` + `docs/audit_findings.json` — the full 208-finding
  audit this release is based on.

### Modernization (applied repo-wide)

- **Typing modernized to PEP 585/604** across all modules via `ruff check --fix`
  (789 auto-fixes): `Dict`/`List`/`Tuple` → `dict`/`list`/`tuple`,
  `Optional[X]` → `X | None`, unquoted annotations, sorted imports, removed
  unused imports. `ruff check .` is now **clean**. The remaining stylistic rules
  (compact self-test statements, intentional `try/except` guards) are an
  explicitly-documented accepted baseline in `pyproject.toml`, to ratchet up over
  time. CI runs Ruff lint as a hard gate; format and mypy are advisory during the
  ramp.

### Known / deferred (documented, not yet changed)

See `docs/CODE_REVIEW.md` for the complete list. Notable items left for a
follow-up (they need broader refactoring, hardware, or a design decision):
input-hook back-pressure and unbounded `_pending_press` growth in `collector.py`;
thread-safety hardening in `feature_extractor`/`enrollment`/`firebase_bridge`;
crash-atomic `vault.rekey`; DPAPI/ACL protection of the privacy salt on Windows;
and consent version-scoping policy. (Repo-wide typing modernization is now
**done** — see above.)
