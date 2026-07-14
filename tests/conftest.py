"""Shared pytest fixtures for the NeuroLock test suite.

Replaces the per-module ``_selftest()`` harness that was copy-pasted across ~14
modules. Tests here are deterministic and run headless (no capture hardware, no
TPM, no cloud) so they can run in CI.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

# The modules use a flat layout (top-level imports like ``from config import ...``).
# Ensure the repo root is importable whether or not the package is pip-installed.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture
def tmp_vault(tmp_path):
    """A fast, throwaway SecureVault (low KDF iterations) bound to this device."""
    from vault import DeviceKeyProvider, SecureVault, VaultConfig

    cfg = VaultConfig(vault_dir=str(tmp_path / "vault"), iterations=50_000)
    vault = SecureVault(cfg, DeviceKeyProvider())
    vault.unlock()
    try:
        yield vault
    finally:
        vault.wipe_key()
