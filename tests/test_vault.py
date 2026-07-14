"""Real pytest coverage for M03 SecureVault (was vault._selftest)."""
from __future__ import annotations

import os

import numpy as np
import pytest

from vault import (
    DeviceKeyProvider,
    PassphraseKeyProvider,
    SecureVault,
    VaultConfig,
    VaultIntegrityError,
    VaultLockedError,
)


def test_json_bytes_array_roundtrip(tmp_vault):
    profile = {"user": "u1", "dwell_mean": 103.5, "samples": 4000}
    tmp_vault.put_json("profile", profile)
    assert tmp_vault.get_json("profile") == profile

    blob = os.urandom(2048)
    tmp_vault.put_bytes("model", blob)
    assert tmp_vault.get_bytes("model") == blob

    arr = np.random.default_rng(0).standard_normal((16, 8)).astype("float32")
    tmp_vault.put_array("mean", arr)
    assert np.allclose(tmp_vault.get_array("mean"), arr)


def test_device_salt_is_stable(tmp_vault):
    s1 = tmp_vault.get_or_create_device_salt()
    s2 = tmp_vault.get_or_create_device_salt()
    assert s1 == s2 and len(s1) == 32


def test_ciphertext_is_not_plaintext(tmp_vault):
    tmp_vault.put_json("profile", {"dwell_mean": 103.5})
    with open(tmp_vault._item_path("profile"), "rb") as fh:
        raw = fh.read()
    assert b"dwell_mean" not in raw


def test_tamper_is_rejected(tmp_vault):
    tmp_vault.put_bytes("model", os.urandom(512))
    path = tmp_vault._item_path("model")
    data = bytearray(open(path, "rb").read())
    data[-1] ^= 0x01
    with open(path, "wb") as fh:
        fh.write(bytes(data))
    with pytest.raises(VaultIntegrityError):
        tmp_vault.get_bytes("model")


def test_wrong_provider_rejected(tmp_path):
    cfg = VaultConfig(vault_dir=str(tmp_path / "v"), iterations=50_000)
    with SecureVault(cfg, DeviceKeyProvider()) as v:
        v.put_json("x", {"a": 1})
    with pytest.raises(VaultLockedError):
        SecureVault(cfg, PassphraseKeyProvider("not-the-device-key")).unlock()


def test_rekey_flips_access(tmp_path):
    cfg = VaultConfig(vault_dir=str(tmp_path / "v"), iterations=50_000)
    with SecureVault(cfg, DeviceKeyProvider()) as v:
        v.put_json("profile", {"user": "u1"})
        v.rekey(PassphraseKeyProvider("new-master-passphrase"))
    with SecureVault(cfg, PassphraseKeyProvider("new-master-passphrase")) as v2:
        assert v2.get_json("profile") == {"user": "u1"}
    with pytest.raises(VaultLockedError):
        SecureVault(cfg, DeviceKeyProvider()).unlock()
