"""Smoke test: every device module must import cleanly.

Catches syntax errors, broken top-level code, and bad optional-dependency guards
before they reach a self-test or the running service.
"""
from __future__ import annotations

import importlib

import pytest

MODULES = [
    "collector", "feature_extractor", "vault", "config", "logger",
    "ml_baseline", "stdat", "trust_engine", "enrollment", "drift_adapter",
    "acoustic_defense", "liveness", "service", "ghosttrace", "consent",
    "firebase_bridge", "tpm_attestation", "evaluation", "integration",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name):
    assert importlib.import_module(name) is not None
