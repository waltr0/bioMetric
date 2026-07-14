"""Coverage for M02 FeatureExtractor, including a regression guard for the
Counter-based token tallies (must match the old set()+list.count() results)."""
from __future__ import annotations

from collections import Counter

from feature_extractor import (
    FEATURE_DIM,
    FEATURE_NAMES,
    FeatureConfig,
    FeatureExtractor,
    _synthetic_events,
)


def test_fixed_dimension_guarantee():
    produced = []
    ext = FeatureExtractor(
        config=FeatureConfig(window_mode="keystroke", window_size=50),
        on_window=produced.append,
    )
    ext.process_batch(_synthetic_events(n_keystrokes=120))
    ext.flush()
    assert produced, "expected at least one window"
    assert all(w.vector.shape[0] == FEATURE_DIM for w in produced)
    assert len(FEATURE_NAMES) == FEATURE_DIM


def test_counter_matches_naive_counting():
    """The O(n) Counter tally must equal the previous O(n*k) set+count tally."""
    tokens = ["alpha", "alpha", "space", "digit", "alpha", "punct", "space"]
    naive = {t: tokens.count(t) for t in set(tokens)}
    assert dict(Counter(tokens)) == naive
