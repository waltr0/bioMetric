"""Exercise the collector-to-scoring path without starting sensors or OS locks."""
from unittest.mock import Mock

import pytest

from collector import SensorCollector
from config import NeuroLockConfig
from enrollment import EnrollmentOrchestrator
from feature_extractor import FEATURE_DIM, _synthetic_events
from service import NeuroLockRunner


def test_completed_windows_reach_enrollment_and_scoring_once(tmp_path):
    config = NeuroLockConfig()
    config.collector.salt_path = str(tmp_path / "salt")
    config.features.window_mode = "keystroke"
    config.features.window_size = 2
    config.enrollment.passive_days = 0
    config.enrollment.min_windows_for_training = 1

    baseline = Mock(is_fitted=True)
    baseline.score.return_value.normality = 0.9
    trust = Mock()
    enrollment = EnrollmentOrchestrator(baseline, trust, config=config, time_fn=lambda: 0.0)
    runner = NeuroLockRunner(config=config, enrollment=enrollment)
    runner._wire_capture()

    # Use the real collector's dispatch path without starting any sensor.
    for event in _synthetic_events(n_keystrokes=5):
        runner.collector._on_event(event)

    # Four keystrokes close two windows. The fifth must remain buffered.
    assert len(runner.extractor.windows) == 2
    assert runner._queue.qsize() == 2
    for window in runner.extractor.windows:
        queued, raw = runner._queue.get_nowait()
        assert queued is window
        assert raw is None
        assert queued.vector.shape == (FEATURE_DIM,)
        assert queued.n_keystrokes == 2
        runner.process_window(queued, raw)
        runner._queue.task_done()

    # The first window trains the baseline. The next reaches the trust engine.
    baseline.fit.assert_called_once()
    baseline.score.assert_called_once_with(runner.extractor.windows[-1])
    trust.submit.assert_called_once_with(baseline.score.return_value)
    assert runner.stats["windows_processed"] == 2


def test_disabled_capture_does_not_construct_sensors(monkeypatch):
    monkeypatch.setattr("collector.SensorCollector", lambda *_: pytest.fail("capture disabled"))
    runner = NeuroLockRunner(enable_capture=False)
    runner._wire_capture()
    assert runner.collector is None
    assert runner.extractor is None
    assert runner._queue.empty()


def test_failed_subscription_leaves_no_partial_pipeline(tmp_path, monkeypatch):
    def fail_subscription(self, callback):
        raise RuntimeError("subscriber unavailable")

    monkeypatch.setattr(SensorCollector, "subscribe", fail_subscription)
    config = NeuroLockConfig()
    config.collector.salt_path = str(tmp_path / "salt")
    runner = NeuroLockRunner(config=config)
    runner._wire_capture()
    assert runner.collector is None
    assert runner.extractor is None
