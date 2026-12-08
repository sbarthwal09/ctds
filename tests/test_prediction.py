"""Validation and version reporting for exported detector bundles."""

import joblib
import pytest

from intrusion_monitor import prediction
from intrusion_monitor.paths import MODEL_DIR


@pytest.mark.parametrize("filename", [
    "flow_detector.joblib",
    "flow_detector_xgboost.joblib",
    "flow_detector_extratrees.joblib",
])
def test_shipped_bundles_load(filename):
    bundle = prediction.load_bundle(MODEL_DIR / filename)
    assert bundle["features"]
    assert 0 <= bundle["threshold"] <= 1
    assert bundle["model_name"]


def test_load_bundle_rejects_missing_keys(tmp_path):
    path = tmp_path / "bad.joblib"
    joblib.dump({"pipeline": None}, path)
    with pytest.raises(ValueError, match="missing"):
        prediction.load_bundle(path)


def test_load_bundle_rejects_invalid_threshold(tmp_path):
    path = tmp_path / "bad.joblib"
    joblib.dump({"pipeline": None, "features": ["x"], "threshold": 2, "model_name": "m"}, path)
    with pytest.raises(ValueError, match="threshold"):
        prediction.load_bundle(path)


def test_load_bundle_rejects_empty_features(tmp_path):
    path = tmp_path / "bad.joblib"
    joblib.dump({"pipeline": None, "features": [], "threshold": 0.5, "model_name": "m"}, path)
    with pytest.raises(ValueError, match="feature list"):
        prediction.load_bundle(path)


def test_bundle_warnings_report_version_drift():
    messages = prediction.bundle_warnings({"model_name": "M", "sklearn_version": "0.0"})
    assert messages
    assert "scikit-learn" in messages[0]


def test_bundle_warnings_ignore_unstamped_bundles():
    assert prediction.bundle_warnings({"model_name": "M"}) == []
