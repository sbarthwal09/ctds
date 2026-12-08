"""Dashboard configuration and upload safeguards."""

import tomllib

import pytest

from intrusion_monitor.dashboard import app as dashboard
from intrusion_monitor.paths import MODEL_DIR, PROJECT_ROOT
from intrusion_monitor.prediction import load_bundle


def test_streamlit_config_binds_loopback():
    config = tomllib.loads((PROJECT_ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    assert config["server"]["address"] == "127.0.0.1"
    assert config["server"]["maxUploadSize"] > 0
    assert config["browser"]["gatherUsageStats"] is False


def test_analyze_csv_rejects_oversized_uploads(monkeypatch):
    bundle = load_bundle(MODEL_DIR / "flow_detector.joblib")
    monkeypatch.setattr(dashboard, "MAX_UPLOAD_ROWS", 1)
    header = ",".join(bundle["features"])
    row = ",".join("1" for _ in bundle["features"])
    data = f"{header}\n{row}\n{row}\n".encode()
    with pytest.raises(ValueError, match="exceeds"):
        dashboard.analyze_csv(data, bundle)
