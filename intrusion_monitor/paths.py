"""Locations shared by the application, collector, and training notebook."""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = PROJECT_ROOT / "models"
EXTRA_TREES_PATH = MODEL_DIR / "flow_detector_extratrees.joblib"
SAMPLE_PATH = PROJECT_ROOT / "data" / "samples" / "sample_flows.csv"
DB_PATH = Path(os.environ.get("FLOW_MONITOR_DIR", PROJECT_ROOT / ".runtime")) / "events.sqlite3"
