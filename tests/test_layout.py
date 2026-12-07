"""Regression checks for launching and scoring after moving the project files."""

from contextlib import chdir
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import joblib
import pandas as pd

import flow_prediction
from intrusion_monitor import prediction
from intrusion_monitor.paths import EXTRA_TREES_PATH, MODEL_DIR, PROJECT_ROOT, SAMPLE_PATH


class ProjectLayoutTests(unittest.TestCase):
    def test_command_line_launchers_outside_project(self):
        with TemporaryDirectory() as directory:
            for script in ("live_collector.py", "forward_flows.py"):
                with self.subTest(script=script):
                    result = subprocess.run(
                        [sys.executable, str(PROJECT_ROOT / script), "--help"],
                        cwd=directory, capture_output=True, text=True, timeout=30, check=True,
                    )
                    self.assertIn("usage:", result.stdout)

    def test_scoring_with_legacy_names_outside_project(self):
        sample = pd.read_csv(SAMPLE_PATH)
        with TemporaryDirectory() as directory, chdir(directory):
            for key, filename in prediction.MODEL_FILES.items():
                with self.subTest(model=key):
                    model = joblib.load(MODEL_DIR / filename)
                    features = prediction.prepare_features(sample, model["features"])
                    expected = prediction.score_features(features, model)
                    actual = flow_prediction.predict_flows(SAMPLE_PATH.name, filename)
                    pd.testing.assert_frame_equal(actual, expected)
                    if key == "random_forest":
                        pd.testing.assert_frame_equal(prediction.predict_flows(SAMPLE_PATH), expected)

    def test_dashboard_sample_and_shadow_model_share_assets(self):
        from intrusion_monitor.dashboard.app import analyze_csv

        bundle = joblib.load(EXTRA_TREES_PATH)
        analysis = analyze_csv(SAMPLE_PATH.read_bytes(), bundle)
        expected = prediction.predict_flows(SAMPLE_PATH, EXTRA_TREES_PATH)
        pd.testing.assert_frame_equal(analysis[expected.columns], expected)

    def test_runtime_override_is_independent_of_working_directory(self):
        import os

        with TemporaryDirectory() as directory:
            path = Path(directory)
            result = subprocess.run(
                [sys.executable, "-c", "from intrusion_monitor.store import DB_PATH; print(DB_PATH)"],
                cwd=PROJECT_ROOT, env={**os.environ, "FLOW_MONITOR_DIR": directory},
                capture_output=True, text=True, timeout=15, check=True,
            )
            self.assertEqual(Path(result.stdout.strip()), path / "events.sqlite3")
