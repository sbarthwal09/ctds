"""Shared preprocessing and inference for the notebook and Streamlit app."""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from intrusion_monitor.paths import EXTRA_TREES_PATH, MODEL_DIR, SAMPLE_PATH

MODEL_FILES = {"random_forest": "flow_detector.joblib", "xgboost": "flow_detector_xgboost.joblib"}
MODEL_LABELS = {"random_forest": "Random Forest", "xgboost": "XGBoost"}


def prepare_features(frame, features):
    """Select the training columns and clean invalid numeric measurements."""
    frame = frame.rename(columns=lambda name: str(name).strip())
    missing = [name for name in features if name not in frame.columns]
    if missing:
        raise ValueError(f"Missing flow features: {', '.join(missing)}")
    repeated = frame.columns[frame.columns.duplicated()].intersection(features)
    if len(repeated):
        raise ValueError(f"Repeated flow features: {', '.join(repeated)}")
    numeric = frame.loc[:, features].apply(pd.to_numeric, errors="coerce")
    return numeric.replace([np.inf, -np.inf], np.nan)


def score_features(features, bundle):
    """Score cleaned, ordered features with the cutoff selected in validation."""
    pipeline = bundle["pipeline"]
    attack_column = list(pipeline.classes_).index(1)
    scores = (
        pipeline.predict_proba(features)[:, attack_column]
        if len(features) else np.array([], dtype=float)
    )
    return pd.DataFrame({
        "Attack score": scores,
        "Predicted label": np.where(scores >= bundle["threshold"], "Malicious", "Benign"),
    }, index=features.index)


def predict_flows(csv_path, model_path="flow_detector.joblib"):
    """Return one score and label per CSV record from a trusted model bundle."""
    if isinstance(model_path, (str, Path)):
        # Existing callers may pass a former root-level artifact name.
        path = Path(model_path)
        if str(path) in (*MODEL_FILES.values(), EXTRA_TREES_PATH.name) and not path.exists():
            model_path = MODEL_DIR / path
    if isinstance(csv_path, (str, Path)) and Path(csv_path) == Path(SAMPLE_PATH.name) and not Path(csv_path).exists():
        csv_path = SAMPLE_PATH
    bundle = joblib.load(model_path)
    frame = pd.read_csv(csv_path, encoding_errors="replace")
    return score_features(prepare_features(frame, bundle["features"]), bundle)
