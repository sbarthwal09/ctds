"""Shared preprocessing and inference for the notebook and Streamlit app."""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from intrusion_monitor.paths import EXTRA_TREES_PATH, MODEL_DIR, SAMPLE_PATH

MODEL_FILES = {"random_forest": "flow_detector.joblib", "xgboost": "flow_detector_xgboost.joblib"}
MODEL_LABELS = {"random_forest": "Random Forest", "xgboost": "XGBoost"}
REQUIRED_KEYS = ("pipeline", "features", "threshold", "model_name")
VERSION_PACKAGES = {"sklearn_version": "scikit-learn", "xgboost_version": "xgboost"}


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


def load_bundle(path):
    """Load and validate a detector bundle before any flow is scored."""
    bundle = joblib.load(path)
    if not isinstance(bundle, dict):
        raise ValueError(f"{path} is not a model bundle.")
    missing = [key for key in REQUIRED_KEYS if key not in bundle]
    if missing:
        raise ValueError(f"Model bundle is missing: {', '.join(missing)}.")
    features = bundle["features"]
    if not isinstance(features, (list, tuple)) or not features:
        raise ValueError("Model bundle has no feature list.")
    threshold = bundle["threshold"]
    if (isinstance(threshold, bool) or not isinstance(threshold, (int, float))
            or not math.isfinite(threshold) or not 0 <= threshold <= 1):
        raise ValueError("Model threshold must be a finite number from 0 to 1.")
    bundle["threshold"] = float(threshold)
    bundle["features"] = [str(name) for name in features]
    return bundle


def bundle_warnings(bundle):
    """Report export/runtime library drift without blocking scoring."""
    messages = []
    for key, package in VERSION_PACKAGES.items():
        recorded = bundle.get(key)
        if not recorded:
            continue
        try:
            installed = package_version(package)
        except PackageNotFoundError:
            continue
        if recorded != installed:
            name = bundle.get("model_name", "model")
            messages.append(f"{name} was exported with {package} {recorded}, but {installed} is installed.")
    return messages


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
    bundle = load_bundle(model_path)
    frame = pd.read_csv(csv_path, encoding_errors="replace")
    return score_features(prepare_features(frame, bundle["features"]), bundle)
