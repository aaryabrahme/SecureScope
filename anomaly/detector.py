from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from config import (
    ANOMALY_CONTAMINATION,
    ISOLATION_ESTIMATORS,
)
from constants import (
    AFTER_HOURS_SCORE,
    CRITICAL_FILE_SCORE,
    HIGH_VOLUME_ACCESS_SCORE,
    PERSONAL_DEVICE_SCORE,
    VPN_SCORE,
)
from logger import logger


RULES_BASELINE_NAME = "rules_baseline"
CURRENT_IF_NAME = "current_isolation_forest"
IMPROVED_IF_NAME = "improved_isolation_forest"
LOF_NAME = "local_outlier_factor"


def compute_rules_baseline_scores(df: pd.DataFrame) -> np.ndarray:
    """Compute continuous rule-based risk score using ONLY non-ML signals.

    Mirrors ``anomaly.risk.calculate_risk`` rule weights without ``risk_status``,
    ``scenario``, or ``is_anomaly`` to avoid circularity or label leakage.
    """
    n_rows = len(df)
    if n_rows == 0:
        return np.zeros(0, dtype=np.float64)

    scores = np.zeros(n_rows, dtype=np.float64)

    if "login_hour" in df.columns:
        hours = df["login_hour"].to_numpy(dtype=float)
        scores += np.where(hours < 6, AFTER_HOURS_SCORE, 0.0)

    if "device" in df.columns:
        scores += np.where(df["device"].astype(str).to_numpy() == "Personal", PERSONAL_DEVICE_SCORE, 0.0)

    if "location" in df.columns:
        scores += np.where(df["location"].astype(str).to_numpy() == "VPN", VPN_SCORE, 0.0)

    if "files_accessed" in df.columns:
        vol = df["files_accessed"].to_numpy(dtype=float)
        scores += np.where(vol > 100, HIGH_VOLUME_ACCESS_SCORE, 0.0)

    if "file_sensitivity" in df.columns:
        scores += np.where(df["file_sensitivity"].astype(str).to_numpy() == "CRITICAL", CRITICAL_FILE_SCORE, 0.0)

    return scores


def train_model(features: pd.DataFrame) -> IsolationForest:
    """Train the legacy Isolation Forest anomaly detection model."""
    logger.info(
        "Training Isolation Forest | Samples=%d Features=%d",
        features.shape[0],
        features.shape[1],
    )

    model = IsolationForest(
        n_estimators=ISOLATION_ESTIMATORS,
        contamination=ANOMALY_CONTAMINATION,
        random_state=42,
    )
    model.fit(features)

    logger.info("Model training completed.")
    return model


def build_improved_if_model(
    n_estimators: int = 300,
    max_samples: int | str = 512,
    max_features: float = 0.8,
    contamination: float | str = "auto",
    random_state: int = 42,
) -> IsolationForest:
    """Build an improved Isolation Forest configured for threshold-tuned scoring."""
    return IsolationForest(
        n_estimators=n_estimators,
        max_samples=max_samples,
        max_features=max_features,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
    )


def build_lof_pipeline(
    n_neighbors: int = 35,
    metric: str = "minkowski",
    contamination: float | str = "auto",
) -> Pipeline:
    """Build a train-only RobustScaler + LocalOutlierFactor(novelty=True) pipeline."""
    return Pipeline(
        steps=[
            ("scaler", RobustScaler()),
            (
                "lof",
                LocalOutlierFactor(
                    n_neighbors=n_neighbors,
                    metric=metric,
                    novelty=True,
                    contamination=contamination,
                    n_jobs=-1,
                ),
            ),
        ]
    )


def score_anomaly_model(
    estimator: Any,
    features: pd.DataFrame | None,
    model_name: str,
    raw_df: pd.DataFrame | None = None,
) -> np.ndarray:
    """Return 1D anomaly scores where HIGHER values mean MORE anomalous."""
    if model_name == RULES_BASELINE_NAME:
        if raw_df is None:
            raise ValueError("raw_df is required when scoring rules_baseline.")
        return compute_rules_baseline_scores(raw_df)

    if features is None:
        raise ValueError(f"features are required when scoring model {model_name!r}.")
    if len(features) == 0:
        return np.zeros(0, dtype=np.float64)

    decision_values = np.asarray(estimator.decision_function(features), dtype=np.float64)
    return -decision_values


def predict_with_threshold(scores: np.ndarray, threshold: float) -> np.ndarray:
    """Convert anomaly scores (higher = more anomalous) to binary predictions (1 = anomaly)."""
    return (np.asarray(scores, dtype=np.float64) >= float(threshold)).astype(int)


def detect_anomalies(
    model: IsolationForest,
    features: pd.DataFrame,
) -> list[int]:
    """Legacy prediction API returning -1 (anomaly) / 1 (normal)."""
    logger.info("Running anomaly detection...")
    predictions = model.predict(features)
    return predictions.tolist() if hasattr(predictions, "tolist") else list(predictions)


def add_predictions(
    df: pd.DataFrame,
    predictions: list[int],
) -> pd.DataFrame:
    """Add legacy anomaly predictions (-1 / 1) to dataset."""
    result = df.copy()
    result["risk_status"] = [
        "ANOMALY" if prediction == -1 else "NORMAL"
        for prediction in predictions
    ]
    return result


def add_scored_predictions(
    df: pd.DataFrame,
    scores: np.ndarray,
    threshold: float,
    model_name: str,
    feature_set: str,
) -> pd.DataFrame:
    """Attach continuous anomaly scores, binary risk_status, and model provenance."""
    result = df.copy()
    binary = predict_with_threshold(scores, threshold)
    result["anomaly_score"] = np.round(np.asarray(scores, dtype=np.float64), 6)
    result["anomaly_model"] = model_name
    result["anomaly_feature_set"] = feature_set
    result["anomaly_threshold"] = float(threshold)
    result["risk_status"] = [
        "ANOMALY" if pred == 1 else "NORMAL"
        for pred in binary
    ]
    return result
