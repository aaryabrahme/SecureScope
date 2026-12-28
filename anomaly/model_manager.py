from __future__ import annotations

import json
import math
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib

from anomaly.detector import RULES_BASELINE_NAME
from anomaly.features import assert_no_forbidden_columns
from config import (
    FEATURE_SCHEMA_PATH,
    FEATURE_VERSION,
    LEGACY_MODEL_FILES,
    MODEL_ARTIFACT_VERSION,
    MODEL_BUNDLE_PATH,
    MODEL_METADATA_PATH,
    MODEL_PATH,
)
from logger import logger


FEATURE_PATH = FEATURE_SCHEMA_PATH


def remove_legacy_model_artifacts(paths: tuple[Path, ...] = LEGACY_MODEL_FILES) -> list[Path]:
    """Delete legacy unversioned model artifacts so they cannot be loaded accidentally."""
    removed: list[Path] = []
    for path in paths:
        if path.exists():
            try:
                path.unlink()
                removed.append(path)
                logger.info("Removed legacy model artifact: %s", path)
            except OSError as error:
                logger.warning("Could not remove legacy artifact %s: %s", path, error)
    return removed


def save_model_bundle(
    *,
    estimator: Any,
    model_name: str,
    feature_set: str,
    feature_columns: list[str],
    threshold: float,
    dataset_fingerprint: str,
    train_end_date: str,
    hyperparameters: dict[str, Any] | None = None,
    validation_metrics: dict[str, Any] | None = None,
    test_metrics: dict[str, Any] | None = None,
    bundle_path: Path = MODEL_BUNDLE_PATH,
    metadata_path: Path = MODEL_METADATA_PATH,
    cleanup_legacy: bool = True,
) -> dict[str, Any]:
    """Save a versioned, fingerprinted model bundle and matching JSON metadata manifest."""
    assert_no_forbidden_columns(feature_columns)
    if not math.isfinite(float(threshold)):
        raise ValueError(f"Model threshold must be finite, got {threshold!r}.")

    metadata: dict[str, Any] = {
        "artifact_version": MODEL_ARTIFACT_VERSION,
        "model_name": str(model_name),
        "model_type": type(estimator).__name__ if estimator is not None else RULES_BASELINE_NAME,
        "feature_set": str(feature_set),
        "feature_version": FEATURE_VERSION,
        "feature_columns": list(feature_columns),
        "threshold": float(threshold),
        "score_direction": "higher_is_more_anomalous",
        "dataset_fingerprint": str(dataset_fingerprint),
        "train_end_date": str(train_end_date),
        "trained_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hyperparameters": dict(hyperparameters or {}),
        "validation_metrics": dict(validation_metrics or {}),
        "test_metrics": dict(test_metrics or {}),
    }

    bundle: dict[str, Any] = {
        **metadata,
        "estimator": estimator,
    }

    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(bundle, bundle_path)
    with metadata_path.open("w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)

    logger.info("Model bundle saved: %s (model=%s, feature_set=%s)", bundle_path, model_name, feature_set)
    logger.info("Model metadata saved: %s", metadata_path)

    if cleanup_legacy:
        remove_legacy_model_artifacts()

    return bundle


def validate_model_bundle(
    bundle: Any,
    *,
    expected_dataset_fingerprint: str | None = None,
    expected_feature_set: str | None = None,
    expected_feature_columns: list[str] | None = None,
) -> tuple[bool, str]:
    """Validate that a loaded bundle is current, complete, leak-free, and not stale."""
    if not isinstance(bundle, dict):
        return False, "bundle is not a dictionary"

    if bundle.get("artifact_version") != MODEL_ARTIFACT_VERSION:
        return (
            False,
            f"artifact_version mismatch ({bundle.get('artifact_version')!r} != {MODEL_ARTIFACT_VERSION!r})",
        )

    if bundle.get("feature_version") != FEATURE_VERSION:
        return (
            False,
            f"feature_version mismatch ({bundle.get('feature_version')!r} != {FEATURE_VERSION!r})",
        )

    model_name = bundle.get("model_name")
    if not isinstance(model_name, str) or not model_name:
        return False, "missing model_name"

    feature_set = bundle.get("feature_set")
    if not isinstance(feature_set, str) or not feature_set:
        return False, "missing feature_set"

    if expected_feature_set is not None and feature_set != expected_feature_set:
        return False, f"feature_set mismatch ({feature_set!r} != {expected_feature_set!r})"

    feature_columns = bundle.get("feature_columns")
    if not isinstance(feature_columns, list) or (model_name != RULES_BASELINE_NAME and not feature_columns):
        return False, "missing or invalid feature_columns"

    try:
        assert_no_forbidden_columns(feature_columns)
    except ValueError as error:
        return False, str(error)

    if expected_feature_columns is not None and list(feature_columns) != list(expected_feature_columns):
        return False, "feature_columns do not match expected schema"

    threshold = bundle.get("threshold")
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or not math.isfinite(float(threshold)):
        return False, f"invalid threshold {threshold!r}"

    if expected_dataset_fingerprint is not None:
        actual_fp = bundle.get("dataset_fingerprint")
        if actual_fp != expected_dataset_fingerprint:
            return False, f"dataset_fingerprint mismatch ({actual_fp!r} != {expected_dataset_fingerprint!r})"

    estimator = bundle.get("estimator")
    if model_name != RULES_BASELINE_NAME and (estimator is None or not hasattr(estimator, "decision_function")):
        return False, "estimator missing decision_function"

    return True, "ok"


def load_model_bundle(
    *,
    expected_dataset_fingerprint: str | None = None,
    expected_feature_set: str | None = None,
    expected_feature_columns: list[str] | None = None,
    bundle_path: Path = MODEL_BUNDLE_PATH,
    metadata_path: Path = MODEL_METADATA_PATH,
) -> dict[str, Any] | None:
    """Load and validate the current versioned model bundle; reject any stale artifact.

    Never falls back to legacy ``isolation_forest.pkl`` or ``feature_schema.pkl``.
    """
    if not bundle_path.exists():
        logger.info("No versioned model bundle found at %s.", bundle_path)
        return None

    try:
        bundle = joblib.load(bundle_path)
    except Exception as error:
        logger.warning("Failed loading model bundle %s: %s", bundle_path, error)
        return None

    is_valid, reason = validate_model_bundle(
        bundle,
        expected_dataset_fingerprint=expected_dataset_fingerprint,
        expected_feature_set=expected_feature_set,
        expected_feature_columns=expected_feature_columns,
    )
    if not is_valid:
        logger.warning("Rejecting stale/invalid model bundle %s: %s", bundle_path, reason)
        return None

    if metadata_path.exists():
        try:
            with metadata_path.open(encoding="utf-8") as handle:
                manifest = json.load(handle)
            if (
                manifest.get("artifact_version") != bundle.get("artifact_version")
                or manifest.get("model_name") != bundle.get("model_name")
                or manifest.get("dataset_fingerprint") != bundle.get("dataset_fingerprint")
                or manifest.get("feature_version") != bundle.get("feature_version")
            ):
                logger.warning("Rejecting model bundle because metadata manifest disagrees.")
                return None
        except Exception as error:
            logger.warning("Rejecting model bundle because metadata manifest is unreadable: %s", error)
            return None

    logger.info(
        "Loaded validated model bundle | model=%s feature_set=%s threshold=%.6f",
        bundle["model_name"],
        bundle["feature_set"],
        bundle["threshold"],
    )
    return bundle


def load_model_metadata(metadata_path: Path = MODEL_METADATA_PATH) -> dict[str, Any]:
    """Load saved model metadata JSON if available and current."""
    if not metadata_path.exists():
        return {}
    try:
        with metadata_path.open(encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict) or data.get("artifact_version") != MODEL_ARTIFACT_VERSION:
            return {}
        return data
    except Exception as error:
        logger.warning("Failed reading model metadata %s: %s", metadata_path, error)
        return {}


def save_model(model: Any, feature_columns: list[str]) -> None:
    """Deprecated legacy helper kept only to avoid hard import errors."""
    assert_no_forbidden_columns(feature_columns)
    logger.warning("save_model() is deprecated; use save_model_bundle() instead.")
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(list(feature_columns), FEATURE_PATH)


def load_model() -> None:
    """Deprecated legacy loader disabled to guarantee no stale bare model is loaded."""
    logger.warning("load_model() is disabled to prevent loading stale legacy artifacts; use load_model_bundle().")
    return None


def load_feature_schema() -> None:
    """Deprecated legacy schema loader disabled to guarantee no stale schema is loaded."""
    logger.warning("load_feature_schema() is disabled to prevent loading stale legacy schemas; use load_model_bundle().")
    return None
