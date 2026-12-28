from __future__ import annotations

import pandas as pd

from anomaly.detector import (
    RULES_BASELINE_NAME,
    add_scored_predictions,
    score_anomaly_model,
)
from anomaly.evaluate import evaluate_and_select_model
from anomaly.features import (
    assert_no_forbidden_columns,
    build_features,
    compute_dataset_fingerprint,
    load_dataset,
)
from anomaly.model_manager import load_model_bundle
from anomaly.risk import calculate_risk
from config import ACCESS_LOG_PATH
from logger import logger


def run_pipeline(
    *,
    force_retrain: bool = False,
    df: pd.DataFrame | None = None,
    dataset_fingerprint: str | None = None,
) -> pd.DataFrame:
    """Execute the leak-free anomaly detection pipeline.

    Uses ONLY the validated, versioned model bundle trained strictly on the
    chronological ``train`` split (never loads stale/legacy pickles). Scores all
    events using strictly past-only causal features.

    Note: Operational risk scores and anomaly counts across all dates in the
    returned DataFrame are monitoring indicators, NOT evaluation results.
    """
    if df is None:
        logger.info("Loading dataset...")
        df = load_dataset(ACCESS_LOG_PATH)
        if dataset_fingerprint is None:
            dataset_fingerprint = compute_dataset_fingerprint(ACCESS_LOG_PATH)
    elif dataset_fingerprint is None:
        dataset_fingerprint = compute_dataset_fingerprint(df)

    bundle = None
    if not force_retrain:
        logger.info("Loading validated model bundle...")
        bundle = load_model_bundle(expected_dataset_fingerprint=dataset_fingerprint)

    if bundle is None:
        logger.info("No valid up-to-date model bundle found; running time-split selection & training...")
        _, bundle = evaluate_and_select_model(
            df,
            dataset_fingerprint=dataset_fingerprint,
            save_report=True,
            save_bundle=True,
        )

    model_name = str(bundle["model_name"])
    feature_set = str(bundle["feature_set"])
    feature_columns = list(bundle["feature_columns"])
    threshold = float(bundle["threshold"])
    estimator = bundle["estimator"]

    assert_no_forbidden_columns(feature_columns)

    logger.info(
        "Scoring events | model=%s feature_set=%s threshold=%.6f",
        model_name,
        feature_set,
        threshold,
    )

    if model_name == RULES_BASELINE_NAME:
        scores = score_anomaly_model(None, None, model_name, raw_df=df)
    else:
        label_free = df.drop(columns=["scenario", "is_anomaly"], errors="ignore")
        X = build_features(
            label_free,
            feature_set=feature_set,
            reference_columns=feature_columns,
        )
        assert_no_forbidden_columns(X.columns)
        scores = score_anomaly_model(estimator, X, model_name, raw_df=df)

    df = add_scored_predictions(
        df,
        scores=scores,
        threshold=threshold,
        model_name=model_name,
        feature_set=feature_set,
    )

    logger.info("Calculating business risk scores...")
    risk_results = [calculate_risk(event) for _, event in df.iterrows()]

    df["risk_score"] = [result["risk_score"] for result in risk_results]
    df["severity"] = [result["severity"] for result in risk_results]
    df["reasons"] = [", ".join(result["reasons"]) for result in risk_results]

    logger.info("Pipeline completed successfully.")
    return df
