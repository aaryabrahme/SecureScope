from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
)

from anomaly.detector import (
    CURRENT_IF_NAME,
    IMPROVED_IF_NAME,
    LOF_NAME,
    RULES_BASELINE_NAME,
    build_improved_if_model,
    build_lof_pipeline,
    compute_rules_baseline_scores,
    predict_with_threshold,
    score_anomaly_model,
    train_model,
)
from anomaly.features import (
    assert_no_forbidden_columns,
    build_features,
    compute_causal_behavioral_features,
    compute_dataset_fingerprint,
    load_dataset,
)
from anomaly.model_manager import save_model_bundle
from config import (
    ACCESS_LOG_PATH,
    EVALUATION_REPORT_PATH,
    MAX_ALERTS_PER_DAY,
    TRAIN_SPLIT_RATIO,
    VAL_SPLIT_RATIO,
)
from logger import logger


CANDIDATE_BEHAVIORAL_FEATURE_SETS: tuple[str, ...] = (
    "behavioral_emp",
    "behavioral_dept",
    "behavioral_full",
)

IMPROVED_IF_GRID: list[dict[str, Any]] = [
    {"n_estimators": 200, "max_samples": 256, "max_features": 0.7},
    {"n_estimators": 200, "max_samples": 512, "max_features": 0.8},
    {"n_estimators": 300, "max_samples": 512, "max_features": 1.0},
    {"n_estimators": 300, "max_samples": "auto", "max_features": 0.8},
]

LOF_GRID: list[dict[str, Any]] = [
    {"n_neighbors": 20, "metric": "minkowski"},
    {"n_neighbors": 35, "metric": "minkowski"},
    {"n_neighbors": 50, "metric": "minkowski"},
]


@dataclass
class CandidateResult:
    """Frozen model configuration selected strictly on validation data."""

    model_name: str
    feature_set: str
    feature_columns: list[str]
    hyperparameters: dict[str, Any]
    estimator: Any
    threshold: float
    cap_met: bool
    validation_metrics: dict[str, Any]


def time_based_split(
    df: pd.DataFrame,
    train_ratio: float = TRAIN_SPLIT_RATIO,
    val_ratio: float = VAL_SPLIT_RATIO,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Split a dataframe chronologically by calendar day into train, validation, and test.

    Guarantees zero calendar-day overlap across splits and strict temporal ordering:
    ``max(train.timestamp) < min(val.timestamp)`` and ``max(val.timestamp) < min(test.timestamp)``.
    """
    if "timestamp" not in df.columns:
        raise ValueError("Column 'timestamp' is required for time-based splitting.")
    if not (0.0 < train_ratio < 1.0) or not (0.0 < val_ratio < 1.0) or (train_ratio + val_ratio >= 1.0):
        raise ValueError("train_ratio and val_ratio must be positive and sum to < 1.0.")

    sorted_df = df.copy()
    sorted_df["_parsed_ts"] = pd.to_datetime(sorted_df["timestamp"], errors="raise")
    sorted_df = sorted_df.sort_values("_parsed_ts", kind="mergesort").reset_index(drop=True)
    days = sorted_df["_parsed_ts"].dt.normalize()
    unique_days = sorted(days.unique())

    if len(unique_days) < 3:
        raise ValueError(f"Need at least 3 distinct calendar days for 3-way split, got {len(unique_days)}.")

    train_end_idx = max(1, int(math.floor(len(unique_days) * train_ratio)))
    val_end_idx = max(train_end_idx + 1, int(math.floor(len(unique_days) * (train_ratio + val_ratio))))
    val_end_idx = min(val_end_idx, len(unique_days) - 1)

    train_days = set(unique_days[:train_end_idx])
    val_days = set(unique_days[train_end_idx:val_end_idx])
    test_days = set(unique_days[val_end_idx:])

    train_df = sorted_df[days.isin(train_days)].drop(columns=["_parsed_ts"]).copy()
    val_df = sorted_df[days.isin(val_days)].drop(columns=["_parsed_ts"]).copy()
    test_df = sorted_df[days.isin(test_days)].drop(columns=["_parsed_ts"]).copy()

    def _split_info(part: pd.DataFrame, day_set: set[Any]) -> dict[str, Any]:
        return {
            "start_date": pd.Timestamp(min(day_set)).strftime("%Y-%m-%d"),
            "end_date": pd.Timestamp(max(day_set)).strftime("%Y-%m-%d"),
            "num_days": len(day_set),
            "rows": int(len(part)),
            "anomalies": int(part["is_anomaly"].sum()) if "is_anomaly" in part.columns else 0,
            "anomaly_rate": round(float(part["is_anomaly"].mean()), 6) if len(part) and "is_anomaly" in part.columns else 0.0,
        }

    metadata = {
        "strategy": "calendar_day_chronological",
        "train_ratio": train_ratio,
        "val_ratio": val_ratio,
        "test_ratio": round(1.0 - train_ratio - val_ratio, 4),
        "train": _split_info(train_df, train_days),
        "validation": _split_info(val_df, val_days),
        "test": _split_info(test_df, test_days),
    }

    return train_df, val_df, test_df, metadata


def _safe_average_precision(y_true: np.ndarray, scores: np.ndarray) -> float | None:
    if len(y_true) == 0 or len(np.unique(y_true)) < 2:
        return None
    return round(float(average_precision_score(y_true, scores)), 6)


def select_threshold_on_validation(
    y_val: np.ndarray,
    scores_val: np.ndarray,
    val_num_days: int,
    max_alerts_per_day: float = MAX_ALERTS_PER_DAY,
) -> tuple[float, bool]:
    """Select the score threshold maximizing F1 on validation with alerts/day <= cap.

    Scores are oriented so HIGHER values are more anomalous. If no candidate threshold
    satisfies the alert budget with at least one positive prediction, falls back to the
    highest-precision/lowest-alert threshold within budget (or unconstrained F1 if all
    non-empty alert sets exceed the cap).
    """
    y_arr = np.asarray(y_val, dtype=int)
    s_arr = np.asarray(scores_val, dtype=np.float64)
    days = max(1, int(val_num_days))

    if len(y_arr) == 0:
        return 0.0, True

    max_alerts_total = math.floor(float(max_alerts_per_day) * days + 1e-9)

    if len(np.unique(y_arr)) < 2:
        # Degenerate validation labels: pick threshold above max score to avoid flooding.
        return float(np.max(s_arr)) + 1e-6, True

    _, _, thresholds = precision_recall_curve(y_arr, s_arr)
    candidate_thresholds = np.unique(thresholds)

    best_capped: tuple[float, float, float, float] | None = None  # (f1, precision, -alerts, thr)
    best_uncapped: tuple[float, float, float, float] | None = None

    for thr in candidate_thresholds:
        preds = (s_arr >= thr).astype(int)
        alerts = int(preds.sum())
        tp = int(((preds == 1) & (y_arr == 1)).sum())
        fp = alerts - tp
        fn = int(((preds == 0) & (y_arr == 1)).sum())

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

        key = (f1, precision, -float(alerts), float(thr))
        if best_uncapped is None or key > best_uncapped:
            best_uncapped = key

        if alerts <= max_alerts_total:
            if best_capped is None or key > best_capped:
                best_capped = key

    if best_capped is not None:
        return float(best_capped[3]), True
    assert best_uncapped is not None
    return float(best_uncapped[3]), False


def evaluate_predictions(
    split_df: pd.DataFrame,
    scores: np.ndarray,
    threshold: float,
    num_days: int,
    all_scenarios: list[str] | None = None,
) -> dict[str, Any]:
    """Compute precision, recall, F1, PR-AUC, alerts/day, confusion matrix, and per-scenario stats."""
    y_true = split_df["is_anomaly"].to_numpy(dtype=int)
    s_arr = np.asarray(scores, dtype=np.float64)
    y_pred = predict_with_threshold(s_arr, threshold)
    days = max(1, int(num_days))

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    alerts_total = int(tp + fp)
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = float(2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    pr_auc = _safe_average_precision(y_true, s_arr)

    by_scenario: dict[str, dict[str, Any]] = {}
    if "scenario" in split_df.columns:
        scenario_names = sorted(set(all_scenarios or []) | set(split_df["scenario"].astype(str).unique()))
        sc_series = split_df["scenario"].astype(str).to_numpy()
        for sc_name in scenario_names:
            mask = sc_series == sc_name
            count = int(mask.sum())
            flagged = int(y_pred[mask].sum()) if count > 0 else 0
            is_attack = bool(y_true[mask].max() == 1) if count > 0 else None
            rate = round(float(flagged / count), 4) if count > 0 else None
            by_scenario[sc_name] = {
                "count": count,
                "is_anomaly": is_attack,
                "flagged": flagged,
                "rate": rate,
                "metric": (
                    "recall" if is_attack is True
                    else "false_positive_rate" if is_attack is False
                    else None
                ),
                "alerts_per_day": round(float(flagged / days), 4),
            }

    return {
        "threshold": round(float(threshold), 6),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
        "alerts_total": alerts_total,
        "alerts_per_day": round(float(alerts_total / days), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "by_scenario": by_scenario,
    }


def _selection_sort_key(metrics: dict[str, Any]) -> tuple[float, float, float]:
    """Validation-only ranking key: highest PR-AUC, then F1, then fewest alerts/day."""
    pr_auc = metrics["pr_auc"] if metrics["pr_auc"] is not None else -1.0
    f1 = metrics["f1"]
    neg_alerts = -metrics["alerts_per_day"]
    return (float(pr_auc), float(f1), float(neg_alerts))


def _prepare_split_feature_matrices(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    feature_sets: tuple[str, ...],
) -> dict[str, tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, list[str]]]:
    """Compute strictly past-only features in chronological order and align columns to train only."""
    combined = pd.concat([train_df, val_df, test_df], axis=0, ignore_index=True)
    n_train = len(train_df)
    n_val = len(val_df)

    # Zero target labels are ever passed into feature builders.
    label_free = combined.drop(columns=["scenario", "is_anomaly"], errors="ignore")
    causal_cache = compute_causal_behavioral_features(label_free)

    matrices: dict[str, tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, list[str]]] = {}
    for fs_name in feature_sets:
        # Derive one-hot schema strictly from train rows to prevent unseen-category leakage.
        train_slice = label_free.iloc[:n_train]
        train_causal = causal_cache.iloc[:n_train]
        X_train = build_features(train_slice, feature_set=fs_name, causal_cache=train_causal)
        feature_cols = list(X_train.columns)
        assert_no_forbidden_columns(feature_cols)

        X_all = build_features(
            label_free,
            feature_set=fs_name,
            reference_columns=feature_cols,
            causal_cache=causal_cache,
        )
        X_val = X_all.iloc[n_train : n_train + n_val].reset_index(drop=True)
        X_test = X_all.iloc[n_train + n_val :].reset_index(drop=True)
        X_train = X_train.reset_index(drop=True)

        matrices[fs_name] = (X_train, X_val, X_test, feature_cols)

    return matrices


def _select_best_rules_baseline(
    val_df: pd.DataFrame,
    val_days: int,
    max_alerts_per_day: float,
    all_scenarios: list[str],
) -> CandidateResult:
    scores_val = compute_rules_baseline_scores(val_df)
    y_val = val_df["is_anomaly"].to_numpy(dtype=int)
    threshold, cap_met = select_threshold_on_validation(y_val, scores_val, val_days, max_alerts_per_day)
    val_metrics = evaluate_predictions(val_df, scores_val, threshold, val_days, all_scenarios)
    val_metrics["alert_cap_met"] = cap_met
    return CandidateResult(
        model_name=RULES_BASELINE_NAME,
        feature_set="rules_only",
        feature_columns=[],
        hyperparameters={"max_alerts_per_day": max_alerts_per_day},
        estimator=None,
        threshold=threshold,
        cap_met=cap_met,
        validation_metrics=val_metrics,
    )


def _select_best_current_if(
    X_train: pd.DataFrame,
    X_val: pd.DataFrame,
    val_df: pd.DataFrame,
    val_days: int,
    feature_cols: list[str],
    max_alerts_per_day: float,
    all_scenarios: list[str],
) -> tuple[CandidateResult, dict[str, Any]]:
    model = train_model(X_train)
    scores_val = score_anomaly_model(model, X_val, CURRENT_IF_NAME)
    y_val = val_df["is_anomaly"].to_numpy(dtype=int)

    # Validation-tuned operating point (fair comparison with other candidates).
    threshold, cap_met = select_threshold_on_validation(y_val, scores_val, val_days, max_alerts_per_day)
    val_metrics = evaluate_predictions(val_df, scores_val, threshold, val_days, all_scenarios)
    val_metrics["alert_cap_met"] = cap_met

    # Legacy fixed contamination=0.05 operating point (model.predict() == -1 corresponds to decision_function < 0 => -df > 0).
    legacy_threshold = 0.0
    legacy_val_metrics = evaluate_predictions(val_df, scores_val, legacy_threshold, val_days, all_scenarios)

    candidate = CandidateResult(
        model_name=CURRENT_IF_NAME,
        feature_set="baseline",
        feature_columns=feature_cols,
        hyperparameters={"n_estimators": 100, "contamination": 0.05, "random_state": 42},
        estimator=model,
        threshold=threshold,
        cap_met=cap_met,
        validation_metrics=val_metrics,
    )
    return candidate, legacy_val_metrics


def _select_best_improved_if(
    matrices: dict[str, tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, list[str]]],
    val_df: pd.DataFrame,
    val_days: int,
    max_alerts_per_day: float,
    all_scenarios: list[str],
) -> tuple[CandidateResult, list[dict[str, Any]]]:
    y_val = val_df["is_anomaly"].to_numpy(dtype=int)
    trials: list[dict[str, Any]] = []
    best: CandidateResult | None = None

    for fs_name in CANDIDATE_BEHAVIORAL_FEATURE_SETS:
        X_train, X_val, _, feature_cols = matrices[fs_name]
        for params in IMPROVED_IF_GRID:
            model = build_improved_if_model(**params, contamination="auto", random_state=42)
            model.fit(X_train)
            scores_val = score_anomaly_model(model, X_val, IMPROVED_IF_NAME)
            threshold, cap_met = select_threshold_on_validation(y_val, scores_val, val_days, max_alerts_per_day)
            val_metrics = evaluate_predictions(val_df, scores_val, threshold, val_days, all_scenarios)
            val_metrics["alert_cap_met"] = cap_met

            trials.append({
                "feature_set": fs_name,
                "hyperparameters": dict(params),
                "pr_auc": val_metrics["pr_auc"],
                "f1": val_metrics["f1"],
                "precision": val_metrics["precision"],
                "recall": val_metrics["recall"],
                "alerts_per_day": val_metrics["alerts_per_day"],
                "threshold": val_metrics["threshold"],
            })

            cand = CandidateResult(
                model_name=IMPROVED_IF_NAME,
                feature_set=fs_name,
                feature_columns=feature_cols,
                hyperparameters={**params, "contamination": "auto", "random_state": 42},
                estimator=model,
                threshold=threshold,
                cap_met=cap_met,
                validation_metrics=val_metrics,
            )
            if best is None or _selection_sort_key(val_metrics) > _selection_sort_key(best.validation_metrics):
                best = cand

    assert best is not None
    return best, trials


def _select_best_lof(
    matrices: dict[str, tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, list[str]]],
    val_df: pd.DataFrame,
    val_days: int,
    max_alerts_per_day: float,
    all_scenarios: list[str],
) -> tuple[CandidateResult, list[dict[str, Any]]]:
    y_val = val_df["is_anomaly"].to_numpy(dtype=int)
    trials: list[dict[str, Any]] = []
    best: CandidateResult | None = None

    for fs_name in CANDIDATE_BEHAVIORAL_FEATURE_SETS:
        X_train, X_val, _, feature_cols = matrices[fs_name]
        for params in LOF_GRID:
            if params["n_neighbors"] >= len(X_train):
                continue
            pipeline = build_lof_pipeline(**params, contamination="auto")
            pipeline.fit(X_train)
            scores_val = score_anomaly_model(pipeline, X_val, LOF_NAME)
            threshold, cap_met = select_threshold_on_validation(y_val, scores_val, val_days, max_alerts_per_day)
            val_metrics = evaluate_predictions(val_df, scores_val, threshold, val_days, all_scenarios)
            val_metrics["alert_cap_met"] = cap_met

            trials.append({
                "feature_set": fs_name,
                "hyperparameters": dict(params),
                "pr_auc": val_metrics["pr_auc"],
                "f1": val_metrics["f1"],
                "precision": val_metrics["precision"],
                "recall": val_metrics["recall"],
                "alerts_per_day": val_metrics["alerts_per_day"],
                "threshold": val_metrics["threshold"],
            })

            cand = CandidateResult(
                model_name=LOF_NAME,
                feature_set=fs_name,
                feature_columns=feature_cols,
                hyperparameters={**params, "scaler": "RobustScaler", "novelty": True, "contamination": "auto"},
                estimator=pipeline,
                threshold=threshold,
                cap_met=cap_met,
                validation_metrics=val_metrics,
            )
            if best is None or _selection_sort_key(val_metrics) > _selection_sort_key(best.validation_metrics):
                best = cand

    assert best is not None
    return best, trials


def save_evaluation_report(report: dict[str, Any], output_path: Path = EVALUATION_REPORT_PATH) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    logger.info("Evaluation report saved: %s", output_path)
    return output_path


def evaluate_and_select_model(
    df: pd.DataFrame | None = None,
    *,
    dataset_fingerprint: str | None = None,
    train_ratio: float = TRAIN_SPLIT_RATIO,
    val_ratio: float = VAL_SPLIT_RATIO,
    max_alerts_per_day: float = MAX_ALERTS_PER_DAY,
    save_report: bool = True,
    save_bundle: bool = True,
    report_path: Path = EVALUATION_REPORT_PATH,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run full time-split comparison, select features/thresholds on validation only, evaluate once on test.

    Returns ``(evaluation_report, saved_or_in_memory_bundle)``.
    """
    if df is None:
        df = load_dataset(ACCESS_LOG_PATH)
        if dataset_fingerprint is None:
            dataset_fingerprint = compute_dataset_fingerprint(ACCESS_LOG_PATH)
    elif dataset_fingerprint is None:
        dataset_fingerprint = compute_dataset_fingerprint(df)

    all_scenarios = sorted(df["scenario"].astype(str).unique()) if "scenario" in df.columns else []

    train_df, val_df, test_df, split_meta = time_based_split(
        df, train_ratio=train_ratio, val_ratio=val_ratio
    )
    val_days = split_meta["validation"]["num_days"]
    test_days = split_meta["test"]["num_days"]

    feature_sets = ("baseline", *CANDIDATE_BEHAVIORAL_FEATURE_SETS)
    matrices = _prepare_split_feature_matrices(train_df, val_df, test_df, feature_sets)

    # ---- PHASE 1: Fit on train ONLY; select features, hyperparameters & thresholds on validation ONLY ----
    rules_cand = _select_best_rules_baseline(val_df, val_days, max_alerts_per_day, all_scenarios)

    X_tr_base, X_va_base, _, cols_base = matrices["baseline"]
    curr_if_cand, curr_if_legacy_val = _select_best_current_if(
        X_tr_base, X_va_base, val_df, val_days, cols_base, max_alerts_per_day, all_scenarios
    )

    imp_if_cand, imp_if_trials = _select_best_improved_if(
        matrices, val_df, val_days, max_alerts_per_day, all_scenarios
    )

    lof_cand, lof_trials = _select_best_lof(
        matrices, val_df, val_days, max_alerts_per_day, all_scenarios
    )

    candidates = [rules_cand, curr_if_cand, imp_if_cand, lof_cand]
    chosen = max(candidates, key=lambda c: _selection_sort_key(c.validation_metrics))

    # ---- PHASE 2: Freeze all choices, then evaluate ONCE on test ----
    model_results: dict[str, dict[str, Any]] = {}
    for cand in candidates:
        if cand.model_name == RULES_BASELINE_NAME:
            test_scores = compute_rules_baseline_scores(test_df)
        else:
            _, _, X_test, _ = matrices[cand.feature_set]
            test_scores = score_anomaly_model(cand.estimator, X_test, cand.model_name)

        test_metrics = evaluate_predictions(test_df, test_scores, cand.threshold, test_days, all_scenarios)
        entry: dict[str, Any] = {
            "model_name": cand.model_name,
            "feature_set": cand.feature_set,
            "features_count": len(cand.feature_columns),
            "feature_columns": list(cand.feature_columns),
            "hyperparameters": cand.hyperparameters,
            "selected_threshold": round(float(cand.threshold), 6),
            "alert_cap_met_on_validation": cand.cap_met,
            "validation": cand.validation_metrics,
            "test": test_metrics,
        }

        if cand.model_name == CURRENT_IF_NAME:
            legacy_test = evaluate_predictions(test_df, test_scores, 0.0, test_days, all_scenarios)
            entry["legacy_fixed_threshold"] = {
                "threshold": 0.0,
                "note": "Original IsolationForest(contamination=0.05) predict() == -1 boundary",
                "validation": curr_if_legacy_val,
                "test": legacy_test,
            }

        model_results[cand.model_name] = entry

    chosen_entry = model_results[chosen.model_name]
    report: dict[str, Any] = {
        "evaluated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "dataset_fingerprint": dataset_fingerprint,
        "dataset_size": int(len(df)),
        "forbidden_columns_excluded": ["scenario", "is_anomaly", "employee_id", "file_name", "timestamp", "department"],
        "evaluation_note": (
            "Model, feature set, hyperparameters, and decision thresholds were selected using validation ONLY, "
            "then evaluated once on the held-out chronological test period. "
            "All evaluation metrics reported here are from the frozen train-only models; "
            "dashboard counts across all dates are operational risk indicators, NOT evaluation results."
        ),
        "selection_policy": {
            "primary_metric": "validation_pr_auc",
            "tie_breakers": ["validation_f1", "lowest_validation_alerts_per_day"],
            "threshold_objective": f"maximize validation F1 with alerts_per_day <= {max_alerts_per_day}",
            "max_alerts_per_day": max_alerts_per_day,
        },
        "splits": split_meta,
        "chosen_model": {
            "model_name": chosen.model_name,
            "feature_set": chosen.feature_set,
            "features_count": len(chosen.feature_columns),
            "threshold": round(float(chosen.threshold), 6),
            "hyperparameters": chosen.hyperparameters,
            "validation_metrics": {
                k: v for k, v in chosen_entry["validation"].items() if k != "by_scenario"
            },
            "test_metrics": {
                k: v for k, v in chosen_entry["test"].items() if k != "by_scenario"
            },
        },
        "models": model_results,
        "validation_search_trials": {
            IMPROVED_IF_NAME: imp_if_trials,
            LOF_NAME: lof_trials,
        },
    }

    if save_report:
        save_evaluation_report(report, output_path=report_path)

    if save_bundle:
        bundle = save_model_bundle(
            estimator=chosen.estimator,
            model_name=chosen.model_name,
            feature_set=chosen.feature_set,
            feature_columns=chosen.feature_columns,
            threshold=chosen.threshold,
            dataset_fingerprint=dataset_fingerprint,
            train_end_date=split_meta["train"]["end_date"],
            hyperparameters=chosen.hyperparameters,
            validation_metrics={
                k: v for k, v in chosen_entry["validation"].items() if k != "by_scenario"
            },
            test_metrics={
                k: v for k, v in chosen_entry["test"].items() if k != "by_scenario"
            },
        )
    else:
        bundle = {
            "model_name": chosen.model_name,
            "feature_set": chosen.feature_set,
            "feature_columns": chosen.feature_columns,
            "threshold": float(chosen.threshold),
            "estimator": chosen.estimator,
            "hyperparameters": chosen.hyperparameters,
            "dataset_fingerprint": dataset_fingerprint,
            "train_end_date": split_meta["train"]["end_date"],
            "validation_metrics": chosen_entry["validation"],
            "test_metrics": chosen_entry["test"],
        }

    return report, bundle


def print_evaluation_summary(report: dict[str, Any]) -> None:
    splits = report["splits"]
    print("\n" + "=" * 88)
    print("SecureScope Leak-Free Anomaly Detection Evaluation (Time-Based Split)")
    print("=" * 88)
    for name in ("train", "validation", "test"):
        s = splits[name]
        print(
            f"  {name.capitalize():10s}: {s['start_date']} .. {s['end_date']} "
            f"({s['num_days']:2d} days | {s['rows']:5d} events | {s['anomalies']:3d} anomalies)"
        )

    print("\nTest Set Comparison (chosen on Validation ONLY; evaluated once on Test):")
    print("-" * 88)
    print(f"{'Model':30s} {'Features':16s} {'Prec':>6s} {'Recall':>6s} {'F1':>6s} {'PR-AUC':>7s} {'Alt/Day':>8s} {'Thr':>8s}")
    print("-" * 88)
    for model_name, entry in report["models"].items():
        t = entry["test"]
        marker = " *" if model_name == report["chosen_model"]["model_name"] else ""
        pr = f"{t['pr_auc']:.4f}" if t["pr_auc"] is not None else "   N/A"
        print(
            f"{(model_name + marker):30s} {entry['feature_set']:16s} "
            f"{t['precision']:6.4f} {t['recall']:6.4f} {t['f1']:6.4f} {pr:>7s} "
            f"{t['alerts_per_day']:8.2f} {t['threshold']:8.4f}"
        )
        if "legacy_fixed_threshold" in entry:
            lt = entry["legacy_fixed_threshold"]["test"]
            lpr = f"{lt['pr_auc']:.4f}" if lt["pr_auc"] is not None else "   N/A"
            print(
                f"{'  (legacy fixed thr=0.0)':30s} {entry['feature_set']:16s} "
                f"{lt['precision']:6.4f} {lt['recall']:6.4f} {lt['f1']:6.4f} {lpr:>7s} "
                f"{lt['alerts_per_day']:8.2f} {lt['threshold']:8.4f}"
            )

    chosen = report["chosen_model"]
    print("-" * 88)
    print(f"* Chosen model (by validation PR-AUC): {chosen['model_name']} | feature_set={chosen['feature_set']} | threshold={chosen['threshold']}")

    print("\nTest Per-Scenario Breakdown (Chosen Model):")
    print("-" * 88)
    chosen_sc = report["models"][chosen["model_name"]]["test"]["by_scenario"]
    print(f"{'Scenario':28s} {'Type':8s} {'Count':>6s} {'Flagged':>8s} {'Rate':>8s} {'Metric':>20s}")
    for sc_name, sc in chosen_sc.items():
        sc_type = "ANOMALY" if sc["is_anomaly"] else "BENIGN" if sc["is_anomaly"] is False else "NONE"
        rate_str = f"{sc['rate']:.4f}" if sc["rate"] is not None else "N/A"
        metric_str = sc["metric"] or "N/A"
        print(f"{sc_name:28s} {sc_type:8s} {sc['count']:6d} {sc['flagged']:8d} {rate_str:>8s} {metric_str:>20s}")


def evaluate_model() -> dict[str, Any]:
    """CLI entrypoint to run evaluation, save tracked report, and persist winning model bundle."""
    report, _ = evaluate_and_select_model(save_report=True, save_bundle=True)
    print_evaluation_summary(report)
    print(f"\nEvaluation report saved: {EVALUATION_REPORT_PATH}")
    return report


if __name__ == "__main__":
    evaluate_model()
