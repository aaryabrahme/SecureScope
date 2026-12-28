from __future__ import annotations

import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from anomaly.detector import LOF_NAME, build_lof_pipeline
from anomaly.evaluate import evaluate_and_select_model, time_based_split
from anomaly.features import (
    DISALLOWED_FEATURE_COLUMNS,
    FEATURE_SETS,
    assert_no_forbidden_columns,
    build_features,
    compute_causal_behavioral_features,
)
from anomaly.generator import generate_dataset
from anomaly.model_manager import (
    load_model_bundle,
    save_model_bundle,
)
from config import FEATURE_VERSION, MODEL_ARTIFACT_VERSION


def _small_dataset(seed: int = 7) -> pd.DataFrame:
    return generate_dataset(total_events=None, num_employees=12, days=15, anomaly_rate=0.05, seed=seed)


def test_no_forbidden_columns_in_any_feature_set():
    df = _small_dataset()
    for feature_set in FEATURE_SETS:
        X = build_features(df, feature_set=feature_set)
        assert DISALLOWED_FEATURE_COLUMNS.isdisjoint(X.columns), f"Leaked columns in {feature_set}"
        assert all(pd.api.types.is_numeric_dtype(dt) or pd.api.types.is_bool_dtype(dt) for dt in X.dtypes)


@pytest.mark.parametrize("bad_col", sorted(DISALLOWED_FEATURE_COLUMNS))
def test_assert_no_forbidden_columns_raises(bad_col: str):
    with pytest.raises(ValueError, match="Forbidden columns"):
        assert_no_forbidden_columns(["login_hour", bad_col, "files_accessed"])


def test_label_and_scenario_corruption_does_not_change_features():
    df = _small_dataset()
    poisoned = df.copy()
    poisoned["is_anomaly"] = 1 - poisoned["is_anomaly"]
    poisoned["scenario"] = "POISONED_SCENARIO"

    for feature_set in FEATURE_SETS:
        clean_X = build_features(df, feature_set=feature_set)
        poisoned_X = build_features(poisoned, feature_set=feature_set)
        pd.testing.assert_frame_equal(clean_X, poisoned_X)


def test_causal_features_invariant_to_future_events_and_appends():
    df = _small_dataset().sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    ts = pd.to_datetime(df["timestamp"])
    cutoff = ts.iloc[len(df) // 2]

    mutated = df.copy()
    future_mask = ts > cutoff
    assert future_mask.any()
    mutated.loc[future_mask, "files_accessed"] = 999999
    mutated.loc[future_mask, "login_hour"] = 3
    mutated.loc[future_mask, "file_name"] = "FUTURE_ONLY_SECRET.bin"
    mutated.loc[future_mask, "action"] = "EXPORT"
    mutated.loc[future_mask, "location"] = "VPN"
    mutated.loc[future_mask, "device"] = "Personal"
    mutated.loc[future_mask, "file_sensitivity"] = "CRITICAL"

    extra_future = mutated.loc[future_mask].head(5).copy()
    extra_future["timestamp"] = "2027-06-01 12:00:00"
    mutated = pd.concat([mutated, extra_future], ignore_index=True)

    base_feats = compute_causal_behavioral_features(df)
    mut_feats = compute_causal_behavioral_features(mutated).iloc[: len(df)]

    past_mask = ts <= cutoff
    pd.testing.assert_frame_equal(
        base_feats.loc[past_mask].reset_index(drop=True),
        mut_feats.loc[past_mask].reset_index(drop=True),
    )


def test_causal_features_invariant_to_same_timestamp_ties():
    df = pd.DataFrame(
        [
            {"timestamp": "2026-10-01 09:00:00", "employee_id": "EMP001", "department": "Finance", "login_hour": 9, "file_name": "report.pdf", "file_sensitivity": "LOW", "action": "READ", "location": "Office", "device": "Managed", "files_accessed": 5, "scenario": "normal", "is_anomaly": 0},
            {"timestamp": "2026-10-01 10:00:00", "employee_id": "EMP001", "department": "Finance", "login_hour": 10, "file_name": "salary.txt", "file_sensitivity": "CRITICAL", "action": "READ", "location": "Office", "device": "Managed", "files_accessed": 10, "scenario": "normal", "is_anomaly": 0},
        ]
    )
    with_tie = pd.concat(
        [
            df,
            pd.DataFrame(
                [
                    {"timestamp": "2026-10-01 10:00:00", "employee_id": "EMP001", "department": "Finance", "login_hour": 10, "file_name": "secrets.txt", "file_sensitivity": "CRITICAL", "action": "EXPORT", "location": "VPN", "device": "Personal", "files_accessed": 5000, "scenario": "bulk_exfiltration", "is_anomaly": 1},
                ]
            ),
        ],
        ignore_index=True,
    )

    base_feats = compute_causal_behavioral_features(df)
    tie_feats = compute_causal_behavioral_features(with_tie).iloc[:2]
    pd.testing.assert_frame_equal(base_feats, tie_feats)


def test_causal_features_exclude_current_event_from_own_history():
    row_a = pd.DataFrame(
        [
            {"timestamp": "2026-10-01 09:00:00", "employee_id": "EMP001", "department": "HR", "login_hour": 9, "file_name": "a.txt", "file_sensitivity": "LOW", "action": "READ", "location": "Office", "device": "Managed", "files_accessed": 2, "scenario": "normal", "is_anomaly": 0},
            {"timestamp": "2026-10-02 09:00:00", "employee_id": "EMP001", "department": "HR", "login_hour": 9, "file_name": "a.txt", "file_sensitivity": "LOW", "action": "READ", "location": "Office", "device": "Managed", "files_accessed": 5, "scenario": "normal", "is_anomaly": 0},
        ]
    )
    row_b = row_a.copy()
    row_b.loc[0, "files_accessed"] = 500
    row_b.loc[1, "files_accessed"] = 500

    fa = compute_causal_behavioral_features(row_a)
    fb = compute_causal_behavioral_features(row_b)

    # First event always sees zero prior history regardless of its own values.
    for col in (
        "emp_history_count",
        "emp_volume_z",
        "emp_file_seen_before",
        "emp_file_freq",
        "emp_events_last_24h",
        "dept_history_count",
        "dept_volume_z",
        "dept_file_seen_before",
        "dept_file_freq",
    ):
        assert fa.loc[0, col] == 0.0
        assert fb.loc[0, col] == 0.0

    # Changing event #1's volume must NOT change event #1's history counts or frequencies.
    for col in (
        "emp_history_count",
        "emp_file_seen_before",
        "emp_file_freq",
        "emp_action_freq",
        "emp_location_freq",
        "emp_device_freq",
        "emp_sensitivity_freq",
        "dept_history_count",
        "dept_file_seen_before",
        "dept_file_freq",
    ):
        assert fa.loc[1, col] == fb.loc[1, col] == pytest.approx(math.log1p(1) if "history_count" in col else 1.0)


def test_time_based_split_has_no_temporal_or_calendar_day_overlap():
    df = _small_dataset()
    train_df, val_df, test_df, meta = time_based_split(df, train_ratio=0.60, val_ratio=0.20)

    assert len(train_df) + len(val_df) + len(test_df) == len(df)
    tr_ts = pd.to_datetime(train_df["timestamp"])
    va_ts = pd.to_datetime(val_df["timestamp"])
    te_ts = pd.to_datetime(test_df["timestamp"])

    assert tr_ts.max() < va_ts.min()
    assert va_ts.max() < te_ts.min()

    tr_days = set(tr_ts.dt.normalize())
    va_days = set(va_ts.dt.normalize())
    te_days = set(te_ts.dt.normalize())
    assert tr_days.isdisjoint(va_days)
    assert tr_days.isdisjoint(te_days)
    assert va_days.isdisjoint(te_days)
    assert meta["train"]["num_days"] == len(tr_days)
    assert meta["validation"]["num_days"] == len(va_days)
    assert meta["test"]["num_days"] == len(te_days)


def test_scaler_and_lof_fit_on_train_only():
    df = _small_dataset()
    train_df, val_df, test_df, _ = time_based_split(df)
    X_train = build_features(train_df, feature_set="behavioral_full")
    cols = list(X_train.columns)
    X_val = build_features(val_df, feature_set="behavioral_full", reference_columns=cols)
    X_test = build_features(test_df, feature_set="behavioral_full", reference_columns=cols)

    pipe_a = build_lof_pipeline(n_neighbors=10)
    pipe_a.fit(X_train)
    assert pipe_a.named_steps["lof"].novelty is True

    # Mutating val/test to extreme values must not affect fitted train-only scaler/LOF.
    X_val_bad = X_val + 1e6
    X_test_bad = X_test - 1e6
    assert np.isfinite(pipe_a.decision_function(X_val_bad)).all()
    assert np.isfinite(pipe_a.decision_function(X_test_bad)).all()

    pipe_b = build_lof_pipeline(n_neighbors=10)
    pipe_b.fit(X_train)
    np.testing.assert_allclose(pipe_a.named_steps["scaler"].center_, pipe_b.named_steps["scaler"].center_)
    np.testing.assert_allclose(pipe_a.named_steps["scaler"].scale_, pipe_b.named_steps["scaler"].scale_)
    np.testing.assert_allclose(
        pipe_a.named_steps["lof"].negative_outlier_factor_,
        pipe_b.named_steps["lof"].negative_outlier_factor_,
    )


def test_selection_and_threshold_independent_of_test_data():
    df = _small_dataset(seed=11)
    _, _, test_df, _ = time_based_split(df, train_ratio=0.60, val_ratio=0.20)
    test_cutoff = pd.to_datetime(test_df["timestamp"]).min()

    poisoned = df.copy()
    mask = pd.to_datetime(poisoned["timestamp"]) >= test_cutoff
    poisoned.loc[mask, "is_anomaly"] = 1 - poisoned.loc[mask, "is_anomaly"]
    poisoned.loc[mask, "files_accessed"] = 77777
    poisoned.loc[mask, "login_hour"] = 2
    poisoned.loc[mask, "device"] = "Personal"
    poisoned.loc[mask, "location"] = "VPN"

    report_clean, _ = evaluate_and_select_model(df, save_report=False, save_bundle=False)
    report_poison, _ = evaluate_and_select_model(poisoned, save_report=False, save_bundle=False)

    assert report_clean["chosen_model"]["model_name"] == report_poison["chosen_model"]["model_name"]
    assert report_clean["chosen_model"]["feature_set"] == report_poison["chosen_model"]["feature_set"]
    assert report_clean["chosen_model"]["threshold"] == report_poison["chosen_model"]["threshold"]
    assert report_clean["chosen_model"]["hyperparameters"] == report_poison["chosen_model"]["hyperparameters"]


def test_legacy_and_stale_model_bundles_are_rejected(tmp_path: Path):
    bundle_path = tmp_path / "anomaly_model_bundle.pkl"
    metadata_path = tmp_path / "model_metadata.json"

    # Legacy bare pickle sitting in directory must never be loaded.
    legacy_model = tmp_path / "isolation_forest.pkl"
    joblib.dump(object(), legacy_model)
    assert load_model_bundle(bundle_path=bundle_path, metadata_path=metadata_path) is None

    # Save a valid bundle, then verify every staleness check rejects it.
    dummy_estimator = build_lof_pipeline(n_neighbors=5)
    dummy_estimator.fit(pd.DataFrame({"a": [1, 2, 3, 4, 5, 6], "b": [0, 1, 0, 1, 0, 1]}))

    save_model_bundle(
        estimator=dummy_estimator,
        model_name=LOF_NAME,
        feature_set="behavioral_full",
        feature_columns=["a", "b"],
        threshold=0.5,
        dataset_fingerprint="fp-v1",
        train_end_date="2026-11-23",
        bundle_path=bundle_path,
        metadata_path=metadata_path,
        cleanup_legacy=False,
    )

    assert (
        load_model_bundle(
            expected_dataset_fingerprint="fp-v1",
            expected_feature_set="behavioral_full",
            expected_feature_columns=["a", "b"],
            bundle_path=bundle_path,
            metadata_path=metadata_path,
        )
        is not None
    )

    # Dataset changed -> rejected.
    assert (
        load_model_bundle(
            expected_dataset_fingerprint="fp-v2",
            bundle_path=bundle_path,
            metadata_path=metadata_path,
        )
        is None
    )

    # Feature schema changed -> rejected.
    assert (
        load_model_bundle(
            expected_dataset_fingerprint="fp-v1",
            expected_feature_columns=["a", "b", "c"],
            bundle_path=bundle_path,
            metadata_path=metadata_path,
        )
        is None
    )

    # Artifact version bumped -> rejected.
    bundle = joblib.load(bundle_path)
    bundle["artifact_version"] = "0.1"
    joblib.dump(bundle, bundle_path)
    assert load_model_bundle(bundle_path=bundle_path, metadata_path=metadata_path) is None

    # Feature version bumped -> rejected.
    bundle["artifact_version"] = MODEL_ARTIFACT_VERSION
    bundle["feature_version"] = "old_v0"
    joblib.dump(bundle, bundle_path)
    assert load_model_bundle(bundle_path=bundle_path, metadata_path=metadata_path) is None

    # Forbidden column inside bundle -> rejected.
    bundle["feature_version"] = FEATURE_VERSION
    bundle["feature_columns"] = ["a", "is_anomaly"]
    joblib.dump(bundle, bundle_path)
    assert load_model_bundle(bundle_path=bundle_path, metadata_path=metadata_path) is None
