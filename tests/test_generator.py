from datetime import date

import pandas as pd
from pandas.testing import assert_frame_equal

from anomaly.features import prepare_features
from anomaly.generator import (
    ANOMALY_SCENARIOS,
    BENIGN_UNUSUAL_SCENARIOS,
    DEPARTMENT_FILES,
    OUTPUT_COLUMNS,
    discover_sample_files,
    generate_dataset,
    last_business_days_of_months,
)
from config import SAMPLE_DATA_DIR


def test_default_dataset_scale_schema_and_chronology():
    df = generate_dataset(seed=42)

    assert list(df.columns) == OUTPUT_COLUMNS
    assert 17_000 <= len(df) <= 23_000
    assert df["employee_id"].nunique() == 100

    timestamps = pd.to_datetime(df["timestamp"])
    assert timestamps.is_monotonic_increasing
    assert (df["login_hour"] == timestamps.dt.hour).all()
    span_days = (timestamps.max().normalize() - timestamps.min().normalize()).days + 1
    assert span_days == 90


def test_generator_matches_sample_data_paths_and_is_deterministic():
    expected_paths = {rel_path for rel_path, _ in discover_sample_files(SAMPLE_DATA_DIR)}

    first = generate_dataset(seed=42)
    second = generate_dataset(seed=42)
    other = generate_dataset(seed=99)

    assert_frame_equal(first, second)
    assert not first.equals(other)
    assert set(first["file_name"]) <= expected_paths
    assert any("/" in path for path in first["file_name"])


def test_anomaly_rate_and_scenario_labels():
    df = generate_dataset(seed=42)
    anomaly_rate = df["is_anomaly"].mean()
    assert 0.008 <= anomaly_rate <= 0.012

    present_scenarios = set(df["scenario"].unique())
    assert "normal" in present_scenarios
    assert set(BENIGN_UNUSUAL_SCENARIOS) <= present_scenarios
    assert set(ANOMALY_SCENARIOS) <= present_scenarios

    benign_unusual = df[df["scenario"].isin(BENIGN_UNUSUAL_SCENARIOS)]
    assert (benign_unusual["is_anomaly"] == 0).all()

    attacks = df[df["scenario"].isin(ANOMALY_SCENARIOS)]
    assert (attacks["is_anomaly"] == 1).all()


def test_harmless_unusual_and_subtle_attack_characteristics():
    df = generate_dataset(seed=42)
    timestamps = pd.to_datetime(df["timestamp"])

    rush_days = last_business_days_of_months(date(2026, 10, 1), date(2026, 12, 29), count=3)
    rush_rows = df[df["scenario"] == "month_end_rush"]
    assert all(ts.date() in rush_days for ts in timestamps[rush_rows.index])

    backups = df[df["scenario"] == "admin_backup"]
    assert set(backups["department"]) == {"IT"}
    assert set(backups["device"]) == {"Managed"}
    assert set(backups["location"]) == {"VPN"}

    slow = df[df["scenario"] == "slow_exfiltration"].copy()
    slow["day"] = pd.to_datetime(slow["timestamp"]).dt.date
    assert (slow["files_accessed"] <= 100).all()
    assert slow.groupby("employee_id")["day"].nunique().max() >= 2

    ood = df[df["scenario"] == "out_of_department_access"]
    for _, row in ood.iterrows():
        assert row["file_name"] not in DEPARTMENT_FILES[row["department"]]


def test_employee_department_and_normal_file_habits():
    df = generate_dataset(seed=42)
    assert (df.groupby("employee_id")["department"].nunique() == 1).all()

    normal = df[df["scenario"] == "normal"]
    for _, row in normal.iterrows():
        assert row["file_name"] in DEPARTMENT_FILES[row["department"]]


def test_prepare_features_excludes_labels_and_metadata():
    df = generate_dataset(total_events=250, seed=42)
    features = prepare_features(df)

    forbidden = {"scenario", "is_anomaly", "timestamp", "department", "employee_id", "file_name"}
    assert forbidden.isdisjoint(features.columns)
    assert "login_hour" in features.columns
    assert "files_accessed" in features.columns
    assert all(pd.api.types.is_numeric_dtype(dtype) or pd.api.types.is_bool_dtype(dtype) for dtype in features.dtypes)


def test_explicit_total_events_exact_count():
    df = generate_dataset(total_events=100, seed=42)
    assert len(df) == 100
    assert df["is_anomaly"].sum() >= 1
