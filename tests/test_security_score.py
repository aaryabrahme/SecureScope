from __future__ import annotations

from datetime import date, timedelta

import pytest

from constants import (
    SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY,
    SECURITY_SCORE_INSUFFICIENT_DATA_LABEL,
    SECURITY_SCORE_MODERATE_THRESHOLD,
    SECURITY_SCORE_STRONG_THRESHOLD,
)
from dashboard.charts import security_score_gauge
from dashboard.utils import score_status
from intelligence.aggregator import (
    SECURITY_SCORE_FORMULA_VERSION,
    calculate_security_score,
    calculate_security_score_breakdown,
    security_score_label,
)


def _make_scanner(
    total_files: int,
    high_risk_files: int = 0,
    critical_finding_types: list[str] | None = None,
) -> list[dict]:
    """Build synthetic scanner records with requested counts and critical findings."""
    crit_types = list(critical_finding_types or [])
    records: list[dict] = []
    for i in range(total_files):
        is_high = i < high_risk_files
        findings: list[dict] = []
        if i < len(crit_types):
            findings.append({"type": crit_types[i], "risk": "CRITICAL"})
        elif is_high:
            findings.append({"type": "PAN", "risk": "HIGH"})
        records.append(
            {
                "file_name": f"file_{i}.txt",
                "risk_level": "HIGH" if (is_high or i < len(crit_types)) else "LOW",
                "findings": findings,
            }
        )
    return records


def _make_events(
    days: int,
    anomalies_in_recent_window: int,
    *,
    end_date: date = date(2026, 12, 29),
    older_anomalies: int = 0,
    normal_per_day: int = 5,
) -> list[dict]:
    """Build synthetic events over ``days`` ending on ``end_date``."""
    events: list[dict] = []
    for offset in range(days):
        day = end_date - timedelta(days=offset)
        ts = f"{day.isoformat()} 10:00:00"
        for _ in range(normal_per_day):
            events.append({"timestamp": ts, "risk_status": "NORMAL"})
    for idx in range(anomalies_in_recent_window):
        day = end_date - timedelta(days=idx % min(days, 7))
        events.append({"timestamp": f"{day.isoformat()} 12:00:00", "risk_status": "ANOMALY"})
    if days > 7 and older_anomalies > 0:
        for idx in range(older_anomalies):
            day = end_date - timedelta(days=7 + (idx % (days - 7)))
            events.append({"timestamp": f"{day.isoformat()} 12:00:00", "risk_status": "ANOMALY"})
    return events


def test_example_profiles_clean_moderate_current_badly_exposed():
    clean = calculate_security_score_breakdown(
        _make_scanner(50, high_risk_files=1),
        _make_events(7, anomalies_in_recent_window=2),
    )
    assert clean["score"] == 98
    assert clean["label"] == "Strong"
    assert clean["components"]["critical_exposures"]["penalty"] == 0.0
    assert clean["components"]["high_risk_file_share"]["penalty"] == 0.6
    assert clean["components"]["recent_anomaly_rate"]["penalty"] == 1.7

    moderate_no_crit = calculate_security_score_breakdown(
        _make_scanner(10, high_risk_files=3),
        _make_events(7, anomalies_in_recent_window=14),
    )
    assert moderate_no_crit["score"] == 79
    assert moderate_no_crit["label"] == "Moderate"

    moderate_one_pw = calculate_security_score_breakdown(
        _make_scanner(6, high_risk_files=1, critical_finding_types=["PASSWORD_EXPOSURE"]),
        _make_events(7, anomalies_in_recent_window=7),
    )
    assert moderate_one_pw["score"] == 64
    assert moderate_one_pw["label"] == "Moderate"
    assert moderate_one_pw["components"]["critical_exposures"]["password_exposure_files"] == 1

    current_like = calculate_security_score_breakdown(
        _make_scanner(6, high_risk_files=3, critical_finding_types=["PASSWORD_EXPOSURE", "PASSWORD_EXPOSURE"]),
        _make_events(90, anomalies_in_recent_window=19, older_anomalies=278),
    )
    assert current_like["score"] == 34
    assert current_like["label"] == "Weak"
    assert current_like["components"]["critical_exposures"]["penalty"] == 35.0
    assert current_like["components"]["high_risk_file_share"]["penalty"] == 15.0
    assert current_like["components"]["recent_anomaly_rate"]["penalty"] == 16.3
    assert current_like["components"]["recent_anomaly_rate"]["window_days"] == 7

    badly_exposed = calculate_security_score_breakdown(
        _make_scanner(
            10,
            high_risk_files=9,
            critical_finding_types=["PASSWORD_EXPOSURE", "PASSWORD_EXPOSURE", "AWS_ACCESS_KEY", "GITHUB_TOKEN"],
        ),
        _make_events(7, anomalies_in_recent_window=84),
    )
    assert badly_exposed["score"] == 3
    assert badly_exposed["label"] == "Weak"
    assert badly_exposed["components"]["critical_exposures"]["penalty"] == 40.0
    assert badly_exposed["components"]["recent_anomaly_rate"]["penalty"] == 30.0


def test_critical_exposures_cap_and_prevent_strong_score():
    one_pw = calculate_security_score_breakdown(
        _make_scanner(100, high_risk_files=1, critical_finding_types=["PASSWORD_EXPOSURE"]),
        _make_events(7, anomalies_in_recent_window=0),
    )
    assert one_pw["components"]["critical_exposures"]["penalty"] == 25.0
    assert one_pw["score"] < SECURITY_SCORE_STRONG_THRESHOLD
    assert one_pw["label"] == "Moderate"

    two_crit = calculate_security_score_breakdown(
        _make_scanner(10, high_risk_files=2, critical_finding_types=["PASSWORD_EXPOSURE", "AWS_ACCESS_KEY"]),
        _make_events(7, anomalies_in_recent_window=0),
    )
    assert two_crit["components"]["critical_exposures"]["penalty"] == 35.0

    four_crit = calculate_security_score_breakdown(
        _make_scanner(
            10,
            high_risk_files=4,
            critical_finding_types=["PASSWORD_EXPOSURE", "AWS_ACCESS_KEY", "GITHUB_TOKEN", "PASSWORD_EXPOSURE"],
        ),
        _make_events(7, anomalies_in_recent_window=0),
    )
    assert four_crit["components"]["critical_exposures"]["penalty"] == 40.0


def test_score_floors_at_zero():
    worst = calculate_security_score_breakdown(
        _make_scanner(3, high_risk_files=3, critical_finding_types=["PASSWORD_EXPOSURE"] * 3),
        _make_events(7, anomalies_in_recent_window=100),
    )
    assert worst["score"] == 0
    assert worst["label"] == "Weak"


def test_dataset_size_independence():
    small_files = calculate_security_score_breakdown(
        _make_scanner(50, high_risk_files=1),
        _make_events(7, anomalies_in_recent_window=2),
    )
    ten_x_files = calculate_security_score_breakdown(
        _make_scanner(500, high_risk_files=10),
        _make_events(7, anomalies_in_recent_window=2),
    )
    assert small_files["score"] == ten_x_files["score"]
    assert small_files["components"]["high_risk_file_share"]["penalty"] == ten_x_files["components"]["high_risk_file_share"]["penalty"]

    # Adding 1,000 clean files must not dilute a real plaintext password exposure.
    pw_small = calculate_security_score_breakdown(
        _make_scanner(5, high_risk_files=0, critical_finding_types=["PASSWORD_EXPOSURE"]),
        _make_events(7, anomalies_in_recent_window=0),
    )
    pw_large = calculate_security_score_breakdown(
        _make_scanner(1005, high_risk_files=0, critical_finding_types=["PASSWORD_EXPOSURE"]),
        _make_events(7, anomalies_in_recent_window=0),
    )
    assert pw_small["components"]["critical_exposures"]["penalty"] == pw_large["components"]["critical_exposures"]["penalty"] == 25.0

    # Extending event history from 7 days to 90 days at the same recent daily rate keeps the score identical.
    short_history = calculate_security_score_breakdown(
        _make_scanner(10, high_risk_files=3),
        _make_events(7, anomalies_in_recent_window=14),
    )
    long_history = calculate_security_score_breakdown(
        _make_scanner(10, high_risk_files=3),
        _make_events(90, anomalies_in_recent_window=14, older_anomalies=500),
    )
    assert short_history["score"] == long_history["score"]
    assert short_history["components"]["recent_anomaly_rate"]["penalty"] == long_history["components"]["recent_anomaly_rate"]["penalty"]

    # Short (< 7 day) log spans normalize over observed_span_days.
    two_day = calculate_security_score_breakdown(
        _make_scanner(10, high_risk_files=0),
        _make_events(2, anomalies_in_recent_window=4),
    )
    assert two_day["components"]["recent_anomaly_rate"]["window_days"] == 2
    assert two_day["components"]["recent_anomaly_rate"]["alerts_per_day"] == 2.0


def test_missing_or_empty_inputs_return_insufficient_data():
    sample_scanner = _make_scanner(5, high_risk_files=0)
    sample_events = _make_events(7, anomalies_in_recent_window=0)

    for scanner, events, expected_missing in (
        ([], sample_events, ["scanner"]),
        (None, sample_events, ["scanner"]),
        (sample_scanner, [], ["events"]),
        (sample_scanner, None, ["events"]),
        ([], [], ["scanner", "events"]),
        (None, None, ["scanner", "events"]),
    ):
        breakdown = calculate_security_score_breakdown(scanner, events)
        assert breakdown["score"] is None
        assert breakdown["total_penalty"] is None
        assert breakdown["label"] == SECURITY_SCORE_INSUFFICIENT_DATA_LABEL
        assert breakdown["missing_sources"] == expected_missing
        assert calculate_security_score(scanner, events) is None


def test_no_timestamp_fallback_is_deterministic():
    breakdown = calculate_security_score_breakdown(
        _make_scanner(10, high_risk_files=0),
        [{"risk_status": "ANOMALY"}, {"risk_status": "NORMAL"}],
    )
    anom = breakdown["components"]["recent_anomaly_rate"]
    assert anom["window_mode"] == "no_timestamp_fallback"
    assert anom["window_days"] == 1
    assert anom["alerts_per_day"] == 1.0
    assert anom["penalty"] == 6.0
    assert breakdown["score"] == 94


def test_does_not_use_is_anomaly_or_scenario_labels():
    scanner = _make_scanner(10, high_risk_files=2, critical_finding_types=["PASSWORD_EXPOSURE"])
    base_events = _make_events(10, anomalies_in_recent_window=7, older_anomalies=5)
    poisoned_events = [
        {
            **event,
            "is_anomaly": 1 if event["risk_status"] == "NORMAL" else 0,
            "scenario": "bulk_exfiltration" if event["risk_status"] == "NORMAL" else "normal",
        }
        for event in base_events
    ]

    assert calculate_security_score_breakdown(scanner, base_events) == calculate_security_score_breakdown(
        scanner, poisoned_events
    )


def test_breakdown_documents_heuristic_and_org_size_assumption():
    breakdown = calculate_security_score_breakdown(
        _make_scanner(5, high_risk_files=0),
        _make_events(7, anomalies_in_recent_window=0),
    )
    assert breakdown["formula_version"] == SECURITY_SCORE_FORMULA_VERSION
    notice = breakdown["heuristic_notice"].lower()
    assert "heuristic" in notice
    assert f"{SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY:.1f}" in notice
    assert "size" in notice


@pytest.mark.parametrize(
    ("score", "expected_label", "expected_tone"),
    [
        (None, "Insufficient data", "neutral"),
        (0, "Weak", "error"),
        (49, "Weak", "error"),
        (50, "Moderate", "warning"),
        (79, "Moderate", "warning"),
        (80, "Strong", "success"),
        (100, "Strong", "success"),
    ],
)
def test_label_boundaries_match_across_backend_and_dashboard(score, expected_label, expected_tone):
    assert security_score_label(score) == expected_label
    assert score_status(score) == (expected_label, expected_tone)


def test_gauge_bands_match_label_thresholds():
    fig = security_score_gauge(65)
    steps = [tuple(step["range"]) for step in fig.data[0].gauge.steps]
    assert steps == [
        (0, SECURITY_SCORE_MODERATE_THRESHOLD),
        (SECURITY_SCORE_MODERATE_THRESHOLD, SECURITY_SCORE_STRONG_THRESHOLD),
        (SECURITY_SCORE_STRONG_THRESHOLD, 100),
    ]
