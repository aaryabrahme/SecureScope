import json

from intelligence.aggregator import create_security_report


def test_unified_report_uses_correlated_event_context(tmp_path):
    scanner_path = tmp_path / "scanner.json"
    anomaly_path = tmp_path / "anomaly.json"
    events_path = tmp_path / "events.json"
    output_path = tmp_path / "security_report.json"
    scanner_path.write_text('[{"file": "salary.txt", "risk_score": 60, "risk_level": "HIGH", "findings": [{"risk": "CRITICAL"}]}]', encoding="utf-8")
    anomaly_path.write_text('[{"employee_id": "EMP001"}]', encoding="utf-8")
    events_path.write_text('[{"employee_id": "EMP001", "risk_score": 92, "risk_status": "ANOMALY", "action": "DOWNLOAD", "scanner_risk_score": 60, "anomaly_risk_score": 100}]', encoding="utf-8")

    create_security_report(scanner_path, anomaly_path, events_path, output_path)
    report = json.loads(output_path.read_text(encoding="utf-8"))

    assert report["summary"]["anomalies_detected"] == 1
    assert report["data_security"]["critical_files"][0]["file"] == "salary.txt"
    assert report["insider_risk"]["top_risky_users"][0]["scanner_risk_score"] == 60
    # 1 critical file (-25), 1/1 high-risk (-30), 1 anomaly in 1-day fallback window (-6) -> 39 (Weak)
    assert report["security_score"] == 39
    assert report["security_score_breakdown"]["label"] == "Weak"
    assert report["security_score_breakdown"]["components"]["critical_exposures"]["penalty"] == 25.0
    assert report["security_score_breakdown"]["components"]["high_risk_file_share"]["penalty"] == 30.0
    assert report["security_score_breakdown"]["components"]["recent_anomaly_rate"]["penalty"] == 6.0


def test_unified_report_marks_empty_scanner_as_insufficient_data(tmp_path):
    scanner_path = tmp_path / "scanner.json"
    anomaly_path = tmp_path / "anomaly.json"
    events_path = tmp_path / "events.json"
    output_path = tmp_path / "security_report.json"

    scanner_path.write_text("[]", encoding="utf-8")
    anomaly_path.write_text('[{"employee_id": "EMP001", "timestamp": "2026-12-28 10:00:00"}]', encoding="utf-8")
    events_path.write_text('[{"employee_id": "EMP001", "risk_score": 80, "risk_status": "ANOMALY"}]', encoding="utf-8")

    create_security_report(scanner_path, anomaly_path, events_path, output_path)
    report = json.loads(output_path.read_text(encoding="utf-8"))

    assert report["security_score"] is None
    assert report["security_score_breakdown"]["label"] == "Insufficient data"
    assert report["security_score_breakdown"]["missing_sources"] == ["scanner"]


def test_unified_report_falls_back_to_anomaly_timestamps(tmp_path):
    scanner_path = tmp_path / "scanner.json"
    anomaly_path = tmp_path / "anomaly.json"
    events_path = tmp_path / "events.json"
    output_path = tmp_path / "security_report.json"

    scanner_path.write_text('[{"file": "notes.txt", "risk_score": 0, "risk_level": "LOW", "findings": []}]', encoding="utf-8")
    anomaly_path.write_text(
        json.dumps([
            {"employee_id": "EMP001", "timestamp": "2026-12-01 09:00:00"},
            {"employee_id": "EMP002", "timestamp": "2026-12-10 09:00:00"},
        ]),
        encoding="utf-8",
    )
    events_path.write_text(
        json.dumps([
            {"employee_id": "EMP001", "risk_score": 80, "risk_status": "ANOMALY", "is_anomaly": 1, "scenario": "bulk_exfiltration"},
            {"employee_id": "EMP002", "risk_score": 10, "risk_status": "NORMAL", "is_anomaly": 0, "scenario": "normal"},
        ]),
        encoding="utf-8",
    )

    create_security_report(scanner_path, anomaly_path, events_path, output_path)
    report = json.loads(output_path.read_text(encoding="utf-8"))
    anom = report["security_score_breakdown"]["components"]["recent_anomaly_rate"]

    assert anom["window_mode"] == "trailing_days"
    assert anom["window_days"] == 7
    assert anom["recent_anomalies"] == 0
    assert report["security_score"] == 100
    assert report["security_score_breakdown"]["label"] == "Strong"


def test_unified_report_aggregates_all_correlated_events_not_top_ten(tmp_path):
    scanner_path = tmp_path / "scanner.json"
    anomaly_path = tmp_path / "anomaly.json"
    events_path = tmp_path / "events.json"
    output_path = tmp_path / "security_report.json"

    events = [
        {"employee_id": "EMP001", "risk_score": 100, "severity": "CRITICAL", "risk_status": "ANOMALY"},
        {"employee_id": "EMP001", "risk_score": 90, "severity": "CRITICAL", "risk_status": "ANOMALY"},
        {"employee_id": "EMP003", "risk_score": 89, "severity": "CRITICAL", "risk_status": "NORMAL"},
        {"employee_id": "EMP004", "risk_score": 75, "severity": "HIGH", "risk_status": "ANOMALY"},
        {"employee_id": "EMP005", "risk_score": 65, "severity": "HIGH", "risk_status": "NORMAL"},
        {"employee_id": "EMP006", "risk_score": 55, "severity": "MEDIUM", "risk_status": "NORMAL"},
        {"employee_id": "EMP007", "risk_score": 45, "severity": "MEDIUM", "risk_status": "NORMAL"},
        {"employee_id": "EMP008", "risk_score": 35, "severity": "LOW", "risk_status": "NORMAL"},
        {"employee_id": "EMP009", "risk_score": 25, "severity": "LOW", "risk_status": "NORMAL"},
        {"employee_id": "EMP010", "risk_score": 10, "severity": "LOW", "risk_status": "NORMAL"},
        {"employee_id": "EMP011", "risk_score": 9, "severity": "LOW", "risk_status": "NORMAL"},
        {"employee_id": "EMP012", "risk_score": 0, "severity": "CRITICAL", "risk_status": "NORMAL"},
    ]
    scanner_path.write_text("[]", encoding="utf-8")
    anomaly_path.write_text(json.dumps([{"employee_id": e["employee_id"]} for e in events]), encoding="utf-8")
    events_path.write_text(json.dumps(events), encoding="utf-8")

    create_security_report(scanner_path, anomaly_path, events_path, output_path)
    report = json.loads(output_path.read_text(encoding="utf-8"))
    insider_risk = report["insider_risk"]

    assert len(insider_risk["top_risky_users"]) == 10
    assert insider_risk["severity_counts"] == {"CRITICAL": 4, "HIGH": 2, "MEDIUM": 2, "LOW": 4}
    assert insider_risk["risk_status_counts"] == {"ANOMALY": 3, "NORMAL": 9}
    assert insider_risk["critical_users"] == 3
    assert report["summary"]["anomalies_detected"] == insider_risk["risk_status_counts"]["ANOMALY"]
    assert insider_risk["risk_score_bins"] == {
        "0-9": 2,
        "10-19": 1,
        "20-29": 1,
        "30-39": 1,
        "40-49": 1,
        "50-59": 1,
        "60-69": 1,
        "70-79": 1,
        "80-89": 1,
        "90-100": 2,
    }
    assert sum(insider_risk["risk_score_bins"].values()) == 12


def test_unified_report_includes_model_info_from_metadata(tmp_path):
    from config import MODEL_ARTIFACT_VERSION

    scanner_path = tmp_path / "scanner.json"
    anomaly_path = tmp_path / "anomaly.json"
    events_path = tmp_path / "events.json"
    meta_path = tmp_path / "model_metadata.json"
    output_path = tmp_path / "security_report.json"

    scanner_path.write_text("[]", encoding="utf-8")
    anomaly_path.write_text('[{"employee_id": "EMP001"}]', encoding="utf-8")
    events_path.write_text(
        '[{"employee_id": "EMP001", "risk_score": 80, "risk_status": "ANOMALY", "anomaly_model": "improved_isolation_forest", "anomaly_threshold": 0.05}]',
        encoding="utf-8",
    )
    meta_path.write_text(
        json.dumps(
            {
                "artifact_version": MODEL_ARTIFACT_VERSION,
                "model_name": "improved_isolation_forest",
                "feature_set": "behavioral_full",
                "threshold": 0.05,
                "feature_version": "causal_v1",
                "train_end_date": "2026-11-23",
                "trained_at": "2026-12-28 22:00:00",
                "test_metrics": {"pr_auc": 0.75, "precision": 0.8, "recall": 0.7, "alerts_per_day": 2.1},
            }
        ),
        encoding="utf-8",
    )

    create_security_report(scanner_path, anomaly_path, events_path, output_path, model_metadata_path=meta_path)
    report = json.loads(output_path.read_text(encoding="utf-8"))
    model_info = report["insider_risk"]["model_info"]

    assert model_info["model_name"] == "improved_isolation_forest"
    assert model_info["feature_set"] == "behavioral_full"
    assert model_info["test_metrics"]["pr_auc"] == 0.75
    assert "NOT evaluation results" in model_info["evaluation_notice"]
