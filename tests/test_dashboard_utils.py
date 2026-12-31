import json

from dashboard import utils


def test_dashboard_data_parses_minimal_unified_report(tmp_path, monkeypatch):
    report_path = tmp_path / "security_report.json"
    report_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-07-29 10:00:00",
                "summary": {"files_scanned": 1, "sensitive_findings": 2, "high_risk_files": 1, "events_analyzed": 3, "anomalies_detected": 1},
                "data_security": {"high_risk_files": [{"file": "sample.txt"}], "critical_files": []},
                "insider_risk": {"top_risky_users": [{"employee_id": "EMP001", "risk_score": 80}]},
                "security_score": 75,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(utils, "REPORT_PATH", report_path)
    utils._read_report.clear()

    data = utils.load_dashboard_data()

    assert data.security_score == 75
    assert data.risky_users.iloc[0]["employee_id"] == "EMP001"
    assert data.severity_counts == {}
    assert data.risk_status_counts == {}
    assert data.risk_score_bins == {}
    assert data.critical_users == 0
    assert data.model_info == {}


def test_dashboard_data_parses_model_info_and_caption(tmp_path, monkeypatch):
    report_path = tmp_path / "security_report.json"
    report_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-28 22:00:00",
                "summary": {"files_scanned": 1, "sensitive_findings": 0, "high_risk_files": 0, "events_analyzed": 100, "anomalies_detected": 2},
                "data_security": {"high_risk_files": [], "critical_files": []},
                "insider_risk": {
                    "top_risky_users": [],
                    "model_info": {
                        "model_name": "improved_isolation_forest",
                        "feature_set": "behavioral_full",
                        "threshold": 0.085,
                        "train_end_date": "2026-11-23",
                        "test_metrics": {
                            "precision": 0.72,
                            "recall": 0.65,
                            "pr_auc": 0.68,
                            "alerts_per_day": 2.4,
                        },
                    },
                },
                "security_score": 92,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(utils, "REPORT_PATH", report_path)
    utils._read_report.clear()

    data = utils.load_dashboard_data()
    caption = utils.format_model_caption(data.model_info)

    assert data.model_info["model_name"] == "improved_isolation_forest"
    assert "improved_isolation_forest" in caption
    assert "behavioral_full" in caption
    assert "Test period only:" in caption
    assert "PR-AUC=0.680" in caption


def test_dashboard_data_parses_all_event_distributions(tmp_path, monkeypatch):
    report_path = tmp_path / "security_report.json"
    report_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-23 12:00:00",
                "summary": {"files_scanned": 1, "sensitive_findings": 0, "high_risk_files": 0, "events_analyzed": 100, "anomalies_detected": 5},
                "data_security": {"high_risk_files": [], "critical_files": []},
                "insider_risk": {
                    "top_risky_users": [{"employee_id": "EMP001", "risk_score": 90}],
                    "severity_counts": {"CRITICAL": 2, "HIGH": 8, "MEDIUM": 10, "LOW": 80},
                    "risk_status_counts": {"ANOMALY": 5, "NORMAL": 95},
                    "risk_score_bins": {"0-9": 40, "90-100": 2},
                    "critical_users": 4,
                },
                "security_score": 90,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(utils, "REPORT_PATH", report_path)
    utils._read_report.clear()

    data = utils.load_dashboard_data()

    assert data.severity_counts == {"CRITICAL": 2, "HIGH": 8, "MEDIUM": 10, "LOW": 80}
    assert data.risk_status_counts == {"ANOMALY": 5, "NORMAL": 95}
    assert data.risk_score_bins == {"0-9": 40, "90-100": 2}
    assert data.critical_users == 4
    assert utils.get_insider_risk_summary()["critical_users"] == 4
    assert data.security_score_breakdown == {}


def test_dashboard_data_handles_null_score_and_breakdown_caption(tmp_path, monkeypatch):
    report_path = tmp_path / "security_report.json"
    report_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-29 10:00:00",
                "summary": {"files_scanned": 0, "sensitive_findings": 0, "high_risk_files": 0, "events_analyzed": 5, "anomalies_detected": 0},
                "data_security": {"high_risk_files": [], "critical_files": []},
                "insider_risk": {"top_risky_users": []},
                "security_score": None,
                "security_score_breakdown": {
                    "label": "Insufficient data",
                    "missing_sources": ["scanner"],
                    "components": {},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(utils, "REPORT_PATH", report_path)
    utils._read_report.clear()

    data = utils.load_dashboard_data()

    assert data.security_score is None
    assert utils.score_status(data.security_score) == ("Insufficient data", "neutral")
    assert utils.format_score_display(data.security_score) == "N/A"
    assert "scanner" in utils.format_score_breakdown_caption(data.security_score_breakdown)
    assert any("missing pipeline stages" in rec for rec in utils.executive_recommendations(data))


def test_format_score_breakdown_caption_lists_penalties():
    caption = utils.format_score_breakdown_caption(
        {
            "missing_sources": [],
            "components": {
                "critical_exposures": {"penalty": 35.0},
                "high_risk_file_share": {"penalty": 15.0},
                "recent_anomaly_rate": {"penalty": 16.3},
            },
        }
    )
    assert "Critical −35.0" in caption
    assert "High-risk share −15.0" in caption
    assert "Recent alerts/day −16.3" in caption


def test_format_fallback_reason_and_explanation_event_key():
    assert "GEMINI_API_KEY" in utils.format_fallback_reason("missing_api_key")
    assert "timed out" in utils.format_fallback_reason("timeout")
    assert "rule-based" in utils.format_fallback_reason(None)
    assert "unavailable" in utils.format_fallback_reason("unexpected_code")

    key_a = utils.explanation_event_key(
        {"timestamp": "2026-12-29 01:00:00", "file_name": "a.txt", "risk_score": 80, "action": "EXPORT"},
        0,
    )
    key_b = utils.explanation_event_key(
        {"timestamp": "2026-12-29 02:00:00", "file_name": "b.txt", "risk_score": 70, "action": "VIEW"},
        1,
    )
    assert key_a != key_b
