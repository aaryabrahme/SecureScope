import json

from core.correlation import correlate_reports


def test_correlation_supports_scanner_file_compatibility_alias(tmp_path):
    scanner_path = tmp_path / "scanner.json"
    anomaly_path = tmp_path / "anomaly.json"
    scanner_path.write_text(
        '[{"file": "salary.xlsx", "risk_score": 80, "findings": [{"risk": "CRITICAL"}]}]',
        encoding="utf-8",
    )
    anomaly_path.write_text(
        '[{"employee_id": "EMP001", "file_name": "salary.xlsx", "risk_score": 90, "risk_status": "ANOMALY", "action": "DOWNLOAD", "location": "VPN", "device": "Personal", "file_sensitivity": "CRITICAL", "reasons": "After-hours login, ML anomaly detected"}]',
        encoding="utf-8",
    )

    event = correlate_reports(scanner_path, anomaly_path)[0]

    assert event["scanner_risk_score"] == 80
    assert event["anomaly_risk_score"] == 90
    assert event["action"] == "DOWNLOAD"
    assert event["reasons"] == ["After-hours login", "ML anomaly detected"]


def test_correlation_matches_relative_paths_and_distinguishes_same_basename(tmp_path):
    scanner_path = tmp_path / "scanner.json"
    anomaly_path = tmp_path / "anomaly.json"
    hr_notes = tmp_path / "HR" / "notes.txt"
    finance_notes = tmp_path / "Finance" / "notes.txt"

    scanner_path.write_text(
        json.dumps(
            [
                {
                    "file_name": "notes.txt",
                    "file": "notes.txt",
                    "path": str(hr_notes),
                    "risk_score": 75,
                    "findings": [{"risk": "CRITICAL"}],
                },
                {
                    "file_name": "notes.txt",
                    "file": "notes.txt",
                    "path": str(finance_notes),
                    "risk_score": 15,
                    "findings": [{"risk": "MEDIUM"}],
                },
            ]
        ),
        encoding="utf-8",
    )
    anomaly_path.write_text(
        json.dumps(
            [
                {"employee_id": "EMP001", "file_name": "HR/notes.txt", "risk_score": 90},
                {"employee_id": "EMP002", "file_name": "Finance/notes.txt", "risk_score": 90},
                {"employee_id": "EMP003", "file_name": r"HR\notes.txt", "risk_score": 90},
                {"employee_id": "EMP004", "file_name": "notes.txt", "risk_score": 90},
            ]
        ),
        encoding="utf-8",
    )

    events = correlate_reports(scanner_path, anomaly_path, sample_data_dir=tmp_path)
    scores_by_employee = {event["employee_id"]: event["scanner_risk_score"] for event in events}

    assert scores_by_employee == {
        "EMP001": 75,
        "EMP002": 15,
        "EMP003": 75,
        "EMP004": 0,
    }
