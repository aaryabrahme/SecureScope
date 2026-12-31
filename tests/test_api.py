from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from api import db, main as api_main, service
from scanner.masking import MASKED_VALUE


def _dump_db_text(db_path: Path) -> str:
    """Serialize all SQLite rows for defensive leak assertions."""
    with sqlite3.connect(str(db_path)) as conn:
        parts: list[str] = []
        for table in ("scans", "scan_findings", "alerts"):
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            parts.append(json.dumps(rows))
    return "\n".join(parts)


def test_default_bind_host_is_localhost(monkeypatch):
    monkeypatch.delenv("SECURESCOPE_HOST", raising=False)
    assert api_main.get_bind_host() == "127.0.0.1"


def test_health_and_empty_db_state(tmp_path, monkeypatch):
    db_path = tmp_path / "empty.db"
    missing_report = tmp_path / "missing_report.json"
    monkeypatch.setenv("SECURESCOPE_DB_PATH", str(db_path))
    monkeypatch.setattr(api_main, "seed_from_unified_report_if_empty", lambda: service.seed_from_unified_report_if_empty(report_path=missing_report))

    with TestClient(api_main.create_app()) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "database": "ok",
            "service": "securescope-api",
        }

        score = client.get("/security-score")
        assert score.status_code == 200
        payload = score.json()
        assert payload["score"] is None
        assert payload["label"] == "Insufficient data"
        assert payload["origin"] is None

        alerts = client.get("/alerts")
        assert alerts.status_code == 200
        assert alerts.json() == {"count": 0, "alerts": []}


def test_seed_runs_only_when_empty_and_strips_forbidden_fields(tmp_path, monkeypatch):
    db_path = tmp_path / "seeded.db"
    raw_secret = "AKIA1234567890ABCDEF"
    raw_email = "leak.user@example.com"
    report_path = tmp_path / "security_report.json"
    report_path.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-29 14:16:33",
                "summary": {
                    "files_scanned": 2,
                    "sensitive_findings": 2,
                    "high_risk_files": 1,
                },
                "data_security": {
                    "high_risk_files": [
                        {
                            "file_name": "secrets.txt",
                            "path": r"C:\secret\host\path\secrets.txt",
                            "risk_score": 60,
                            "risk_level": "HIGH",
                            "findings": [
                                {"type": "AWS_ACCESS_KEY", "value": raw_secret, "risk": "CRITICAL"},
                            ],
                        }
                    ],
                    "critical_files": [
                        {
                            "file_name": "secrets.txt",
                            "path": r"C:\secret\host\path\secrets.txt",
                            "risk_score": 60,
                            "risk_level": "HIGH",
                            "findings": [
                                {"type": "AWS_ACCESS_KEY", "value": raw_secret, "risk": "CRITICAL"},
                            ],
                        }
                    ],
                },
                "insider_risk": {
                    "top_risky_users": [
                        {
                            "timestamp": "2026-12-29 03:00:00",
                            "employee_id": "EMP001",
                            "file_name": "secrets.txt",
                            "severity": "CRITICAL",
                            "risk_score": 90,
                            "risk_status": "ANOMALY",
                            "action": "EXPORT",
                            "location": "VPN",
                            "device": "Personal",
                            "reasons": ["After-hours login"],
                            "scenario": "bulk_exfiltration",
                            "is_anomaly": 1,
                            "scanner_findings": [
                                {"type": "EMAIL", "value": raw_email, "risk": "MEDIUM"},
                            ],
                        }
                    ]
                },
                "security_score": 45,
                "security_score_breakdown": {
                    "formula_version": "2.0",
                    "score": 45,
                    "total_penalty": 55.0,
                    "label": "Weak",
                    "missing_sources": [],
                    "heuristic_notice": "Heuristic notice",
                    "components": {"critical_exposures": {"penalty": 25.0}},
                    "scenario": "must_not_leak",
                    "is_anomaly": 1,
                },
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("SECURESCOPE_DB_PATH", str(db_path))
    monkeypatch.setattr(
        api_main,
        "seed_from_unified_report_if_empty",
        lambda: service.seed_from_unified_report_if_empty(report_path=report_path),
    )

    with TestClient(api_main.create_app()) as client:
        # Calling seed again must be a no-op once DB is populated.
        assert service.seed_from_unified_report_if_empty(db_path, report_path=report_path) is False

        score_resp = client.get("/security-score")
        assert score_resp.status_code == 200
        score_json = score_resp.json()
        assert score_json["origin"] == "seeded_report"
        assert score_json["source_report"] == "security_report.json"
        assert score_json["source_generated_at"] == "2026-12-29 14:16:33"
        assert score_json["score"] == 45

        alerts_resp = client.get("/alerts")
        assert alerts_resp.status_code == 200
        alerts_json = alerts_resp.json()
        assert alerts_json["count"] == 2
        for alert in alerts_json["alerts"]:
            assert alert["origin"] == "seeded_report"
            assert alert["source_report"] == "security_report.json"
            assert alert["source_generated_at"] == "2026-12-29 14:16:33"
            for finding in alert["findings"]:
                assert finding["value"] == MASKED_VALUE

        combined_http = json.dumps(score_json) + json.dumps(alerts_json)
        combined_db = _dump_db_text(db_path)
        for forbidden in (
            "scenario",
            "is_anomaly",
            "bulk_exfiltration",
            "must_not_leak",
            raw_secret,
            raw_email,
            r"C:\secret\host\path",
            "C:\\\\secret",
        ):
            assert forbidden not in combined_http
            assert forbidden not in combined_db


def test_post_scans_scans_sample_data_masks_secrets_and_avoids_duplicate_alerts(tmp_path, monkeypatch):
    db_path = tmp_path / "scan.db"
    fake_sample_dir = tmp_path / "sample_data"
    fake_sample_dir.mkdir()
    aws_key = "AKIA9876543210ABCDEF"
    gh_token = "ghp_" + "Z9y8X7w6V5u4" * 3
    (fake_sample_dir / "creds.txt").write_text(
        f"email alice@example.com\nphone 9876543210\npassword=topsecretpass\n{aws_key}\n{gh_token}\n",
        encoding="utf-8",
    )
    (fake_sample_dir / "notes.txt").write_text("harmless meeting notes\n", encoding="utf-8")

    insider_csv = tmp_path / "insider_risk.csv"
    insider_csv.write_text(
        "timestamp,risk_status,scenario,is_anomaly\n"
        "2026-12-28 02:00:00,ANOMALY,bulk_exfiltration,1\n"
        "2026-12-29 10:00:00,NORMAL,normal,0\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("SECURESCOPE_DB_PATH", str(db_path))
    monkeypatch.setattr(api_main, "seed_from_unified_report_if_empty", lambda: False)
    monkeypatch.setattr(
        api_main,
        "run_sample_data_scan",
        lambda: service.run_sample_data_scan(
            sample_data_dir=fake_sample_dir,
            correlated_events_path=tmp_path / "nonexistent_events.json",
            insider_csv_path=insider_csv,
        ),
    )

    with TestClient(api_main.create_app()) as client:
        first = client.post("/scans")
        assert first.status_code == 201
        first_json = first.json()
        assert first_json["target"] == "sample_data"
        assert first_json["status"] == "completed"
        assert first_json["origin"] == "live_scan"
        assert first_json["files_scanned"] == 2
        assert first_json["high_risk_files"] == 1
        assert first_json["critical_files"] == 1
        assert isinstance(first_json["security_score"], int)

        second = client.post("/scans", json={})
        assert second.status_code == 201
        assert second.json()["scan_id"] == first_json["scan_id"] + 1

        # Repeated live scans must replace scanner alerts instead of duplicating them.
        alerts_resp = client.get("/alerts", params={"source": "scanner"})
        assert alerts_resp.status_code == 200
        assert alerts_resp.json()["count"] == 1
        alert = alerts_resp.json()["alerts"][0]
        assert alert["origin"] == "live_scan"
        assert alert["source_report"] is None
        assert alert["source_generated_at"] is None
        assert alert["file_name"] == "creds.txt"
        assert all(f["value"] == MASKED_VALUE for f in alert["findings"])

        score_resp = client.get("/security-score")
        assert score_resp.status_code == 200
        assert score_resp.json()["origin"] == "live_scan"
        assert score_resp.json()["source_report"] is None
        assert score_resp.json()["source_generated_at"] is None

        db_text = _dump_db_text(db_path)
        for secret in (
            "alice@example.com",
            "9876543210",
            "topsecretpass",
            aws_key,
            gh_token,
            "bulk_exfiltration",
            "scenario",
            "is_anomaly",
            str(fake_sample_dir),
        ):
            assert secret not in db_text

        with sqlite3.connect(str(db_path)) as conn:
            masked_values = conn.execute("SELECT masked_value FROM scan_findings").fetchall()
            assert masked_values
            assert all(val == MASKED_VALUE for (val,) in masked_values)


def test_post_scans_rejects_arbitrary_paths_and_only_minimal_routes_exist(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURESCOPE_DB_PATH", str(tmp_path / "guard.db"))
    monkeypatch.setattr(api_main, "seed_from_unified_report_if_empty", lambda: False)

    app = api_main.create_app()
    assert set(app.openapi()["paths"].keys()) == {
        "/health",
        "/security-score",
        "/alerts",
        "/alerts/{alert_id}/explain",
        "/scans",
    }

    with TestClient(app) as client:
        assert client.post("/scans", json={"path": "/etc/passwd"}).status_code == 422
        assert client.post("/scans", json={"file_path": "sample_data"}).status_code == 422
        assert client.post("/scans?path=../secrets.txt").status_code == 422


def test_alert_query_filters_and_validation(tmp_path, monkeypatch):
    db_path = tmp_path / "filters.db"
    monkeypatch.setenv("SECURESCOPE_DB_PATH", str(db_path))
    monkeypatch.setattr(api_main, "seed_from_unified_report_if_empty", lambda: False)

    db.init_db(db_path)
    db.save_scan_and_alerts(
        db_path=db_path,
        origin="live_scan",
        source_report=None,
        source_generated_at=None,
        files_scanned=1,
        sensitive_findings=1,
        high_risk_files=1,
        critical_files=1,
        score_breakdown={"score": 50, "label": "Moderate", "components": {}},
        created_at="2026-12-30T00:00:00Z",
        findings=[],
        alerts=[
            {
                "source": "scanner",
                "origin": "live_scan",
                "source_report": None,
                "source_generated_at": None,
                "timestamp": "2026-12-30T00:00:00Z",
                "severity": "CRITICAL",
                "risk_score": 90,
                "file_name": "salary.txt",
                "reasons": ["PASSWORD_EXPOSURE"],
                "findings": [{"type": "PASSWORD_EXPOSURE", "value": MASKED_VALUE, "risk": "CRITICAL"}],
            },
            {
                "source": "insider_risk",
                "origin": "seeded_report",
                "source_report": "reports/unified/security_report.json",
                "source_generated_at": "2026-12-29 14:16:33",
                "timestamp": "2026-12-29 12:00:00",
                "severity": "HIGH",
                "risk_score": 70,
                "file_name": "employees.csv",
                "employee_id": "EMP002",
                "action": "DOWNLOAD",
                "location": "VPN",
                "device": "Personal",
                "risk_status": "ANOMALY",
                "reasons": ["VPN access"],
                "findings": [],
            },
        ],
        replace_scanner_alerts=False,
    )

    with TestClient(api_main.create_app()) as client:
        assert client.get("/alerts", params={"severity": "CRITICAL"}).json()["count"] == 1
        assert client.get("/alerts", params={"source": "insider_risk"}).json()["count"] == 1
        assert client.get("/alerts", params={"limit": 1}).json()["count"] == 1
        assert client.get("/alerts", params={"severity": "INVALID"}).status_code == 422
        assert client.get("/alerts", params={"limit": 0}).status_code == 422
        assert client.get("/alerts", params={"limit": 201}).status_code == 422


def test_real_sample_data_scan_does_not_modify_tracked_reports(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parent.parent
    tracked_scanner = repo_root / "reports" / "scanner" / "latest" / "scan_report.json"
    tracked_unified = repo_root / "reports" / "unified" / "security_report.json"
    before_scanner = tracked_scanner.read_text(encoding="utf-8")
    before_unified = tracked_unified.read_text(encoding="utf-8")

    monkeypatch.setenv("SECURESCOPE_DB_PATH", str(tmp_path / "real.db"))

    with TestClient(api_main.create_app()) as client:
        seeded_score = client.get("/security-score").json()
        assert seeded_score["origin"] == "seeded_report"
        assert seeded_score["source_report"] == "reports/unified/security_report.json"
        assert seeded_score["source_generated_at"]

        scan_resp = client.post("/scans")
        assert scan_resp.status_code == 201
        assert scan_resp.json()["files_scanned"] == 6

    assert tracked_scanner.read_text(encoding="utf-8") == before_scanner
    assert tracked_unified.read_text(encoding="utf-8") == before_unified


def test_explain_alert_endpoint_mocked_gemini_fallback_and_validation(tmp_path, monkeypatch):
    import urllib.request

    db_path = tmp_path / "explain.db"
    monkeypatch.setenv("SECURESCOPE_DB_PATH", str(db_path))
    monkeypatch.setattr(api_main, "seed_from_unified_report_if_empty", lambda: False)

    db.init_db(db_path)
    db.save_scan_and_alerts(
        db_path=db_path,
        origin="seeded_report",
        source_report="reports/unified/security_report.json",
        source_generated_at="2026-12-29 14:16:33",
        files_scanned=2,
        sensitive_findings=2,
        high_risk_files=1,
        critical_files=1,
        score_breakdown={"score": 40, "label": "Weak", "components": {}},
        created_at="2026-12-30T00:00:00Z",
        findings=[],
        alerts=[
            {
                "source": "scanner",
                "origin": "live_scan",
                "source_report": None,
                "source_generated_at": None,
                "timestamp": "2026-12-30T00:00:00Z",
                "severity": "HIGH",
                "risk_score": 60,
                "file_name": "HR/salary.txt",
                "reasons": ["PASSWORD_EXPOSURE"],
                "findings": [
                    {"type": "PASSWORD_EXPOSURE", "value": MASKED_VALUE, "risk": "CRITICAL"}
                ],
            },
            {
                "source": "insider_risk",
                "origin": "seeded_report",
                "source_report": "reports/unified/security_report.json",
                "source_generated_at": "2026-12-29 14:16:33",
                "timestamp": "2026-12-29 03:00:00",
                "severity": "CRITICAL",
                "risk_score": 90,
                "file_name": "HR/employee_offer.docx",
                "employee_id": "EMP099",
                "action": "EXPORT",
                "location": "VPN",
                "device": "Personal",
                "risk_status": "ANOMALY",
                "reasons": ["After-hours login", "Personal device"],
                "findings": [
                    {"type": "EMAIL", "value": MASKED_VALUE, "risk": "MEDIUM"}
                ],
            },
        ],
        replace_scanner_alerts=False,
    )

    with TestClient(api_main.create_app()) as client:
        alerts = client.get("/alerts").json()["alerts"]
        insider_id = next(a["id"] for a in alerts if a["source"] == "insider_risk")
        scanner_id = next(a["id"] for a in alerts if a["source"] == "scanner")

        assert client.post("/alerts/9999/explain").status_code == 404
        assert client.post("/alerts/0/explain").status_code == 422
        assert client.post(f"/alerts/{insider_id}/explain", json={"employee_id": "EMP099"}).status_code == 422
        assert client.post(f"/alerts/{insider_id}/explain?batch=true").status_code == 422

        # Fallback without GEMINI_API_KEY
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        fb = client.post(f"/alerts/{scanner_id}/explain")
        assert fb.status_code == 200
        fb_json = fb.json()
        assert fb_json["alert_id"] == scanner_id
        assert fb_json["mode"] == "rule_based"
        assert fb_json["is_ai_generated"] is False
        assert "Rule-based" in fb_json["label"]
        assert fb_json["fallback_reason"] == "missing_api_key"
        assert "file_name" not in fb_json["evidence_fields_sent"]
        assert "salary.txt" not in json.dumps(fb_json)

        # Mocked Gemini happy path
        captured: dict[str, str] = {}

        class _MockResp:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self) -> bytes:
                return json.dumps(
                    {
                        "candidates": [
                            {
                                "content": {
                                    "parts": [
                                        {
                                            "text": json.dumps(
                                                {
                                                    "summary": "Critical after-hours export indicator on a .docx file.",
                                                    "why_flagged": ["After-hours login via VPN."],
                                                    "recommended_next_steps": ["Check audit logs."],
                                                }
                                            )
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                ).encode("utf-8")

        def fake_urlopen(request, timeout):
            del timeout
            captured["body"] = request.data.decode("utf-8")
            captured["url"] = request.full_url
            return _MockResp()

        monkeypatch.setenv("GEMINI_API_KEY", "fake-api-key")
        monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

        ai = client.post(f"/alerts/{insider_id}/explain")
        assert ai.status_code == 200
        ai_json = ai.json()
        assert ai_json["alert_id"] == insider_id
        assert ai_json["mode"] == "ai"
        assert ai_json["is_ai_generated"] is True
        assert "AI-generated" in ai_json["label"]
        assert ai_json["provider"] == "gemini"
        assert ai_json["model"] == "gemini-3.5-flash-lite"
        assert "file_name" not in ai_json["evidence_fields_sent"]
        assert "file_extension" in ai_json["evidence_fields_sent"]
        assert "EMP099" not in captured["body"]
        assert "employee_offer.docx" not in captured["body"]
        assert "file_name" not in captured["body"]
        assert "scenario" not in captured["body"]
        assert "is_anomaly" not in captured["body"]
        assert "fake-api-key" not in captured["url"]
        assert "fake-api-key" not in json.dumps(ai_json)
