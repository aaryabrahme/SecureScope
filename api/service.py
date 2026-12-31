"""Service layer bridging SecureScope scanning/scoring with the API DB."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from api.db import (
    get_alert_row,
    get_latest_security_score_row,
    has_any_scan,
    list_alert_rows,
    save_scan_and_alerts,
    strip_forbidden_keys,
)
from api.schemas import (
    AlertExplanationResponse,
    AlertResponse,
    AlertsListResponse,
    FindingResponse,
    ScanResponse,
    SecurityScoreResponse,
)
from config import (
    BASE_DIR,
    CORRELATED_EVENTS_PATH,
    REPORTS_DIR,
    SAMPLE_DATA_DIR,
    UNIFIED_SECURITY_REPORT_PATH,
)
from constants import SECURITY_SCORE_INSUFFICIENT_DATA_LABEL
from core.schema import normalize_reasons, normalize_relative_path, scanner_file_name
from intelligence.aggregator import calculate_security_score_breakdown
from intelligence.assistant import DEFAULT_GEMINI_TIMEOUT_SECONDS, explain_alert
from scanner.masking import MASKED_VALUE, mask_finding, mask_report_data
from scanner.report import scan_file
from scanner.scanner import FileScanner

VALID_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
INSIDER_CSV_PATH = REPORTS_DIR / "latest" / "insider_risk.csv"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _relative_report_label(report_path: Path) -> str:
    try:
        return report_path.resolve().relative_to(BASE_DIR.resolve()).as_posix()
    except ValueError:
        return report_path.name


def _safe_file_name(raw_name: Any) -> str:
    normalized = normalize_relative_path(str(raw_name or ""))
    if not normalized:
        return "unknown"
    # Never expose host absolute paths.
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return normalized.rsplit("/", 1)[-1]
    return normalized


def _normalize_severity(raw_value: Any) -> str:
    candidate = str(raw_value or "LOW").upper()
    return candidate if candidate in VALID_SEVERITIES else "LOW"


def sanitize_findings(raw_findings: Any) -> list[dict[str, Any]]:
    """Mask and allowlist finding fields so no unmasked values ever persist."""
    if not isinstance(raw_findings, list):
        return []
    sanitized: list[dict[str, Any]] = []
    for entry in raw_findings:
        if not isinstance(entry, dict):
            continue
        masked = mask_finding(entry)
        item: dict[str, Any] = {
            "type": str(masked.get("type") or "UNKNOWN"),
            "value": MASKED_VALUE,
            "risk": _normalize_severity(masked.get("risk")),
        }
        if masked.get("reason") is not None:
            item["reason"] = str(masked["reason"])
        entropy = masked.get("entropy")
        if isinstance(entropy, (int, float)) and not isinstance(entropy, bool):
            item["entropy"] = float(entropy)
        sanitized.append(item)
    return sanitized


def _sanitize_scanner_alert(
    record: dict[str, Any],
    *,
    origin: str,
    source_report: str | None,
    source_generated_at: str | None,
    timestamp: str | None,
) -> dict[str, Any]:
    file_name = _safe_file_name(scanner_file_name(record))
    findings = sanitize_findings(record.get("findings"))
    reasons = sorted({str(f["type"]) for f in findings}) or ["Sensitive file exposure"]
    return {
        "source": "scanner",
        "origin": origin,
        "source_report": source_report,
        "source_generated_at": source_generated_at,
        "timestamp": timestamp,
        "severity": _normalize_severity(record.get("risk_level")),
        "risk_score": int(record.get("risk_score") or 0),
        "file_name": file_name,
        "employee_id": None,
        "action": None,
        "location": None,
        "device": None,
        "risk_status": None,
        "reasons": reasons,
        "findings": findings,
    }


def _sanitize_insider_alert(
    event: dict[str, Any],
    *,
    origin: str,
    source_report: str | None,
    source_generated_at: str | None,
) -> dict[str, Any]:
    # Strict allowlist: never read or forward scenario, is_anomaly, or path.
    return {
        "source": "insider_risk",
        "origin": origin,
        "source_report": source_report,
        "source_generated_at": source_generated_at,
        "timestamp": str(event["timestamp"]) if event.get("timestamp") else None,
        "severity": _normalize_severity(event.get("severity")),
        "risk_score": int(event.get("risk_score") or 0),
        "file_name": _safe_file_name(event.get("file_name")),
        "employee_id": str(event["employee_id"]) if event.get("employee_id") else None,
        "action": str(event["action"]) if event.get("action") else None,
        "location": str(event["location"]) if event.get("location") else None,
        "device": str(event["device"]) if event.get("device") else None,
        "risk_status": str(event["risk_status"]) if event.get("risk_status") else None,
        "reasons": normalize_reasons(event.get("reasons")),
        "findings": sanitize_findings(event.get("scanner_findings")),
    }


def load_operational_scoring_events(
    *,
    correlated_events_path: Path = CORRELATED_EVENTS_PATH,
    insider_csv_path: Path = INSIDER_CSV_PATH,
) -> list[dict[str, Any]]:
    """Load strictly operational fields (timestamp, risk_status) for posture scoring.

    Never reads or returns ``scenario`` or ``is_anomaly``.
    """
    if correlated_events_path.exists():
        with correlated_events_path.open(encoding="utf-8") as handle:
            raw = json.load(handle)
        if isinstance(raw, list):
            return [
                {"timestamp": item.get("timestamp"), "risk_status": item.get("risk_status")}
                for item in raw
                if isinstance(item, dict)
            ]

    if insider_csv_path.exists():
        events: list[dict[str, Any]] = []
        with insider_csv_path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                events.append(
                    {
                        "timestamp": row.get("timestamp"),
                        "risk_status": row.get("risk_status"),
                    }
                )
        return events

    return []


def seed_from_unified_report_if_empty(
    db_path: Path | str | None = None,
    *,
    report_path: Path = UNIFIED_SECURITY_REPORT_PATH,
) -> bool:
    """Seed baseline score and alerts once when the DB is empty.

    Every seeded record is tagged with ``origin='seeded_report'``, the relative
    source report path, and the report's ``generated_at`` timestamp.
    """
    if has_any_scan(db_path):
        return False
    if not report_path.exists():
        return False

    with report_path.open(encoding="utf-8") as handle:
        report = json.load(handle)
    if not isinstance(report, dict):
        return False

    source_report = _relative_report_label(report_path)
    raw_generated_at = report.get("generated_at")
    source_generated_at = str(raw_generated_at) if raw_generated_at else None
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    data_security = report.get("data_security") if isinstance(report.get("data_security"), dict) else {}
    insider_risk = report.get("insider_risk") if isinstance(report.get("insider_risk"), dict) else {}

    high_risk_records = [
        item for item in (data_security.get("high_risk_files") or []) if isinstance(item, dict)
    ]
    critical_records = [
        item for item in (data_security.get("critical_files") or []) if isinstance(item, dict)
    ]

    # Union high-risk and critical files by safe relative file name to avoid duplicates.
    scanner_alerts_by_file: dict[str, dict[str, Any]] = {}
    for record in (*high_risk_records, *critical_records):
        alert = _sanitize_scanner_alert(
            record,
            origin="seeded_report",
            source_report=source_report,
            source_generated_at=source_generated_at,
            timestamp=source_generated_at,
        )
        scanner_alerts_by_file[alert["file_name"]] = alert

    insider_alerts = [
        _sanitize_insider_alert(
            event,
            origin="seeded_report",
            source_report=source_report,
            source_generated_at=source_generated_at,
        )
        for event in (insider_risk.get("top_risky_users") or [])
        if isinstance(event, dict)
    ]

    raw_breakdown = report.get("security_score_breakdown")
    if isinstance(raw_breakdown, dict):
        score_breakdown = strip_forbidden_keys(mask_report_data(raw_breakdown))
    else:
        raw_score = report.get("security_score")
        parsed_score = (
            int(raw_score)
            if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool)
            else None
        )
        score_breakdown = {
            "score": parsed_score,
            "label": SECURITY_SCORE_INSUFFICIENT_DATA_LABEL if parsed_score is None else "Moderate",
            "missing_sources": [],
            "components": {},
        }

    save_scan_and_alerts(
        db_path=db_path,
        origin="seeded_report",
        source_report=source_report,
        source_generated_at=source_generated_at,
        files_scanned=int(summary.get("files_scanned") or 0),
        sensitive_findings=int(summary.get("sensitive_findings") or 0),
        high_risk_files=int(summary.get("high_risk_files") or len(high_risk_records)),
        critical_files=len(critical_records),
        score_breakdown=score_breakdown,
        created_at=_utc_now_iso(),
        findings=[],
        alerts=[*scanner_alerts_by_file.values(), *insider_alerts],
        replace_scanner_alerts=False,
    )
    return True


def run_sample_data_scan(
    db_path: Path | str | None = None,
    *,
    sample_data_dir: Path = SAMPLE_DATA_DIR,
    correlated_events_path: Path = CORRELATED_EVENTS_PATH,
    insider_csv_path: Path = INSIDER_CSV_PATH,
) -> ScanResponse:
    """Scan ``sample_data`` only, persist masked results to SQLite, and return summary."""
    scanner = FileScanner(sample_data_dir)
    files = scanner.discover_files()
    if not files:
        raise FileNotFoundError(f"No supported files found in sample_data directory: {sample_data_dir}")

    created_at = _utc_now_iso()
    scanner_records: list[dict[str, Any]] = []
    flat_findings: list[dict[str, Any]] = []
    scanner_alerts: list[dict[str, Any]] = []
    high_risk_files = 0
    critical_files = 0

    for file_path in files:
        raw_report = scan_file(file_path, root_dir=sample_data_dir)
        file_name = _safe_file_name(scanner_file_name(raw_report))
        findings = sanitize_findings(raw_report.get("findings"))
        risk_level = _normalize_severity(raw_report.get("risk_level"))
        risk_score = int(raw_report.get("risk_score") or 0)

        sanitized_record = {
            "file_name": file_name,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "findings": findings,
        }
        scanner_records.append(sanitized_record)

        for finding in findings:
            flat_findings.append({"file_name": file_name, **finding})

        if risk_level in {"HIGH", "CRITICAL"}:
            high_risk_files += 1
            scanner_alerts.append(
                _sanitize_scanner_alert(
                    sanitized_record,
                    origin="live_scan",
                    source_report=None,
                    source_generated_at=None,
                    timestamp=created_at,
                )
            )
        if any(finding.get("risk") == "CRITICAL" for finding in findings):
            critical_files += 1

    scoring_events = load_operational_scoring_events(
        correlated_events_path=correlated_events_path,
        insider_csv_path=insider_csv_path,
    )
    score_breakdown = calculate_security_score_breakdown(scanner_records, scoring_events)

    scan_id = save_scan_and_alerts(
        db_path=db_path,
        origin="live_scan",
        source_report=None,
        source_generated_at=None,
        files_scanned=len(scanner_records),
        sensitive_findings=len(flat_findings),
        high_risk_files=high_risk_files,
        critical_files=critical_files,
        score_breakdown=score_breakdown,
        created_at=created_at,
        findings=flat_findings,
        alerts=scanner_alerts,
        replace_scanner_alerts=True,
    )

    return ScanResponse(
        scan_id=scan_id,
        target="sample_data",
        status="completed",
        origin="live_scan",
        files_scanned=len(scanner_records),
        sensitive_findings=len(flat_findings),
        high_risk_files=high_risk_files,
        critical_files=critical_files,
        security_score=score_breakdown["score"],
        security_score_label=str(score_breakdown["label"]),
        created_at=created_at,
    )


def get_security_score(db_path: Path | str | None = None) -> SecurityScoreResponse:
    """Return the latest persisted operational security score and metadata."""
    row = get_latest_security_score_row(db_path)
    if row is None:
        return SecurityScoreResponse(
            label=SECURITY_SCORE_INSUFFICIENT_DATA_LABEL,
            missing_sources=["scanner", "events"],
        )

    breakdown = row["score_breakdown"]
    return SecurityScoreResponse(
        scan_id=int(row["id"]),
        target="sample_data",
        origin=row["origin"],
        source_report=row.get("source_report"),
        source_generated_at=row.get("source_generated_at"),
        score=row["security_score"],
        label=str(row["security_score_label"]),
        formula_version=breakdown.get("formula_version"),
        total_penalty=breakdown.get("total_penalty"),
        missing_sources=[str(item) for item in (breakdown.get("missing_sources") or [])],
        heuristic_notice=breakdown.get("heuristic_notice"),
        components=breakdown.get("components") if isinstance(breakdown.get("components"), dict) else {},
        updated_at=row["created_at"],
    )


def get_alerts(
    db_path: Path | str | None = None,
    *,
    severity: str | None = None,
    source: str | None = None,
    limit: int = 50,
) -> AlertsListResponse:
    """Return sanitized alerts matching optional filters."""
    rows = list_alert_rows(db_path, severity=severity, source=source, limit=limit)
    alerts = [
        AlertResponse(
            id=int(row["id"]),
            source=row["source"],
            origin=row["origin"],
            source_report=row.get("source_report"),
            source_generated_at=row.get("source_generated_at"),
            scan_id=row.get("scan_id"),
            timestamp=row.get("timestamp"),
            severity=row["severity"],
            risk_score=int(row["risk_score"]),
            file_name=str(row["file_name"]),
            employee_id=row.get("employee_id"),
            action=row.get("action"),
            location=row.get("location"),
            device=row.get("device"),
            risk_status=row.get("risk_status"),
            reasons=[str(r) for r in (row.get("reasons") or [])],
            findings=[FindingResponse(**finding) for finding in sanitize_findings(row.get("findings"))],
        )
        for row in rows
    ]
    return AlertsListResponse(count=len(alerts), alerts=alerts)


def explain_alert_by_id(
    alert_id: int,
    db_path: Path | str | None = None,
    *,
    timeout: float = DEFAULT_GEMINI_TIMEOUT_SECONDS,
) -> AlertExplanationResponse | None:
    """Explain a single persisted alert using only allow-listed masked evidence."""
    row = get_alert_row(alert_id, db_path)
    if row is None:
        return None
    explanation = explain_alert(row, timeout=timeout)
    return AlertExplanationResponse(
        alert_id=int(row["id"]),
        mode=explanation.mode,
        is_ai_generated=explanation.is_ai_generated,
        label=explanation.label,
        provider=explanation.provider,
        model=explanation.model,
        fallback_reason=explanation.fallback_reason,
        summary=explanation.summary,
        why_flagged=explanation.why_flagged,
        recommended_next_steps=explanation.recommended_next_steps,
        disclaimer=explanation.disclaimer,
        evidence_fields_sent=explanation.evidence_fields_sent,
        generated_at=explanation.generated_at,
    )
