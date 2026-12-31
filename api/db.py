"""Stdlib SQLite persistence layer for the SecureScope API."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from config import API_DB_PATH
from scanner.masking import MASKED_VALUE, mask_report_data

FORBIDDEN_KEYS: frozenset[str] = frozenset({"scenario", "is_anomaly", "path"})


def get_db_path(db_path: Path | str | None = None) -> Path:
    """Resolve the active SQLite database path."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("SECURESCOPE_DB_PATH")
    if env_path:
        return Path(env_path)
    return API_DB_PATH


def strip_forbidden_keys(value: Any) -> Any:
    """Recursively remove ground-truth labels and host paths from JSON-like data."""
    if isinstance(value, list):
        return [strip_forbidden_keys(item) for item in value]
    if isinstance(value, dict):
        return {
            key: strip_forbidden_keys(val)
            for key, val in value.items()
            if key not in FORBIDDEN_KEYS
        }
    return value


def _assert_masked_findings(findings: list[dict[str, Any]]) -> None:
    """Raise ValueError if any finding value is not explicitly redacted."""
    for finding in findings:
        if finding.get("value") != MASKED_VALUE:
            raise ValueError("Refusing to persist unmasked finding value.")


def connect_db(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys enabled and dict-like rows."""
    resolved = get_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Path | str | None = None) -> Path:
    """Create API tables and constraints if they do not already exist."""
    resolved = get_db_path(db_path)
    with connect_db(resolved) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL CHECK (target = 'sample_data'),
                status TEXT NOT NULL,
                origin TEXT NOT NULL CHECK (origin IN ('seeded_report', 'live_scan')),
                source_report TEXT,
                source_generated_at TEXT,
                files_scanned INTEGER NOT NULL,
                sensitive_findings INTEGER NOT NULL,
                high_risk_files INTEGER NOT NULL,
                critical_files INTEGER NOT NULL,
                security_score INTEGER,
                security_score_label TEXT NOT NULL,
                score_breakdown_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                file_name TEXT NOT NULL,
                finding_type TEXT NOT NULL,
                masked_value TEXT NOT NULL CHECK (masked_value = '[REDACTED]'),
                risk TEXT NOT NULL,
                reason TEXT,
                entropy REAL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL CHECK (source IN ('scanner', 'insider_risk')),
                origin TEXT NOT NULL CHECK (origin IN ('seeded_report', 'live_scan')),
                source_report TEXT,
                source_generated_at TEXT,
                scan_id INTEGER,
                timestamp TEXT,
                severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
                risk_score INTEGER NOT NULL,
                file_name TEXT NOT NULL,
                employee_id TEXT,
                action TEXT,
                location TEXT,
                device TEXT,
                risk_status TEXT,
                reasons_json TEXT NOT NULL DEFAULT '[]',
                findings_json TEXT NOT NULL DEFAULT '[]',
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_sort
                ON alerts (risk_score DESC, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity
                ON alerts (severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_source
                ON alerts (source);
            CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id
                ON scan_findings (scan_id);
            """
        )
    return resolved


def check_db_health(db_path: Path | str | None = None) -> bool:
    """Verify SQLite is reachable and accepts queries."""
    try:
        with connect_db(db_path) as conn:
            conn.execute("SELECT 1").fetchone()
        return True
    except sqlite3.Error:
        return False


def has_any_scan(db_path: Path | str | None = None) -> bool:
    """Return True when the scans table already contains at least one row."""
    with connect_db(db_path) as conn:
        row = conn.execute("SELECT 1 FROM scans LIMIT 1").fetchone()
    return row is not None


def save_scan_and_alerts(
    *,
    db_path: Path | str | None = None,
    origin: str,
    source_report: str | None,
    source_generated_at: str | None,
    files_scanned: int,
    sensitive_findings: int,
    high_risk_files: int,
    critical_files: int,
    score_breakdown: dict[str, Any],
    created_at: str,
    findings: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    replace_scanner_alerts: bool,
) -> int:
    """Persist a scan summary, masked findings, and sanitized alerts atomically."""
    clean_breakdown = strip_forbidden_keys(mask_report_data(score_breakdown))
    _assert_masked_findings(findings)
    for alert in alerts:
        _assert_masked_findings(alert.get("findings") or [])

    score = clean_breakdown.get("score")
    label = str(clean_breakdown.get("label") or "Insufficient data")

    with connect_db(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                target,
                status,
                origin,
                source_report,
                source_generated_at,
                files_scanned,
                sensitive_findings,
                high_risk_files,
                critical_files,
                security_score,
                security_score_label,
                score_breakdown_json,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "sample_data",
                "completed",
                origin,
                source_report,
                source_generated_at,
                int(files_scanned),
                int(sensitive_findings),
                int(high_risk_files),
                int(critical_files),
                int(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
                label,
                json.dumps(clean_breakdown),
                created_at,
            ),
        )
        scan_id = int(cursor.lastrowid)

        if findings:
            conn.executemany(
                """
                INSERT INTO scan_findings (
                    scan_id,
                    file_name,
                    finding_type,
                    masked_value,
                    risk,
                    reason,
                    entropy
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        str(item["file_name"]),
                        str(item["type"]),
                        MASKED_VALUE,
                        str(item["risk"]),
                        item.get("reason"),
                        item.get("entropy"),
                    )
                    for item in findings
                ],
            )

        if replace_scanner_alerts:
            conn.execute("DELETE FROM alerts WHERE source = 'scanner'")

        if alerts:
            conn.executemany(
                """
                INSERT INTO alerts (
                    source,
                    origin,
                    source_report,
                    source_generated_at,
                    scan_id,
                    timestamp,
                    severity,
                    risk_score,
                    file_name,
                    employee_id,
                    action,
                    location,
                    device,
                    risk_status,
                    reasons_json,
                    findings_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(alert["source"]),
                        str(alert["origin"]),
                        alert.get("source_report"),
                        alert.get("source_generated_at"),
                        scan_id,
                        alert.get("timestamp"),
                        str(alert["severity"]),
                        int(alert["risk_score"]),
                        str(alert["file_name"]),
                        alert.get("employee_id"),
                        alert.get("action"),
                        alert.get("location"),
                        alert.get("device"),
                        alert.get("risk_status"),
                        json.dumps(strip_forbidden_keys(alert.get("reasons") or [])),
                        json.dumps(strip_forbidden_keys(mask_report_data(alert.get("findings") or []))),
                    )
                    for alert in alerts
                ],
            )

    return scan_id


def get_latest_security_score_row(db_path: Path | str | None = None) -> dict[str, Any] | None:
    """Fetch the most recent scan row carrying security score breakdown data."""
    with connect_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                id,
                target,
                origin,
                source_report,
                source_generated_at,
                security_score,
                security_score_label,
                score_breakdown_json,
                created_at
            FROM scans
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["score_breakdown"] = strip_forbidden_keys(json.loads(result.pop("score_breakdown_json")))
    return result


def _hydrate_alert_row(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["reasons"] = strip_forbidden_keys(json.loads(item.pop("reasons_json")))
    item["findings"] = strip_forbidden_keys(mask_report_data(json.loads(item.pop("findings_json"))))
    return item


def get_alert_row(alert_id: int, db_path: Path | str | None = None) -> dict[str, Any] | None:
    """Fetch a single sanitized alert by primary key."""
    with connect_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                id,
                source,
                origin,
                source_report,
                source_generated_at,
                scan_id,
                timestamp,
                severity,
                risk_score,
                file_name,
                employee_id,
                action,
                location,
                device,
                risk_status,
                reasons_json,
                findings_json
            FROM alerts
            WHERE id = ?
            """,
            (int(alert_id),),
        ).fetchone()
    if row is None:
        return None
    return _hydrate_alert_row(row)


def list_alert_rows(
    db_path: Path | str | None = None,
    *,
    severity: str | None = None,
    source: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Query sanitized alerts with optional parameterized filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity)
    if source is not None:
        clauses.append("source = ?")
        params.append(source)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    with connect_db(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT
                id,
                source,
                origin,
                source_report,
                source_generated_at,
                scan_id,
                timestamp,
                severity,
                risk_score,
                file_name,
                employee_id,
                action,
                location,
                device,
                risk_status,
                reasons_json,
                findings_json
            FROM alerts
            {where_sql}
            ORDER BY risk_score DESC, timestamp DESC, id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    return [_hydrate_alert_row(row) for row in rows]
