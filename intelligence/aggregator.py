"""Create the dashboard's stable unified security-report contract."""

import json
import math
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from anomaly.model_manager import load_model_metadata
from config import (
    ANOMALY_LATEST_REPORT,
    CORRELATED_EVENTS_PATH,
    MODEL_METADATA_PATH,
    SCANNER_LATEST_REPORT,
    UNIFIED_SECURITY_REPORT_PATH,
)
from constants import (
    SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY,
    SECURITY_SCORE_ANOMALY_MAX_PENALTY,
    SECURITY_SCORE_ANOMALY_WINDOW_DAYS,
    SECURITY_SCORE_BASE,
    SECURITY_SCORE_CRITICAL_BASE_PENALTY,
    SECURITY_SCORE_CRITICAL_MAX_PENALTY,
    SECURITY_SCORE_CRITICAL_PER_FILE_PENALTY,
    SECURITY_SCORE_HIGH_RISK_MAX_PENALTY,
    SECURITY_SCORE_INSUFFICIENT_DATA_LABEL,
    SECURITY_SCORE_MODERATE_THRESHOLD,
    SECURITY_SCORE_STRONG_THRESHOLD,
)
from core.schema import RISK_SCORE_BIN_LABELS, SEVERITY_LEVELS, scanner_file_name
from logger import logger
from scanner.masking import mask_report_data

SECURITY_SCORE_FORMULA_VERSION = "2.0"
SECURITY_SCORE_HEURISTIC_NOTICE = (
    "Heuristic formula: weights, penalty caps, and posture thresholds are the project "
    "author's own judgment (not an industry-standard benchmark). The "
    f"{SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY:.1f} alerts/day saturation limit assumes "
    "an organization of roughly this dataset's size (~100 employees / ~200 access events/day)."
)


def load_report(path: str | Path) -> list[dict[str, Any]]:
    report_path = Path(path)
    if not report_path.exists():
        raise FileNotFoundError(f"Required report is missing: {report_path}")
    with report_path.open(encoding="utf-8") as report_file:
        data = json.load(report_file)
    if not isinstance(data, list):
        raise ValueError(f"Expected a list of records in report: {report_path}")
    return data


def security_score_label(score: int | None) -> str:
    """Map a 0-100 posture score (or None for insufficient data) to its canonical label."""
    if score is None:
        return SECURITY_SCORE_INSUFFICIENT_DATA_LABEL
    if score >= SECURITY_SCORE_STRONG_THRESHOLD:
        return "Strong"
    if score >= SECURITY_SCORE_MODERATE_THRESHOLD:
        return "Moderate"
    return "Weak"


def _parse_event_date(raw_timestamp: Any) -> date | None:
    """Parse an event timestamp into a calendar date, returning None if missing/invalid."""
    if isinstance(raw_timestamp, datetime):
        return raw_timestamp.date()
    if isinstance(raw_timestamp, date):
        return raw_timestamp
    if not isinstance(raw_timestamp, str):
        return None
    text = raw_timestamp.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).date()
    except ValueError:
        return None


def _extract_scoring_events(
    events: list[dict[str, Any]],
    anomaly_data: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Allowlist only operational fields (risk_status, timestamp) for posture scoring.

    Ground-truth columns such as ``is_anomaly`` and ``scenario`` are never read
    or forwarded. If correlated events omit ``timestamp``, fall back to matching
    positions in ``anomaly_data`` when lengths match.
    """
    use_anomaly_timestamps = (
        isinstance(anomaly_data, list)
        and len(anomaly_data) == len(events)
        and not any(_parse_event_date(event.get("timestamp")) is not None for event in events)
    )
    sanitized: list[dict[str, Any]] = []
    for index, event in enumerate(events):
        ts = event.get("timestamp")
        if ts is None and use_anomaly_timestamps and anomaly_data is not None:
            ts = anomaly_data[index].get("timestamp")
        sanitized.append(
            {
                "risk_status": event.get("risk_status"),
                "timestamp": ts,
            }
        )
    return sanitized


def calculate_security_score_breakdown(
    scanner_data: list[dict[str, Any]] | None,
    events: list[dict[str, Any]] | None,
    *,
    window_days: int = SECURITY_SCORE_ANOMALY_WINDOW_DAYS,
) -> dict[str, Any]:
    """Calculate the 0-100 organizational security score and its component breakdown.

    Formula (project author's heuristic; higher score means stronger posture):
        score = round(max(0, 100 - P_crit - P_high_risk - P_anomaly))

    Components (strictly operational — never reads ``is_anomaly`` or ``scenario``):
        - P_crit (max 40): 0 if no files have CRITICAL findings, else
          min(40, 15 + 10 * critical_files). Covers PASSWORD_EXPOSURE,
          AWS_ACCESS_KEY, GITHUB_TOKEN, and any other CRITICAL finding.
          Presence + capped count avoids diluting real exposures in large repos.
        - P_high_risk (max 30): 30 * (high_risk_files / files_scanned), where
          high-risk means ``risk_level`` in {"HIGH", "CRITICAL"}.
        - P_anomaly (max 30): 30 * min(recent_alerts_per_day / 5.0, 1.0) over
          the trailing ``window_days`` (default 7) ending on the latest event date.
          The 5.0 alerts/day saturation limit assumes an organization of roughly
          this demo dataset's size (~100 employees / ~200 access events/day).

    Missing or empty scanner or event inputs yield ``score=None`` and
    ``label="Insufficient data"`` rather than a perfect 100 score.
    """
    if window_days <= 0:
        raise ValueError("window_days must be positive")

    scanner_records = scanner_data if isinstance(scanner_data, list) else []
    event_records = events if isinstance(events, list) else []

    missing_sources: list[str] = []
    if not scanner_records:
        missing_sources.append("scanner")
    if not event_records:
        missing_sources.append("events")

    # 1. Critical exposure component & high-risk file share component
    if scanner_records:
        critical_files_count = 0
        password_exposure_files = 0
        critical_finding_types: dict[str, int] = {}
        high_risk_files_count = 0
        files_scanned = len(scanner_records)

        for item in scanner_records:
            if item.get("risk_level") in {"HIGH", "CRITICAL"}:
                high_risk_files_count += 1

            findings = item.get("findings") or []
            file_has_critical = False
            file_has_password = False
            for finding in findings:
                if finding.get("risk") != "CRITICAL":
                    continue
                file_has_critical = True
                finding_type = str(finding.get("type") or "CRITICAL")
                critical_finding_types[finding_type] = critical_finding_types.get(finding_type, 0) + 1
                if finding_type == "PASSWORD_EXPOSURE":
                    file_has_password = True
            if file_has_critical:
                critical_files_count += 1
            if file_has_password:
                password_exposure_files += 1

        if critical_files_count == 0:
            p_crit_raw = 0.0
        else:
            p_crit_raw = min(
                float(SECURITY_SCORE_CRITICAL_MAX_PENALTY),
                float(
                    SECURITY_SCORE_CRITICAL_BASE_PENALTY
                    + SECURITY_SCORE_CRITICAL_PER_FILE_PENALTY * critical_files_count
                ),
            )
        crit_detail = (
            "0 files with CRITICAL findings"
            if critical_files_count == 0
            else (
                f"{critical_files_count} file(s) with CRITICAL findings "
                f"({password_exposure_files} plaintext password file(s))"
            )
        )
        critical_component: dict[str, Any] = {
            "penalty": round(p_crit_raw, 1),
            "max_penalty": SECURITY_SCORE_CRITICAL_MAX_PENALTY,
            "critical_files": critical_files_count,
            "password_exposure_files": password_exposure_files,
            "finding_types": critical_finding_types,
            "detail": crit_detail,
        }

        share = high_risk_files_count / files_scanned
        p_high_raw = float(SECURITY_SCORE_HIGH_RISK_MAX_PENALTY) * min(share, 1.0)
        high_risk_component: dict[str, Any] = {
            "penalty": round(p_high_raw, 1),
            "max_penalty": SECURITY_SCORE_HIGH_RISK_MAX_PENALTY,
            "high_risk_files": high_risk_files_count,
            "files_scanned": files_scanned,
            "share": round(share, 4),
            "share_pct": round(share * 100, 1),
            "detail": f"{high_risk_files_count} / {files_scanned} scanned files ({share * 100:.1f}%)",
        }
    else:
        p_crit_raw = 0.0
        p_high_raw = 0.0
        critical_component = {
            "penalty": None,
            "max_penalty": SECURITY_SCORE_CRITICAL_MAX_PENALTY,
            "critical_files": 0,
            "password_exposure_files": 0,
            "finding_types": {},
            "detail": "Insufficient data: no scanner results available",
        }
        high_risk_component = {
            "penalty": None,
            "max_penalty": SECURITY_SCORE_HIGH_RISK_MAX_PENALTY,
            "high_risk_files": 0,
            "files_scanned": 0,
            "share": None,
            "share_pct": None,
            "detail": "Insufficient data: no scanner results available",
        }

    # 2. Recent anomaly alerts/day component (strictly allowlisted fields)
    if event_records:
        event_rows = [
            (event.get("risk_status"), _parse_event_date(event.get("timestamp")))
            for event in event_records
        ]
        parsed_dates = [event_date for _, event_date in event_rows if event_date is not None]

        if parsed_dates:
            window_end = max(parsed_dates)
            earliest_date = min(parsed_dates)
            observed_span_days = (window_end - earliest_date).days + 1
            effective_window_days = min(window_days, observed_span_days)
            window_start = window_end - timedelta(days=effective_window_days - 1)
            recent_anomalies = sum(
                1
                for status, event_date in event_rows
                if status == "ANOMALY" and event_date is not None and window_start <= event_date <= window_end
            )
            window_mode = "trailing_days"
            window_start_str: str | None = window_start.isoformat()
            window_end_str: str | None = window_end.isoformat()
            alerts_per_day = recent_anomalies / effective_window_days
            anom_detail = (
                f"{alerts_per_day:.2f} alerts/day ({recent_anomalies} in last {effective_window_days} day(s))"
            )
        else:
            effective_window_days = 1
            recent_anomalies = sum(1 for status, _ in event_rows if status == "ANOMALY")
            window_mode = "no_timestamp_fallback"
            window_start_str = None
            window_end_str = None
            alerts_per_day = recent_anomalies / effective_window_days
            anom_detail = (
                f"{alerts_per_day:.2f} alerts/day ({recent_anomalies} total; timestamps unavailable, 1-day snapshot)"
            )

        p_anom_raw = float(SECURITY_SCORE_ANOMALY_MAX_PENALTY) * min(
            alerts_per_day / SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY, 1.0
        )
        anomaly_component: dict[str, Any] = {
            "penalty": round(p_anom_raw, 1),
            "max_penalty": SECURITY_SCORE_ANOMALY_MAX_PENALTY,
            "recent_anomalies": recent_anomalies,
            "window_days": effective_window_days,
            "window_start": window_start_str,
            "window_end": window_end_str,
            "window_mode": window_mode,
            "alerts_per_day": round(alerts_per_day, 2),
            "full_penalty_alerts_per_day": SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY,
            "detail": anom_detail,
        }
    else:
        p_anom_raw = 0.0
        anomaly_component = {
            "penalty": None,
            "max_penalty": SECURITY_SCORE_ANOMALY_MAX_PENALTY,
            "recent_anomalies": 0,
            "window_days": window_days,
            "window_start": None,
            "window_end": None,
            "window_mode": "missing",
            "alerts_per_day": None,
            "full_penalty_alerts_per_day": SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY,
            "detail": "Insufficient data: no event log data available",
        }

    if missing_sources:
        score: int | None = None
        total_penalty: float | None = None
    else:
        total_penalty = round(p_crit_raw + p_high_raw + p_anom_raw, 1)
        score = int(round(max(0.0, float(SECURITY_SCORE_BASE) - p_crit_raw - p_high_raw - p_anom_raw)))

    return {
        "formula_version": SECURITY_SCORE_FORMULA_VERSION,
        "formula": "round(max(0, 100 - critical_exposure_penalty - high_risk_share_penalty - anomaly_rate_penalty))",
        "heuristic_notice": SECURITY_SCORE_HEURISTIC_NOTICE,
        "base_score": SECURITY_SCORE_BASE,
        "score": score,
        "total_penalty": total_penalty,
        "label": security_score_label(score),
        "missing_sources": missing_sources,
        "thresholds": {
            "strong_min": SECURITY_SCORE_STRONG_THRESHOLD,
            "moderate_min": SECURITY_SCORE_MODERATE_THRESHOLD,
        },
        "components": {
            "critical_exposures": critical_component,
            "high_risk_file_share": high_risk_component,
            "recent_anomaly_rate": anomaly_component,
        },
    }


def calculate_security_score(
    scanner_data: list[dict[str, Any]] | None,
    events: list[dict[str, Any]] | None,
) -> int | None:
    """Calculate a 0-100 posture score, or None when scan or log data is missing."""
    return calculate_security_score_breakdown(scanner_data, events)["score"]


def build_event_distributions(events: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Aggregate severity, anomaly status, and 10-point risk score counts over all events."""
    severity_counts: dict[str, int] = {level: 0 for level in SEVERITY_LEVELS}
    risk_status_counts: dict[str, int] = {"ANOMALY": 0, "NORMAL": 0}
    risk_score_bins: dict[str, int] = {label: 0 for label in RISK_SCORE_BIN_LABELS}

    for event in events:
        severity = event.get("severity")
        if isinstance(severity, str) and severity:
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        status = event.get("risk_status")
        if status in ("ANOMALY", "NORMAL"):
            risk_status_counts[status] += 1
        else:
            risk_status_counts["UNKNOWN"] = risk_status_counts.get("UNKNOWN", 0) + 1

        raw_score = event.get("risk_score")
        if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool) and math.isfinite(raw_score):
            bin_index = min(max(int(raw_score), 0) // 10, len(RISK_SCORE_BIN_LABELS) - 1)
            risk_score_bins[RISK_SCORE_BIN_LABELS[bin_index]] += 1

    return {
        "severity_counts": severity_counts,
        "risk_status_counts": risk_status_counts,
        "risk_score_bins": risk_score_bins,
    }


def count_critical_users(events: list[dict[str, Any]]) -> int:
    """Count unique employees with at least one CRITICAL event across all events."""
    return len(
        {
            str(event["employee_id"])
            for event in events
            if event.get("severity") == "CRITICAL" and event.get("employee_id")
        }
    )


def _extract_model_info(
    events: list[dict[str, Any]],
    metadata_path: str | Path = MODEL_METADATA_PATH,
) -> dict[str, Any]:
    """Build model provenance summary for the dashboard from metadata and/or event records."""
    meta = load_model_metadata(Path(metadata_path))
    if meta:
        return {
            "model_name": meta.get("model_name"),
            "feature_set": meta.get("feature_set"),
            "threshold": meta.get("threshold"),
            "artifact_version": meta.get("artifact_version"),
            "feature_version": meta.get("feature_version"),
            "train_end_date": meta.get("train_end_date"),
            "trained_at": meta.get("trained_at"),
            "validation_metrics": meta.get("validation_metrics", {}),
            "test_metrics": meta.get("test_metrics", {}),
            "evaluation_notice": (
                "Dashboard counts across all dates are operational risk indicators, NOT evaluation results. "
                "Reported metrics are from the held-out chronological test period only."
            ),
        }

    for event in events:
        if event.get("anomaly_model"):
            return {
                "model_name": event.get("anomaly_model"),
                "threshold": event.get("anomaly_threshold"),
                "evaluation_notice": (
                    "Dashboard counts across all dates are operational risk indicators, NOT evaluation results."
                ),
            }
    return {}


def create_security_report(
    scanner_path: str | Path = SCANNER_LATEST_REPORT,
    anomaly_path: str | Path = ANOMALY_LATEST_REPORT,
    events_path: str | Path = CORRELATED_EVENTS_PATH,
    output_path: str | Path = UNIFIED_SECURITY_REPORT_PATH,
    model_metadata_path: str | Path = MODEL_METADATA_PATH,
) -> Path:
    """Generate the dashboard report from scanner, anomaly, and correlated-event data."""
    scanner_data = load_report(scanner_path)
    anomaly_data = load_report(anomaly_path)
    events = load_report(events_path)

    high_risk_files = [
        item for item in scanner_data if item.get("risk_level") in {"HIGH", "CRITICAL"}
    ]
    critical_files = [
        item for item in scanner_data
        if any(finding.get("risk") == "CRITICAL" for finding in item.get("findings", []))
    ]
    top_events = sorted(events, key=lambda event: event.get("risk_score", 0), reverse=True)[:10]
    distributions = build_event_distributions(events)
    anomalies_detected = distributions["risk_status_counts"]["ANOMALY"]
    critical_users = count_critical_users(events)
    model_info = _extract_model_info(events, metadata_path=model_metadata_path)
    scoring_events = _extract_scoring_events(events, anomaly_data)
    score_breakdown = calculate_security_score_breakdown(scanner_data, scoring_events)

    for file_record in high_risk_files:
        file_record.setdefault("file_name", scanner_file_name(file_record))
        file_record.setdefault("file", file_record["file_name"])

    report = {
        "schema_version": "1.0",
        "project": "SecureScope",
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "data_notice": (
            "Scanner findings and anomaly results are local demo analysis outputs; "
            "anomaly status is not confirmation of malicious activity. "
            "Dashboard scores across all dates are operational indicators, NOT evaluation results."
        ),
        "summary": {
            "files_scanned": len(scanner_data),
            "sensitive_findings": sum(len(item.get("findings", [])) for item in scanner_data),
            "high_risk_files": len(high_risk_files),
            "events_analyzed": len(anomaly_data),
            "anomalies_detected": anomalies_detected,
        },
        "data_security": {
            "high_risk_files": high_risk_files,
            "critical_files": critical_files,
        },
        "insider_risk": {
            "top_risky_users": top_events,
            "severity_counts": distributions["severity_counts"],
            "risk_status_counts": distributions["risk_status_counts"],
            "risk_score_bins": distributions["risk_score_bins"],
            "critical_users": critical_users,
            "model_info": model_info,
        },
        "security_score": score_breakdown["score"],
        "security_score_breakdown": score_breakdown,
    }

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as report_file:
        json.dump(mask_report_data(report), report_file, indent=2)
    logger.info("Unified security report generated: %s", destination)
    return destination
