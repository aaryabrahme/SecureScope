"""Create the dashboard's stable unified security-report contract."""

import json
import math
from datetime import datetime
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
from core.schema import RISK_SCORE_BIN_LABELS, SEVERITY_LEVELS, scanner_file_name
from logger import logger
from scanner.masking import mask_report_data


def load_report(path: str | Path) -> list[dict[str, Any]]:
    report_path = Path(path)
    if not report_path.exists():
        raise FileNotFoundError(f"Required report is missing: {report_path}")
    with report_path.open(encoding="utf-8") as report_file:
        data = json.load(report_file)
    if not isinstance(data, list):
        raise ValueError(f"Expected a list of records in report: {report_path}")
    return data


def calculate_security_score(scanner_data: list[dict[str, Any]], events: list[dict[str, Any]]) -> int:
    """Calculate a 0-100 posture score; higher values represent stronger posture."""
    high_risk_files = sum(item.get("risk_level") in {"HIGH", "CRITICAL"} for item in scanner_data)
    anomalies = sum(event.get("risk_status") == "ANOMALY" for event in events)
    return max(0, 100 - high_risk_files * 5 - min(anomalies // 5, 30))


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
        "security_score": calculate_security_score(scanner_data, events),
    }

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as report_file:
        json.dump(mask_report_data(report), report_file, indent=2)
    logger.info("Unified security report generated: %s", destination)
    return destination
