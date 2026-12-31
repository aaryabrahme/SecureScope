from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import pandas as pd
import streamlit as st

from config import UNIFIED_SECURITY_REPORT_PATH
from constants import (
    SECURITY_SCORE_INSUFFICIENT_DATA_LABEL,
    SECURITY_SCORE_MODERATE_THRESHOLD,
    SECURITY_SCORE_STRONG_THRESHOLD,
)

REPORT_PATH = UNIFIED_SECURITY_REPORT_PATH


@dataclass(frozen=True)
class DashboardData:
    report: dict[str, Any]
    summary: dict[str, int]
    security_score: int | None
    risky_users: pd.DataFrame
    high_risk_files: pd.DataFrame
    critical_files: pd.DataFrame
    risk_trend: pd.DataFrame
    severity_counts: dict[str, int]
    risk_status_counts: dict[str, int]
    risk_score_bins: dict[str, int]
    critical_users: int
    model_info: dict[str, Any] = field(default_factory=dict)
    security_score_breakdown: dict[str, Any] = field(default_factory=dict)

    @property
    def generated_at(self) -> str:
        return str(self.report.get("generated_at", "Unknown"))


@st.cache_data(show_spinner=False)
def _read_report(report_mtime: float) -> dict[str, Any]:
    del report_mtime

    with REPORT_PATH.open(encoding="utf-8") as report_file:
        report = json.load(report_file)
    if not isinstance(report, dict):
        raise ValueError(f"Unified report must be a JSON object: {REPORT_PATH}")
    return report


def load_security_report() -> dict[str, Any]:
    if not REPORT_PATH.exists():
        raise FileNotFoundError(
            f"Missing unified report: {REPORT_PATH}. Run `python main.py` from the repository root."
        )

    return _read_report(REPORT_PATH.stat().st_mtime)


def load_unified_report() -> dict[str, Any]:
    return load_security_report()


def load_dashboard_data() -> DashboardData:
    report = load_security_report()
    summary = report.get("summary", {})
    data_security = report.get("data_security", {})
    insider_risk = report.get("insider_risk", {})

    raw_score = report.get("security_score")
    parsed_score = (
        int(raw_score)
        if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool)
        else None
    )
    raw_breakdown = report.get("security_score_breakdown")

    return DashboardData(
        report=report,
        summary={
            "files_scanned": int(summary.get("files_scanned", 0)),
            "sensitive_findings": int(summary.get("sensitive_findings", 0)),
            "high_risk_files": int(summary.get("high_risk_files", 0)),
            "events_analyzed": int(summary.get("events_analyzed", 0)),
            "anomalies_detected": int(summary.get("anomalies_detected", 0)),
        },
        security_score=parsed_score,
        risky_users=pd.DataFrame(insider_risk.get("top_risky_users", [])),
        high_risk_files=pd.DataFrame(data_security.get("high_risk_files", [])),
        critical_files=pd.DataFrame(data_security.get("critical_files", [])),
        risk_trend=pd.DataFrame(report.get("risk_trend", [])),
        severity_counts={str(k): int(v) for k, v in insider_risk.get("severity_counts", {}).items()},
        risk_status_counts={str(k): int(v) for k, v in insider_risk.get("risk_status_counts", {}).items()},
        risk_score_bins={str(k): int(v) for k, v in insider_risk.get("risk_score_bins", {}).items()},
        critical_users=int(insider_risk.get("critical_users", 0)),
        model_info=dict(insider_risk.get("model_info", {})) if isinstance(insider_risk.get("model_info"), dict) else {},
        security_score_breakdown=dict(raw_breakdown) if isinstance(raw_breakdown, dict) else {},
    )


def get_security_score() -> int | None:
    return load_dashboard_data().security_score


def get_data_security_summary() -> dict[str, int]:
    data = load_dashboard_data()
    return {
        "files_scanned": data.summary["files_scanned"],
        "sensitive_findings": data.summary["sensitive_findings"],
        "high_risk_files": data.summary["high_risk_files"],
        "critical_exposures": len(data.critical_files),
    }


def get_insider_risk_summary() -> dict[str, int]:
    data = load_dashboard_data()
    highest_risk_score = 0
    if not data.risky_users.empty and "risk_score" in data.risky_users:
        highest_risk_score = int(data.risky_users["risk_score"].max())

    return {
        "events_analyzed": data.summary["events_analyzed"],
        "anomalies_detected": data.summary["anomalies_detected"],
        "critical_users": data.critical_users,
        "highest_risk_score": highest_risk_score,
    }


def score_status(score: int | None) -> tuple[str, str]:
    if score is None:
        return SECURITY_SCORE_INSUFFICIENT_DATA_LABEL, "neutral"
    if score >= SECURITY_SCORE_STRONG_THRESHOLD:
        return "Strong", "success"
    if score >= SECURITY_SCORE_MODERATE_THRESHOLD:
        return "Moderate", "warning"
    return "Weak", "error"


def format_score_display(score: int | None, suffix: str = "/100") -> str:
    """Format a security score for display, handling missing data explicitly."""
    if score is None:
        return "N/A"
    return f"{score}{suffix}"


def format_score_breakdown_caption(breakdown: dict[str, Any]) -> str:
    """Format a concise one-line summary of security score penalties or missing inputs."""
    if not breakdown:
        return ""
    missing = breakdown.get("missing_sources") or []
    if missing:
        return f"Insufficient data: missing {', '.join(str(source) for source in missing)} report data."

    components = breakdown.get("components") or {}
    if not components:
        return ""

    labels = (
        ("critical_exposures", "Critical"),
        ("high_risk_file_share", "High-risk share"),
        ("recent_anomaly_rate", "Recent alerts/day"),
    )
    parts: list[str] = []
    for key, label in labels:
        comp = components.get(key) or {}
        penalty = comp.get("penalty")
        if isinstance(penalty, (int, float)):
            parts.append(f"{label} −{penalty:.1f}")
    if not parts:
        return ""
    return "Heuristic penalties: " + " · ".join(parts)


def format_model_caption(model_info: dict[str, Any]) -> str:
    """Format chosen anomaly model provenance and test-only metrics for dashboard display."""
    if not model_info or not model_info.get("model_name"):
        return ""

    parts = [f"Active model: {model_info['model_name']}"]
    if model_info.get("feature_set"):
        parts.append(f"Features: {model_info['feature_set']}")
    if model_info.get("threshold") is not None:
        parts.append(f"Threshold: {float(model_info['threshold']):.4f}")
    if model_info.get("train_end_date"):
        parts.append(f"Trained through: {model_info['train_end_date']}")

    test_metrics = model_info.get("test_metrics") or {}
    if test_metrics:
        metric_bits = []
        if test_metrics.get("precision") is not None:
            metric_bits.append(f"P={test_metrics['precision']:.3f}")
        if test_metrics.get("recall") is not None:
            metric_bits.append(f"R={test_metrics['recall']:.3f}")
        if test_metrics.get("pr_auc") is not None:
            metric_bits.append(f"PR-AUC={test_metrics['pr_auc']:.3f}")
        if test_metrics.get("alerts_per_day") is not None:
            metric_bits.append(f"Alerts/day={test_metrics['alerts_per_day']:.2f}")
        if metric_bits:
            parts.append("Test period only: " + ", ".join(metric_bits))

    return " · ".join(parts)


MODEL_EVALUATION_DISCLAIMER = (
    "Note: Dashboard counts and risk scores across all dates are operational indicators, "
    "NOT evaluation results. Model evaluation metrics are reported from the held-out test period only."
)


def available_columns(dataframe: pd.DataFrame, columns: list[str]) -> list[str]:
    return [column for column in columns if column in dataframe.columns]


def count_severity(dataframe: pd.DataFrame, severity: str) -> int:
    if dataframe.empty or "severity" not in dataframe:
        return 0

    return int(dataframe["severity"].eq(severity).sum())


def executive_recommendations(data: DashboardData) -> list[str]:
    recommendations: list[str] = []

    if data.security_score is None:
        missing = data.security_score_breakdown.get("missing_sources") or []
        detail = f" ({', '.join(missing)})" if missing else ""
        recommendations.append(
            f"Run the missing pipeline stages{detail} so SecureScope can compute a posture score."
        )
    elif data.security_score < SECURITY_SCORE_MODERATE_THRESHOLD:
        recommendations.append("Escalate the highest-risk events to the security operations team for immediate triage.")
    elif data.security_score < SECURITY_SCORE_STRONG_THRESHOLD:
        recommendations.append("Prioritize validation of high-risk users and close outstanding data exposure findings.")
    else:
        recommendations.append("Maintain continuous monitoring and validate that high-risk findings have documented owners.")

    if not data.critical_files.empty:
        recommendations.append("Contain critical file exposures and rotate any credentials found in scanned content.")

    if count_severity(data.risky_users, "CRITICAL"):
        recommendations.append("Review critical insider-risk events with the employee manager and identity team.")

    if data.summary["anomalies_detected"]:
        recommendations.append("Review anomaly evidence against access policy before closing or escalating each investigation.")

    return recommendations


_FALLBACK_REASON_MESSAGES: dict[str, str] = {
    "missing_api_key": "GEMINI_API_KEY is not set; showing deterministic rule-based explanation.",
    "invalid_model": "GEMINI_MODEL is invalid; showing deterministic rule-based explanation.",
    "timeout": "Gemini API request timed out; showing deterministic rule-based explanation.",
    "http_error": "Gemini API returned an error; showing deterministic rule-based explanation.",
    "network_error": "Gemini API could not be reached; showing deterministic rule-based explanation.",
    "invalid_response": "Gemini API returned an unusable response; showing deterministic rule-based explanation.",
}


def format_fallback_reason(reason: str | None) -> str:
    """Map an assistant fallback code to a safe user-facing message."""
    if not reason:
        return "Showing deterministic rule-based explanation."
    return _FALLBACK_REASON_MESSAGES.get(
        str(reason),
        "Gemini API unavailable; showing deterministic rule-based explanation.",
    )


def explanation_event_key(event: dict[str, Any], index: Any) -> str:
    """Build a stable session-cache key identifying a single selected event."""
    parts = (
        str(index),
        str(event.get("timestamp") or ""),
        str(event.get("file_name") or ""),
        str(event.get("risk_score") or ""),
        str(event.get("action") or ""),
    )
    return "|".join(parts)
