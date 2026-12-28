from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import pandas as pd
import streamlit as st

from config import UNIFIED_SECURITY_REPORT_PATH

REPORT_PATH = UNIFIED_SECURITY_REPORT_PATH


@dataclass(frozen=True)
class DashboardData:
    report: dict[str, Any]
    summary: dict[str, int]
    security_score: int
    risky_users: pd.DataFrame
    high_risk_files: pd.DataFrame
    critical_files: pd.DataFrame
    risk_trend: pd.DataFrame
    severity_counts: dict[str, int]
    risk_status_counts: dict[str, int]
    risk_score_bins: dict[str, int]
    critical_users: int
    model_info: dict[str, Any] = field(default_factory=dict)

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

    return DashboardData(
        report=report,
        summary={
            "files_scanned": int(summary.get("files_scanned", 0)),
            "sensitive_findings": int(summary.get("sensitive_findings", 0)),
            "high_risk_files": int(summary.get("high_risk_files", 0)),
            "events_analyzed": int(summary.get("events_analyzed", 0)),
            "anomalies_detected": int(summary.get("anomalies_detected", 0)),
        },
        security_score=int(report.get("security_score", 0)),
        risky_users=pd.DataFrame(insider_risk.get("top_risky_users", [])),
        high_risk_files=pd.DataFrame(data_security.get("high_risk_files", [])),
        critical_files=pd.DataFrame(data_security.get("critical_files", [])),
        risk_trend=pd.DataFrame(report.get("risk_trend", [])),
        severity_counts={str(k): int(v) for k, v in insider_risk.get("severity_counts", {}).items()},
        risk_status_counts={str(k): int(v) for k, v in insider_risk.get("risk_status_counts", {}).items()},
        risk_score_bins={str(k): int(v) for k, v in insider_risk.get("risk_score_bins", {}).items()},
        critical_users=int(insider_risk.get("critical_users", 0)),
        model_info=dict(insider_risk.get("model_info", {})) if isinstance(insider_risk.get("model_info"), dict) else {},
    )


def get_security_score() -> int:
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


def score_status(score: int) -> tuple[str, str]:
    if score >= 70:
        return "Strong", "success"
    if score >= 40:
        return "Needs attention", "warning"
    return "Elevated risk", "error"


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

    if data.security_score < 40:
        recommendations.append("Escalate the highest-risk events to the security operations team for immediate triage.")
    elif data.security_score < 70:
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
