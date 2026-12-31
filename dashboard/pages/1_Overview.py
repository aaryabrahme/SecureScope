import pandas as pd
import streamlit as st

from charts import (
    anomaly_distribution_chart,
    risk_distribution_chart,
    risk_trend_chart,
    security_score_breakdown_chart,
    security_score_gauge,
    severity_chart,
)
from components import empty_state, metric_card, risk_table, status_badge
from constants import SECURITY_SCORE_MODERATE_THRESHOLD, SECURITY_SCORE_STRONG_THRESHOLD
from theme import page_header, premium_divider, section_header, setup_page, sidebar
from utils import (
    MODEL_EVALUATION_DISCLAIMER,
    available_columns,
    executive_recommendations,
    format_model_caption,
    format_score_display,
    load_dashboard_data,
    score_status,
)


setup_page()

try:
    data = load_dashboard_data()
except FileNotFoundError as error:
    sidebar()
    empty_state("No unified intelligence report", str(error))
    st.stop()

sidebar(data.generated_at, active_page="Security Posture")
page_header(
    "Security Command Center",
    "Enterprise posture analytics and prioritized security intelligence from the latest unified assessment.",
    data.generated_at,
)

status, tone = score_status(data.security_score)

section_header("Security posture", "The unified report's authoritative organizational security score.")
left, right = st.columns([3, 2])
with left:
    if data.security_score is None:
        empty_state(
            "Insufficient data for posture score",
            "Missing or empty scan or event log data. Run the full pipeline to compute a security score.",
        )
    else:
        st.plotly_chart(security_score_gauge(data.security_score), width="stretch")
with right:
    status_badge(status, tone)
    st.markdown("#### Organizational risk index")
    if data.security_score is None:
        st.write("N/A — insufficient data")
    else:
        st.write(f"{100 - data.security_score}/100 risk exposure")
    st.caption(
        f"Labels: Strong ≥ {SECURITY_SCORE_STRONG_THRESHOLD} · "
        f"Moderate {SECURITY_SCORE_MODERATE_THRESHOLD}–{SECURITY_SCORE_STRONG_THRESHOLD - 1} · "
        f"Weak < {SECURITY_SCORE_MODERATE_THRESHOLD}."
    )
    st.caption("Risk exposure is displayed as the inverse of the report's security score; it is not a separate backend calculation.")
st.caption("The sample data is intentionally exposed, so a Weak rating is expected.")

st.markdown("#### Score breakdown")
breakdown = data.security_score_breakdown
components = breakdown.get("components") if isinstance(breakdown, dict) else None
if not components:
    st.info("Score breakdown unavailable in this report. Regenerate the unified report to inspect each penalty component.")
else:
    breakdown_rows = [
        {
            "Component": "Base score",
            "Signal": "Starting posture",
            "Contribution": f"{breakdown.get('base_score', 100)}",
            "Max penalty": "—",
        },
    ]
    for key, label in (
        ("critical_exposures", "Critical exposures"),
        ("high_risk_file_share", "High-risk file share"),
        ("recent_anomaly_rate", "Recent anomaly rate"),
    ):
        comp = components.get(key) or {}
        penalty = comp.get("penalty")
        max_penalty = comp.get("max_penalty")
        breakdown_rows.append(
            {
                "Component": label,
                "Signal": str(comp.get("detail") or "Unavailable"),
                "Contribution": f"−{penalty:.1f}" if isinstance(penalty, (int, float)) else "N/A",
                "Max penalty": f"−{max_penalty:.0f}" if isinstance(max_penalty, (int, float)) else "—",
            }
        )
    breakdown_rows.append(
        {
            "Component": "Final score",
            "Signal": str(breakdown.get("label") or status),
            "Contribution": format_score_display(data.security_score),
            "Max penalty": "—",
        }
    )

    bd_left, bd_right = st.columns([2, 3])
    with bd_left:
        breakdown_fig = security_score_breakdown_chart(breakdown)
        if breakdown_fig.data:
            st.plotly_chart(breakdown_fig, width="stretch")
        else:
            empty_state("Penalties unavailable", "No scored components are available for charting.")
    with bd_right:
        st.dataframe(pd.DataFrame(breakdown_rows), width="stretch", hide_index=True)

    heuristic_notice = breakdown.get("heuristic_notice")
    if heuristic_notice:
        st.caption(heuristic_notice)
    if breakdown.get("formula"):
        st.caption(f"Formula (v{breakdown.get('formula_version', '2.0')}): `{breakdown['formula']}`")

premium_divider()
section_header("Data security intelligence", "Exposure signals from the scanner portion of the unified report.")
metrics = st.columns(4)
with metrics[0]:
    metric_card("Files scanned", data.summary["files_scanned"], "Data sources assessed", "neutral", "SCAN")
with metrics[1]:
    metric_card("Sensitive findings", data.summary["sensitive_findings"], "PII and secrets detected", "warning", "FIND")
with metrics[2]:
    metric_card("High-risk files", data.summary["high_risk_files"], "Require exposure review", "danger", "FILE")
with metrics[3]:
    metric_card("Critical exposures", len(data.critical_files), "Files with critical findings", "danger", "CRIT")

premium_divider()
section_header("Insider threat intelligence", "Prioritized event intelligence supplied by the unified report.")
model_caption = format_model_caption(data.model_info)
if model_caption:
    st.caption(model_caption)
st.caption(MODEL_EVALUATION_DISCLAIMER)
metrics = st.columns(4)
with metrics[0]:
    metric_card("Events analyzed", data.summary["events_analyzed"], "Activity records assessed", "neutral", "EVENT")
with metrics[1]:
    metric_card("Anomalies detected", data.summary["anomalies_detected"], "Across all analyzed activity", "danger", "ANOM")
with metrics[2]:
    metric_card("Top risky users", len(data.risky_users), "Included in the investigation queue", "warning", "USER")
with metrics[3]:
    metric_card("Critical users", data.critical_users, "Unique employees with critical events", "danger")

premium_divider()
section_header("Threat analytics", "Charts summarize all correlated events in this unified-report snapshot.")
row_one = st.columns(2)
with row_one[0]:
    if sum(data.severity_counts.values()) == 0:
        empty_state("Severity distribution unavailable", "Regenerate the unified report to include counts across all correlated events.")
    else:
        st.plotly_chart(severity_chart(data.severity_counts), width="stretch")
with row_one[1]:
    if sum(data.risk_score_bins.values()) == 0:
        empty_state("Risk distribution unavailable", "Regenerate the unified report to include risk score bins across all correlated events.")
    else:
        st.plotly_chart(risk_distribution_chart(data.risk_score_bins), width="stretch")

row_two = st.columns(2)
with row_two[0]:
    if sum(data.risk_status_counts.values()) == 0:
        empty_state("Anomaly distribution unavailable", "Regenerate the unified report to include anomaly counts across all correlated events.")
    else:
        st.plotly_chart(anomaly_distribution_chart(data.risk_status_counts), width="stretch")
with row_two[1]:
    if data.risk_trend.empty:
        empty_state("Risk trend unavailable", "The current unified report is a snapshot. Add a risk_trend field to future reports to enable longitudinal posture analytics.")
    else:
        st.plotly_chart(risk_trend_chart(data.risk_trend), width="stretch")

premium_divider()
section_header("Executive recommendations", "Action-oriented guidance based on the report's current posture and findings.")
for recommendation in executive_recommendations(data):
    st.write(f"• {recommendation}")

premium_divider()
section_header("Priority users", "Highest-risk events available for immediate investigation.")
if data.risky_users.empty:
    empty_state("No priority users", "No risky-user records were included in the current unified report.")
else:
    risk_table(data.risky_users, available_columns(data.risky_users, ["employee_id", "file_name", "action", "severity", "risk_score", "reasons"]))
