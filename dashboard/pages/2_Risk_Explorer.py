import streamlit as st

from components import empty_state, risk_table, status_badge
from theme import page_header, premium_divider, section_header, setup_page, sidebar
from utils import (
    available_columns,
    explanation_event_key,
    format_fallback_reason,
    load_dashboard_data,
)
from intelligence.assistant import (
    DEFAULT_GEMINI_TIMEOUT_SECONDS,
    build_safe_alert_evidence,
    explain_alert,
)

def format_reasons(reasons) -> list[str]:
    if isinstance(reasons, list):
        return [str(reason) for reason in reasons]
    if isinstance(reasons, str) and reasons.strip():
        return [reasons]
    return ["No rationale was included in the unified report."]


setup_page()

try:
    data = load_dashboard_data()
except FileNotFoundError as error:
    sidebar()
    empty_state("No unified intelligence report", str(error))
    st.stop()

sidebar(data.generated_at, active_page="Risk Explorer")
page_header(
    "Priority Investigations",
    "Filter and investigate the highest-risk insider events supplied by the current unified report.",
    data.generated_at,
)

events = data.risky_users.copy()
if events.empty:
    empty_state("No priority events", "The current unified report does not contain risky-user records.")
    st.stop()

section_header("Investigation queue", "Use filters to narrow the report's prioritized insider-risk events.")
filter_columns = st.columns(3)
with filter_columns[0]:
    severities = sorted(events["severity"].dropna().unique()) if "severity" in events else []
    selected_severities = st.multiselect("Severity", severities, default=severities)
with filter_columns[1]:
    actions = sorted(events["action"].dropna().unique()) if "action" in events else []
    selected_actions = st.multiselect("Action", actions, default=actions)
with filter_columns[2]:
    locations = sorted(events["location"].dropna().unique()) if "location" in events else []
    selected_locations = st.multiselect("Location", locations, default=locations)

if "severity" in events:
    events = events[events["severity"].isin(selected_severities)]
if "action" in events:
    events = events[events["action"].isin(selected_actions)]
if "location" in events:
    events = events[events["location"].isin(selected_locations)]

if events.empty:
    empty_state("No matching events", "Change or clear the filters to restore the investigation queue.")
    st.stop()

risk_table(events, available_columns(events, ["employee_id", "file_name", "action", "location", "severity", "risk_score"]))

premium_divider()
section_header("Investigation workspace", "Event facts and risk rationale from the unified report.")
event_labels = events.apply(
    lambda row: f"{row.get('employee_id', 'Unknown')} | {row.get('file_name', 'Unknown file')} | {row.get('risk_score', 0)}/100",
    axis=1,
)
selected_index = st.selectbox("Select event", event_labels.index, format_func=event_labels.get)
event = events.loc[selected_index]

overview, context = st.columns([2, 3])


with overview:

    severity = str(event.get("severity", "Unknown"))

    status_badge(
        severity,
        severity.lower()
    )


    st.markdown("### Risk Score")

    risk_score = float(event.get("risk_score", 0))


    st.metric(
        label="Threat Confidence",
        value=f"{int(risk_score)}/100",
    )

    st.progress(risk_score / 100)


with context:


    st.markdown("### Investigation Context")


    detail_columns = st.columns(2)


    with detail_columns[0]:

        st.caption("Activity")

        st.write(
            f"👤 Employee: {event.get('employee_id', 'Unknown')}"
        )

        st.write(
            f"📄 File: {event.get('file_name', 'Unknown')}"
        )

        st.write(
            f"⚡ Action: {event.get('action', 'Unknown')}"
        )


    with detail_columns[1]:

        st.caption("Access")

        st.write(
            f"🌍 Location: {event.get('location', 'Unknown')}"
        )

        st.write(
            f"💻 Device: {event.get('device', 'Unknown')}"
        )

        st.write(
            f"🔐 Sensitivity: {event.get('file_sensitivity', 'Unknown')}"
        )

premium_divider()
section_header("Risk rationale", "Signals included by the insider-risk analysis.")
for reason in format_reasons(event.get("reasons")):
    st.write(f"• {reason}")

st.info("Recommended workflow: validate the activity against access policy, review supporting audit logs, and record the disposition in your case-management process.")

premium_divider()
section_header(
    "Alert explanation assistant",
    "Generate an explanation for the selected alert only using masked, allow-listed evidence (no file contents, secrets, file name, employee ID, scenario, or is_anomaly).",
)

event_dict = event.to_dict()
event_key = explanation_event_key(event_dict, selected_index)
safe_evidence = build_safe_alert_evidence(event_dict)
cache = st.session_state.setdefault("alert_explanations", {})

if st.button("Explain selected alert", key=f"explain_{event_key}"):
    if event_key not in cache:
        with st.spinner("Generating alert explanation..."):
            cache[event_key] = explain_alert(
                event_dict,
                timeout=DEFAULT_GEMINI_TIMEOUT_SECONDS,
            )

explanation = cache.get(event_key)
if explanation is None:
    st.caption(
        "Click **Explain selected alert** to generate an advisory explanation. "
        "If a Gemini key is configured, masked alert evidence, including activity time, "
        "device and location, is sent to Google's Gemini API. "
        "Explanations are cached for this session."
    )
else:
    if explanation.is_ai_generated:
        status_badge(explanation.label, "neutral")
        st.caption(
            f"Source: Gemini ({explanation.model}) · Cached for this session · Advisory only."
        )
    else:
        status_badge(explanation.label, "warning")
        st.caption(
            f"{format_fallback_reason(explanation.fallback_reason)} · Cached for this session."
        )

    st.markdown(f"**Summary:** {explanation.summary}")

    st.markdown("**Why it was flagged**")
    for item in explanation.why_flagged:
        st.write(f"• {item}")

    st.markdown("**Recommended next steps**")
    for step in explanation.recommended_next_steps:
        st.write(f"• {step}")

    st.caption(explanation.disclaimer)

with st.expander("View masked evidence sent to assistant"):
    st.json(safe_evidence)
