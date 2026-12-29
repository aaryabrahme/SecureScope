from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from constants import SECURITY_SCORE_MODERATE_THRESHOLD, SECURITY_SCORE_STRONG_THRESHOLD
from core.schema import RISK_SCORE_BIN_LABELS, SEVERITY_LEVELS


BACKGROUND = "rgba(0,0,0,0)"
TEXT = "#e5edf7"
GRID = "#29435f"
SEVERITY_COLORS = {
    "LOW": "#33b679",
    "MEDIUM": "#f6c85f",
    "HIGH": "#f28e2b",
    "CRITICAL": "#e15759",
}


def apply_chart_theme(figure: go.Figure) -> go.Figure:
    figure.update_layout(
        paper_bgcolor=BACKGROUND,
        plot_bgcolor=BACKGROUND,
        font={"color": TEXT, "family": "Inter, Segoe UI, sans-serif"},
        margin={"l": 12, "r": 12, "t": 48, "b": 12},
        height=330,
        legend={"orientation": "h", "y": 1.12, "x": 1, "xanchor": "right"},
    )
    figure.update_xaxes(showgrid=False, linecolor=GRID)
    figure.update_yaxes(gridcolor=GRID)
    return figure


def security_score_gauge(score: int | None) -> go.Figure:
    if score is None:
        return go.Figure()

    figure = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"size": 42}},
            title={"text": "Security score"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#50b9c5"},
                "steps": [
                    {"range": [0, SECURITY_SCORE_MODERATE_THRESHOLD], "color": "#572c38"},
                    {"range": [SECURITY_SCORE_MODERATE_THRESHOLD, SECURITY_SCORE_STRONG_THRESHOLD], "color": "#5c4b27"},
                    {"range": [SECURITY_SCORE_STRONG_THRESHOLD, 100], "color": "#174a46"},
                ],
            },
        )
    )
    figure = apply_chart_theme(figure)
    figure.update_layout(margin={"l": 40, "r": 48, "t": 60, "b": 20})
    return figure


def security_score_breakdown_chart(breakdown: dict[str, Any]) -> go.Figure:
    """Horizontal bar chart showing points deducted per score component against its cap."""
    components = breakdown.get("components") if isinstance(breakdown, dict) else None
    if not isinstance(components, dict) or not components:
        return go.Figure()

    spec = (
        ("critical_exposures", "Critical exposures", "#e15759"),
        ("high_risk_file_share", "High-risk file share", "#f28e2b"),
        ("recent_anomaly_rate", "Recent alerts/day", "#f6c85f"),
    )
    rows = []
    for key, label, color in spec:
        comp = components.get(key) or {}
        penalty = comp.get("penalty")
        max_penalty = comp.get("max_penalty")
        if not isinstance(penalty, (int, float)) or not isinstance(max_penalty, (int, float)):
            continue
        rows.append(
            {
                "component": label,
                "penalty": float(penalty),
                "max_penalty": float(max_penalty),
                "color": color,
                "text": f"−{penalty:.1f} / {max_penalty:.0f}",
            }
        )

    if not rows:
        return go.Figure()

    # Reverse so the highest-priority component appears at the top.
    rows.reverse()
    frame = pd.DataFrame(rows)
    max_axis = float(frame["max_penalty"].max())

    figure = go.Figure()
    figure.add_bar(
        y=frame["component"],
        x=frame["max_penalty"],
        orientation="h",
        name="Max penalty",
        marker_color="rgba(143, 169, 198, 0.16)",
        hoverinfo="skip",
    )
    figure.add_bar(
        y=frame["component"],
        x=frame["penalty"],
        orientation="h",
        name="Points deducted",
        marker_color=frame["color"],
        text=frame["text"],
        textposition="outside",
        cliponaxis=False,
    )
    figure = apply_chart_theme(figure)
    figure.update_layout(
        barmode="overlay",
        title="Security score penalties",
        xaxis_title="Points deducted",
        yaxis_title="",
        showlegend=False,
        height=240,
        margin={"l": 12, "r": 70, "t": 48, "b": 24},
    )
    figure.update_xaxes(range=[0, max_axis * 1.18], showgrid=True, gridcolor=GRID)
    figure.update_yaxes(showgrid=False)
    return figure


def severity_chart(severity_counts: dict[str, int]) -> go.Figure:
    if not severity_counts or sum(severity_counts.values()) == 0:
        return go.Figure()

    ordered_keys = list(SEVERITY_LEVELS) + [k for k in severity_counts if k not in SEVERITY_LEVELS]
    counts = pd.DataFrame(
        {
            "severity": ordered_keys,
            "events": [int(severity_counts.get(key, 0)) for key in ordered_keys],
        }
    )
    figure = px.bar(
        counts,
        x="severity",
        y="events",
        color="severity",
        text="events",
        color_discrete_map=SEVERITY_COLORS,
        category_orders={"severity": ordered_keys},
        title="Severity distribution (all correlated events)",
    )
    figure.update_traces(textposition="outside", cliponaxis=False)
    figure = apply_chart_theme(figure)
    max_count = int(counts["events"].max())
    figure.update_yaxes(range=[0, max_count * 1.18])
    figure.update_layout(
        xaxis_title="Severity",
        yaxis_title="Events",
        showlegend=False,
        margin={"l": 12, "r": 12, "t": 64, "b": 12},
    )
    return figure


def risk_distribution_chart(risk_score_bins: dict[str, int]) -> go.Figure:
    if not risk_score_bins or sum(risk_score_bins.values()) == 0:
        return go.Figure()

    counts = pd.DataFrame(
        {
            "score_range": list(RISK_SCORE_BIN_LABELS),
            "events": [int(risk_score_bins.get(label, 0)) for label in RISK_SCORE_BIN_LABELS],
        }
    )
    figure = px.bar(
        counts,
        x="score_range",
        y="events",
        text="events",
        color_discrete_sequence=["#50b9c5"],
        category_orders={"score_range": list(RISK_SCORE_BIN_LABELS)},
        title="Risk score distribution (all correlated events)",
    )
    figure.update_traces(textposition="outside", cliponaxis=False)
    figure = apply_chart_theme(figure)
    max_count = int(counts["events"].max())
    figure.update_yaxes(range=[0, max_count * 1.18])
    figure.update_layout(
        xaxis_title="Risk score range",
        yaxis_title="Events",
        margin={"l": 12, "r": 12, "t": 64, "b": 12},
    )
    return figure


def anomaly_distribution_chart(risk_status_counts: dict[str, int]) -> go.Figure:
    if not risk_status_counts or sum(risk_status_counts.values()) == 0:
        return go.Figure()

    label_map = {"ANOMALY": "Anomaly", "NORMAL": "Expected"}
    aggregated: dict[str, int] = {}
    for status, count in risk_status_counts.items():
        value = int(count)
        if value <= 0:
            continue
        label = label_map.get(status, "Unknown")
        aggregated[label] = aggregated.get(label, 0) + value

    if not aggregated:
        return go.Figure()

    counts = pd.DataFrame(
        {
            "status": list(aggregated.keys()),
            "events": list(aggregated.values()),
        }
    )
    figure = px.pie(
        counts,
        names="status",
        values="events",
        hole=0.62,
        color="status",
        color_discrete_map={"Anomaly": "#ef6b73", "Expected": "#50c8a7", "Unknown": "#8fa9c6"},
        title="Anomaly status (all correlated events)",
    )
    figure.update_traces(textinfo="percent")
    figure = apply_chart_theme(figure)
    figure.update_layout(
        margin={"l": 12, "r": 12, "t": 64, "b": 36},
        legend={"orientation": "h", "y": -0.08, "x": 0.5, "xanchor": "center"},
    )
    return figure


def risk_trend_chart(trend: pd.DataFrame) -> go.Figure:
    if trend.empty or not {"timestamp", "security_score"}.issubset(trend.columns):
        return go.Figure()

    figure = px.line(trend, x="timestamp", y="security_score", markers=True)
    figure.update_traces(line={"color": "#50b9c5", "width": 3})
    figure.update_layout(xaxis_title="Assessment", yaxis_title="Security score")
    return apply_chart_theme(figure)
