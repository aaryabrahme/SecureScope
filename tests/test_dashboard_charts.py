from core.schema import RISK_SCORE_BIN_LABELS
from dashboard import components
from dashboard.charts import (
    anomaly_distribution_chart,
    risk_distribution_chart,
    security_score_breakdown_chart,
    security_score_gauge,
    severity_chart,
)


def test_severity_chart_uses_all_event_counts_and_title():
    figure = severity_chart({"CRITICAL": 27, "HIGH": 20, "MEDIUM": 34, "LOW": 919})

    assert len(figure.data) == 4
    counts = {trace.name: int(trace.y[0]) for trace in figure.data}
    assert counts == {"CRITICAL": 27, "HIGH": 20, "MEDIUM": 34, "LOW": 919}
    assert all(trace.cliponaxis is False for trace in figure.data)
    assert figure.layout.yaxis.range[1] > 919
    assert "all correlated events" in figure.layout.title.text.lower()


def test_risk_distribution_chart_orders_bins_and_titles_all_events():
    bins = {"0-9": 10, "30-39": 25, "90-100": 3}

    figure = risk_distribution_chart(bins)

    assert len(figure.data) == 1
    bar = figure.data[0]
    assert list(bar.x) == list(RISK_SCORE_BIN_LABELS)
    assert [int(v) for v in bar.y] == [10, 0, 0, 25, 0, 0, 0, 0, 0, 3]
    assert bar.cliponaxis is False
    assert figure.layout.yaxis.range[1] > 25
    assert "all correlated events" in figure.layout.title.text.lower()


def test_anomaly_distribution_chart_uses_risk_status_counts_and_title():
    figure = anomaly_distribution_chart({"ANOMALY": 50, "NORMAL": 950, "UNKNOWN": 0, "OTHER": 2})

    assert len(figure.data) == 1
    pie = figure.data[0]
    assert dict(zip(pie.labels, [int(v) for v in pie.values])) == {
        "Anomaly": 50,
        "Expected": 950,
        "Unknown": 2,
    }
    assert "all correlated events" in figure.layout.title.text.lower()


def test_distribution_charts_return_empty_figure_when_missing_or_zero():
    for chart_fn in (severity_chart, risk_distribution_chart, anomaly_distribution_chart):
        assert len(chart_fn({}).data) == 0
        assert len(chart_fn({"A": 0, "B": 0}).data) == 0


def test_security_score_gauge_has_margins_for_axis_labels():
    figure = security_score_gauge(100)

    assert figure.layout.margin.r >= 40
    assert figure.layout.margin.l >= 36
    assert figure.layout.margin.t >= 56
    assert [tuple(step["range"]) for step in figure.data[0].gauge.steps] == [(0, 50), (50, 80), (80, 100)]
    assert len(security_score_gauge(None).data) == 0


def test_security_score_breakdown_chart_renders_components_and_handles_empty():
    assert len(security_score_breakdown_chart({}).data) == 0

    figure = security_score_breakdown_chart(
        {
            "components": {
                "critical_exposures": {"penalty": 35.0, "max_penalty": 40},
                "high_risk_file_share": {"penalty": 15.0, "max_penalty": 30},
                "recent_anomaly_rate": {"penalty": 16.3, "max_penalty": 30},
            }
        }
    )
    assert len(figure.data) == 2
    assert list(figure.data[1].x) == [16.3, 15.0, 35.0]


def test_metric_card_omits_tag_prefix_before_label(monkeypatch):
    rendered = []
    monkeypatch.setattr(components.st, "markdown", lambda html, unsafe_allow_html=False: rendered.append(html))

    components.metric_card("Files scanned", 6, "Data sources assessed", "neutral", "SCAN")

    assert len(rendered) == 1
    assert '<div class="metric-card-label">Files scanned</div>' in rendered[0]
    assert "SCAN" not in rendered[0]
