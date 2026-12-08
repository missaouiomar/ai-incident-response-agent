"""Sentinel AI - Advanced SOC dashboard for AI-assisted incident response."""

import html
import json
import logging
from datetime import date, timedelta
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

REPORT_DIR = Path(__file__).resolve().parent / "reports"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------
# PAGE CONFIGURATION
# ---------------------------------------------------------

st.set_page_config(
    page_title="Sentinel AI | SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------
# DESIGN SYSTEM
# ---------------------------------------------------------

BG = "#080D18"
BORDER = "#243247"
TEXT = "#E5EDF8"
MUTED = "#8B9BB4"
CYAN = "#38BDF8"
GREEN = "#34D399"
ORANGE = "#FBBF24"
RED = "#FB7185"
PURPLE = "#A78BFA"

COLORS = {
    "critical": RED,
    "high": ORANGE,
    "medium": CYAN,
    "low": GREEN,
    "block": RED,
    "monitor": CYAN,
    "failure": RED,
    "success": GREEN,
    "unknown": MUTED,
}

CHART_LAYOUT = {
    "template": "plotly_dark",
    "paper_bgcolor": "rgba(0,0,0,0)",
    "plot_bgcolor": "rgba(0,0,0,0)",
    "font": {"family": "Inter, sans-serif", "color": TEXT},
    "margin": {"l": 15, "r": 15, "t": 50, "b": 20},
    "legend": {"orientation": "h", "y": -0.2},
}

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'DM Sans', sans-serif;
    }

    .stApp {
        background: #080D18;
        color: #E5EDF8;
    }

    [data-testid="stHeader"] {
        background: rgba(8,13,24,0.9);
    }

    [data-testid="stSidebar"] {
        background: #0D1524;
        border-right: 1px solid #243247;
    }

    [data-testid="stSidebar"] > div:first-child {
        padding-top: 1.5rem;
    }

    .block-container {
        padding-top: 2rem;
        padding-bottom: 3rem;
        max-width: 1550px;
    }

    h1, h2, h3 {
        color: #E5EDF8 !important;
        letter-spacing: -0.5px;
    }

    h1 {
        font-weight: 800 !important;
    }

    [data-testid="stMetric"] {
        background: #111827;
        border: 1px solid #243247;
        border-radius: 14px;
        padding: 16px 18px;
    }

    [data-testid="stMetricLabel"] {
        color: #8B9BB4 !important;
    }

    [data-testid="stMetricValue"] {
        color: #38BDF8 !important;
        font-weight: 800;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #243247;
        border-radius: 12px;
        overflow: hidden;
    }

    .stButton > button,
    .stDownloadButton > button {
        background: #14243A;
        color: #38BDF8;
        border: 1px solid #285477;
        border-radius: 9px;
        font-weight: 600;
    }

    .stButton > button:hover,
    .stDownloadButton > button:hover {
        background: #1B3654;
        border-color: #38BDF8;
        color: white;
    }

    .soc-brand {
        font-size: 22px;
        font-weight: 800;
        color: #E5EDF8;
        letter-spacing: -1px;
    }

    .soc-brand span {
        color: #38BDF8;
    }

    .soc-subtitle {
        color: #8B9BB4;
        font-size: 13px;
        margin-top: 4px;
    }

    .page-eyebrow {
        color: #38BDF8;
        text-transform: uppercase;
        font-size: 11px;
        font-weight: 800;
        letter-spacing: 2px;
        margin-bottom: 7px;
    }

    .page-description {
        color: #8B9BB4;
        font-size: 14px;
        margin-top: -8px;
        margin-bottom: 24px;
    }

    .section-heading {
        color: #E5EDF8;
        font-size: 17px;
        font-weight: 700;
        margin-top: 22px;
        margin-bottom: 12px;
    }

    .metric-card {
        background: linear-gradient(145deg, #151F31, #101827);
        border: 1px solid #243247;
        border-radius: 14px;
        padding: 18px;
        min-height: 120px;
        position: relative;
        overflow: hidden;
    }

    .metric-card:after {
        content: "";
        position: absolute;
        top: 0;
        left: 0;
        width: 3px;
        height: 100%;
        background: var(--accent);
    }

    .metric-label {
        color: #8B9BB4;
        font-size: 12px;
        font-weight: 600;
    }

    .metric-value {
        color: #F1F5F9;
        font-size: 29px;
        font-weight: 800;
        margin-top: 10px;
    }

    .metric-note {
        color: #8495AD;
        font-size: 11px;
        margin-top: 5px;
    }

    .status-pill {
        display: inline-block;
        padding: 5px 11px;
        border-radius: 20px;
        font-size: 11px;
        font-weight: 700;
        background: #12352D;
        color: #34D399;
        border: 1px solid #24624E;
    }

    .info-panel {
        background: #111827;
        border: 1px solid #243247;
        border-radius: 13px;
        padding: 18px;
    }

    .info-label {
        color: #8B9BB4;
        font-size: 11px;
        text-transform: uppercase;
        letter-spacing: 1px;
    }

    .info-value {
        color: #E5EDF8;
        font-size: 15px;
        font-weight: 700;
        margin-top: 7px;
        overflow-wrap: anywhere;
    }

    .sidebar-footer {
        color: #71829B;
        font-size: 11px;
        line-height: 1.8;
        border-top: 1px solid #243247;
        padding-top: 14px;
        margin-top: 20px;
    }

    hr {
        border-color: #243247 !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------
# DATA LOADING AND NORMALIZATION
# ---------------------------------------------------------

COLUMNS = [
    "report_file",
    "generated_at",
    "timestamp",
    "event_time",
    "alert_id",
    "source_ip",
    "rule_id",
    "rule_level",
    "description",
    "action",
    "severity",
    "justification",
    "risk_score",
    "risk_level",
    "failure_count",
    "success_count",
    "success_after_failure",
    "timeline",
    "raw_report",
]


@st.cache_data(ttl=15)
def load_reports():
    """Load and validate JSON reports from the local reports directory."""

    reports = []

    if not REPORT_DIR.exists():
        return reports

    for path in sorted(REPORT_DIR.glob("alert_*.json")):
        try:
            with path.open("r", encoding="utf-8") as file:
                report = json.load(file)

            if not isinstance(report, dict):
                logger.warning("Skipping invalid report structure: %s", path.name)
                continue

            alert = report.get("alert") or {}
            triage = report.get("triage") or {}
            correlation = report.get("correlation") or {}

            if not all(
                isinstance(item, dict)
                for item in (alert, triage, correlation)
            ):
                logger.warning("Skipping malformed report: %s", path.name)
                continue

            rule = alert.get("rule") or {}
            if not isinstance(rule, dict):
                rule = {}

            timeline = correlation.get("timeline", [])
            if not isinstance(timeline, list):
                timeline = []

            generated_at = report.get("generated_at", "")
            alert_timestamp = alert.get("timestamp", "")

            reports.append({
                "report_file": path.name,
                "generated_at": generated_at,
                "timestamp": alert_timestamp,
                "event_time": generated_at or alert_timestamp,
                "alert_id": str(alert.get("alert_id", "")),
                "source_ip": str(alert.get("source_ip", "")),
                "rule_id": str(rule.get("id", "")),
                "rule_level": rule.get("level"),
                "description": str(rule.get("description", "")),
                "action": str(triage.get("action", "unknown")).lower(),
                "severity": str(triage.get("severity", "unknown")).lower(),
                "justification": str(triage.get("justification", "")),
                "risk_score": correlation.get("risk_score", 0),
                "risk_level": str(
                    correlation.get("risk_level", "unknown")
                ).lower(),
                "failure_count": correlation.get("failure_count", 0),
                "success_count": correlation.get("success_count", 0),
                "success_after_failure": (
                    correlation.get("success_after_failure", False) is True
                ),
                "timeline": timeline,
                "raw_report": report,
            })

        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Cannot load %s: %s", path.name, exc)

    return reports


def build_dataframe(reports):
    """Build the dashboard DataFrame and normalized fields."""

    data = pd.DataFrame(reports, columns=COLUMNS)

    if data.empty:
        return data

    data["risk_score"] = pd.to_numeric(
        data["risk_score"], errors="coerce"
    ).fillna(0).clip(0, 13)

    data["failure_count"] = pd.to_numeric(
        data["failure_count"], errors="coerce"
    ).fillna(0)

    data["success_count"] = pd.to_numeric(
        data["success_count"], errors="coerce"
    ).fillna(0)

    data["event_time"] = pd.to_datetime(
        data["event_time"],
        errors="coerce",
        utc=True,
    )

    for column in [
        "severity",
        "action",
        "risk_level",
        "source_ip",
        "rule_id",
        "alert_id",
        "description",
        "justification",
    ]:
        data[column] = data[column].fillna("").astype(str)

    return data


# ---------------------------------------------------------
# SHARED HELPERS
# ---------------------------------------------------------

def number(value, default=0):
    try:
        result = float(value)
        return result if pd.notna(result) else default
    except (TypeError, ValueError):
        return default


def safe_text(value):
    return html.escape(str(value if value is not None else "N/A"))


def metric_card(label, value, note="", accent=CYAN):
    st.markdown(
        f"""
        <div class="metric-card" style="--accent:{accent}">
            <div class="metric-label">{safe_text(label)}</div>
            <div class="metric-value">{safe_text(value)}</div>
            <div class="metric-note">{safe_text(note)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def info_card(label, value):
    st.markdown(
        f"""
        <div class="info-panel">
            <div class="info-label">{safe_text(label)}</div>
            <div class="info-value">{safe_text(value)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def section_title(title):
    st.markdown(
        f'<div class="section-heading">{safe_text(title)}</div>',
        unsafe_allow_html=True,
    )


def page_header(eyebrow, title, description):
    st.markdown(
        f"""
        <div class="page-eyebrow">{safe_text(eyebrow)}</div>
        <h1 style="font-size:31px;margin-bottom:15px">
            {safe_text(title)}
        </h1>
        <div class="page-description">{safe_text(description)}</div>
        """,
        unsafe_allow_html=True,
    )


def apply_chart_style(fig, height=330):
    fig.update_layout(**CHART_LAYOUT)
    fig.update_layout(height=height)
    fig.update_xaxes(
        showgrid=False,
        zeroline=False,
        linecolor=BORDER,
    )
    fig.update_yaxes(
        gridcolor="#202D40",
        zeroline=False,
        linecolor=BORDER,
    )
    return fig


def exportable_dataframe(data):
    """Remove nested report objects before CSV export."""

    excluded = {"raw_report", "timeline"}
    columns = [column for column in data.columns if column not in excluded]
    return data[columns].copy()


def render_export_controls(data, key_prefix):
    """Offer CSV export for the currently filtered results."""

    if data.empty:
        return

    csv_data = exportable_dataframe(data).to_csv(index=False).encode("utf-8-sig")

    st.download_button(
        "⬇ Download filtered results (CSV)",
        data=csv_data,
        file_name="sentinel_ai_incidents.csv",
        mime="text/csv",
        key=f"{key_prefix}_csv",
    )


# ---------------------------------------------------------
# FILTERING
# ---------------------------------------------------------

def apply_sidebar_filters(data):
    """Apply search, severity, action, date and risk filters."""

    with st.sidebar:
        st.markdown(
            """
            <div class="soc-brand">SENTINEL<span> AI</span></div>
            <div class="soc-subtitle">SECURITY OPERATIONS CENTER</div>
            """,
            unsafe_allow_html=True,
        )

        st.write("")
        st.divider()
        st.markdown("**WORKSPACE**")

        page = st.radio(
            "Navigation",
            [
                "Overview",
                "Alert Analytics",
                "Authentication Correlation",
                "Incident Reports",
            ],
            format_func=lambda value: {
                "Overview": "◈  Overview",
                "Alert Analytics": "▥  Alert Analytics",
                "Authentication Correlation": "⌁  Authentication",
                "Incident Reports": "▤  Incident Reports",
            }[value],
            label_visibility="collapsed",
        )

        st.divider()
        st.markdown("**DATA CONTROLS**")

        if st.button("↻ Refresh Reports", width="stretch"):
            load_reports.clear()
            st.rerun()

        st.caption(f"{len(data)} reports loaded")

        st.divider()
        st.markdown("**SEARCH**")

        search_query = st.text_input(
            "Search incidents",
            placeholder="IP, rule, alert ID, description...",
            key="global_incident_search",
        )

        st.divider()
        st.markdown("**FILTERS**")

        filtered = data.copy()

        if not data.empty:
            severities = sorted(data["severity"].dropna().unique().tolist())
            actions = sorted(data["action"].dropna().unique().tolist())
            risk_levels = sorted(data["risk_level"].dropna().unique().tolist())

            selected_severities = st.multiselect(
                "Severity",
                options=severities,
                default=severities,
            )

            selected_actions = st.multiselect(
                "AI decision",
                options=actions,
                default=actions,
            )

            selected_risk_levels = st.multiselect(
                "Risk level",
                options=risk_levels,
                default=risk_levels,
            )

            filtered = filtered[
                filtered["severity"].isin(selected_severities)
                & filtered["action"].isin(selected_actions)
                & filtered["risk_level"].isin(selected_risk_levels)
            ]

            min_risk = float(filtered["risk_score"].min()) if not filtered.empty else 0.0
            max_risk = float(filtered["risk_score"].max()) if not filtered.empty else 13.0

            if min_risk < max_risk:
                risk_range = st.slider(
                    "Risk score range",
                    min_value=0.0,
                    max_value=13.0,
                    value=(0.0, 13.0),
                    step=0.5,
                )
                filtered = filtered[
                    filtered["risk_score"].between(
                        risk_range[0], risk_range[1]
                    )
                ]

            st.markdown("**DATE RANGE**")

            date_mode = st.selectbox(
                "Time period",
                [
                    "All time",
                    "Last 24 hours",
                    "Last 7 days",
                    "Last 30 days",
                    "Custom range",
                ],
                index=0,
            )

            valid_dates = filtered["event_time"].dropna()

            if date_mode != "All time":
                if valid_dates.empty:
                    st.warning("No valid timestamps are available for date filtering.")
                elif date_mode == "Custom range":
                    min_date = valid_dates.min().date()
                    max_date = valid_dates.max().date()

                    date_range = st.date_input(
                        "Choose dates",
                        value=(min_date, max_date),
                        min_value=min_date,
                        max_value=max_date,
                    )

                    if isinstance(date_range, tuple) and len(date_range) == 2:
                        start_date, end_date = date_range
                        start = pd.Timestamp(start_date, tz="UTC")
                        end = pd.Timestamp(end_date, tz="UTC") + pd.Timedelta(days=1)

                        filtered = filtered[
                            filtered["event_time"].between(
                                start, end, inclusive="left"
                            )
                        ]
                else:
                    hours = {
                        "Last 24 hours": 24,
                        "Last 7 days": 24 * 7,
                        "Last 30 days": 24 * 30,
                    }[date_mode]

                    cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(hours=hours)
                    filtered = filtered[
                        filtered["event_time"].ge(cutoff)
                    ]

        if search_query.strip():
            search_columns = [
                "source_ip",
                "rule_id",
                "alert_id",
                "description",
                "justification",
                "report_file",
                "severity",
                "action",
            ]

            searchable = filtered[search_columns].fillna("").astype(str).agg(
                " ".join, axis=1
            )

            filtered = filtered[
                searchable.str.contains(
                    search_query.strip(),
                    case=False,
                    regex=False,
                    na=False,
                )
            ]

        filtered = filtered.reset_index(drop=True)

        st.caption(
            f"{len(filtered)} of {len(data)} reports displayed"
        )

        st.markdown(
            """
            <div class="sidebar-footer">
                <b>AI INCIDENT RESPONSE</b><br>
                Wazuh + Gemini<br>
                Data source: Local JSON reports<br>
                Mode: Read-only<br>
                Refresh: Manual
            </div>
            """,
            unsafe_allow_html=True,
        )

    return page, filtered


# ---------------------------------------------------------
# OVERVIEW
# ---------------------------------------------------------

def render_overview(data, total_reports):
    page_header(
        "SOC COMMAND CENTER",
        "Security Overview",
        "Centralized view of AI-assisted security incidents and triage activity.",
    )

    total = len(data)

    critical_high = int(
        data["severity"].isin(["critical", "high"]).sum()
    )

    monitor_count = int((data["action"] == "monitor").sum())
    block_count = int((data["action"] == "block").sum())
    avg_risk = data["risk_score"].mean() if total else 0
    suspicious = int(data["success_after_failure"].sum())

    cols = st.columns(5)

    metrics = [
        ("TOTAL INCIDENTS", total, "Filtered reports", CYAN),
        ("HIGH / CRITICAL", critical_high, "Priority incidents", RED),
        ("MONITOR", monitor_count, "AI monitor decisions", ORANGE),
        ("BLOCK DECISIONS", block_count, "Recorded AI decisions", PURPLE),
        ("AVG RISK SCORE", f"{avg_risk:.1f}/13", "Correlation risk", GREEN),
    ]

    for col, metric in zip(cols, metrics):
        with col:
            metric_card(*metric)

    st.caption(
        f"Showing {total} filtered reports out of {total_reports} available reports."
    )

    left, right = st.columns(2)

    with left:
        section_title("Incident Severity")

        counts = (
            data["severity"].value_counts()
            .rename_axis("Severity")
            .reset_index(name="Count")
        )

        if not counts.empty:
            fig = px.pie(
                counts,
                names="Severity",
                values="Count",
                hole=0.7,
                color="Severity",
                color_discrete_map=COLORS,
            )
            fig.update_traces(
                textposition="outside",
                textinfo="label+percent",
                marker={"line": {"color": BG, "width": 3}},
            )
            fig.add_annotation(
                text=f"<b>{total}</b><br><sup>Incidents</sup>",
                showarrow=False,
                font={"size": 19, "color": TEXT},
            )
            st.plotly_chart(
                apply_chart_style(fig, 320),
                width="stretch",
            )

    with right:
        section_title("AI Triage Distribution")

        counts = (
            data["action"].value_counts()
            .rename_axis("Decision")
            .reset_index(name="Count")
        )

        if not counts.empty:
            fig = px.bar(
                counts,
                x="Decision",
                y="Count",
                color="Decision",
                text="Count",
                color_discrete_map=COLORS,
            )
            fig.update_traces(textposition="outside", marker_line_width=0)
            st.plotly_chart(
                apply_chart_style(fig, 320),
                width="stretch",
            )

    section_title("Incident Trend")

    trend = data.dropna(subset=["event_time"]).copy()

    if not trend.empty:
        trend["date"] = trend["event_time"].dt.date
        daily = (
            trend.groupby(["date", "severity"])
            .size()
            .reset_index(name="incidents")
        )

        fig = px.line(
            daily,
            x="date",
            y="incidents",
            color="severity",
            markers=True,
            color_discrete_map=COLORS,
        )
        fig.update_layout(
            xaxis_title="Date",
            yaxis_title="Incidents",
        )
        st.plotly_chart(
            apply_chart_style(fig, 310),
            width="stretch",
        )
    else:
        st.info("No valid timestamps available for the trend chart.")

    cols = st.columns(3)

    with cols[0]:
        metric_card(
            "SUSPICIOUS AUTHENTICATIONS",
            suspicious,
            "Success after failure",
            ORANGE,
        )

    with cols[1]:
        metric_card(
            "FAILED LOGINS",
            int(data["failure_count"].sum()),
            "Correlated failures",
            RED,
        )

    with cols[2]:
        metric_card(
            "AVAILABLE REPORTS",
            total_reports,
            "Local JSON files",
            GREEN,
        )

    section_title("Recent Incidents")

    recent = data.sort_values(
        "event_time",
        ascending=False,
        na_position="last",
    ).head(15)

    display = recent[
        [
            "event_time",
            "rule_id",
            "source_ip",
            "severity",
            "action",
            "risk_score",
        ]
    ].copy()

    display["event_time"] = display["event_time"].astype(str)

    st.dataframe(
        display,
        width="stretch",
        hide_index=True,
        column_config={
            "event_time": "Event time (UTC)",
            "rule_id": "Wazuh rule",
            "source_ip": "Source IP",
            "severity": "Severity",
            "action": "AI decision",
            "risk_score": st.column_config.ProgressColumn(
                "Risk score",
                min_value=0,
                max_value=13,
                format="%.1f/13",
            ),
        },
    )

    render_export_controls(data, "overview")


# ---------------------------------------------------------
# ALERT ANALYTICS
# ---------------------------------------------------------

def render_analytics(data):
    page_header(
        "THREAT INTELLIGENCE",
        "Alert Analytics",
        "Explore alert trends, detection rules, severity and AI decisions.",
    )

    if data.empty:
        st.info("No alert data available.")
        return

    cols = st.columns(4)

    with cols[0]:
        metric_card("INCIDENTS", len(data), "Current selection", CYAN)

    with cols[1]:
        metric_card(
            "CRITICAL",
            int((data["severity"] == "critical").sum()),
            "Critical severity",
            RED,
        )

    with cols[2]:
        metric_card(
            "UNIQUE SOURCE IPs",
            data["source_ip"].replace("", pd.NA).nunique(),
            "Distinct source addresses",
            PURPLE,
        )

    with cols[3]:
        metric_card(
            "AVERAGE RISK",
            f"{data['risk_score'].mean():.1f}/13",
            "Correlation score",
            ORANGE,
        )

    left, right = st.columns(2)

    with left:
        section_title("Severity Breakdown")

        counts = (
            data["severity"].value_counts()
            .rename_axis("Severity")
            .reset_index(name="Count")
        )

        fig = px.pie(
            counts,
            names="Severity",
            values="Count",
            hole=0.55,
            color="Severity",
            color_discrete_map=COLORS,
        )
        fig.update_traces(marker={"line": {"color": BG, "width": 3}})
        st.plotly_chart(apply_chart_style(fig), width="stretch")

    with right:
        section_title("AI Triage Decisions")

        counts = (
            data["action"].value_counts()
            .rename_axis("Decision")
            .reset_index(name="Count")
        )

        fig = px.bar(
            counts,
            x="Decision",
            y="Count",
            color="Decision",
            text="Count",
            color_discrete_map=COLORS,
        )
        fig.update_traces(textposition="outside", marker_line_width=0)
        st.plotly_chart(apply_chart_style(fig), width="stretch")

    section_title("Top Wazuh Detection Rules")

    rules = (
        data["rule_id"].replace("", "Unknown")
        .value_counts()
        .head(10)
        .rename_axis("Rule ID")
        .reset_index(name="Alerts")
    )

    fig = px.bar(
        rules,
        x="Alerts",
        y="Rule ID",
        orientation="h",
        text="Alerts",
        color="Alerts",
        color_continuous_scale=["#164E63", CYAN],
    )
    fig.update_layout(coloraxis_showscale=False)
    fig.update_traces(textposition="outside")
    st.plotly_chart(apply_chart_style(fig, 350), width="stretch")

    section_title("Risk Score Distribution")

    fig = px.histogram(
        data,
        x="risk_score",
        nbins=10,
        color_discrete_sequence=[CYAN],
    )
    fig.update_layout(
        xaxis_title="Risk score",
        yaxis_title="Number of incidents",
        bargap=0.15,
    )
    st.plotly_chart(apply_chart_style(fig, 280), width="stretch")

    section_title("Incident Details")

    display = data[
        [
            "event_time",
            "rule_id",
            "description",
            "source_ip",
            "severity",
            "action",
            "risk_score",
        ]
    ].copy()

    display["event_time"] = display["event_time"].astype(str)

    st.dataframe(
        display,
        width="stretch",
        hide_index=True,
        column_config={
            "event_time": "Event time (UTC)",
            "rule_id": "Rule",
            "description": "Description",
            "source_ip": "Source IP",
            "severity": "Severity",
            "action": "AI decision",
            "risk_score": st.column_config.ProgressColumn(
                "Risk score",
                min_value=0,
                max_value=13,
                format="%.1f/13",
            ),
        },
    )

    render_export_controls(data, "analytics")


# ---------------------------------------------------------
# AUTHENTICATION CORRELATION
# ---------------------------------------------------------

def render_correlation(data):
    page_header(
        "BEHAVIORAL ANALYSIS",
        "Authentication Correlation",
        "Investigate failed logins, successful authentications and suspicious sequences.",
    )

    if data.empty:
        st.info("No correlation data available.")
        return

    failures = int(data["failure_count"].sum())
    successes = int(data["success_count"].sum())
    suspicious = int(data["success_after_failure"].sum())

    cols = st.columns(3)

    with cols[0]:
        metric_card("FAILED LOGINS", failures, "Correlated failures", RED)

    with cols[1]:
        metric_card("SUCCESSFUL LOGINS", successes, "Correlated successes", GREEN)

    with cols[2]:
        metric_card(
            "SUCCESS AFTER FAILURE",
            suspicious,
            "Potentially suspicious sequences",
            ORANGE,
        )

    section_title("Risk Score Distribution")

    fig = px.histogram(
        data,
        x="risk_score",
        nbins=10,
        color_discrete_sequence=[CYAN],
    )
    fig.update_layout(
        xaxis_title="Risk score",
        yaxis_title="Number of incidents",
        bargap=0.15,
    )
    st.plotly_chart(apply_chart_style(fig, 270), width="stretch")

    section_title("Incident Investigation")

    options = list(range(len(data)))

    selected_index = st.selectbox(
        "Select an incident",
        options=options,
        format_func=lambda index: (
            f"Rule {data.iloc[index]['rule_id']} | "
            f"{data.iloc[index]['severity'].upper()} | "
            f"{data.iloc[index]['source_ip']} | "
            f"Risk {number(data.iloc[index]['risk_score']):.1f}/13"
        ),
        key="correlation_selector",
    )

    selected = data.iloc[selected_index]

    cols = st.columns(3)

    with cols[0]:
        info_card("Source IP", selected["source_ip"] or "Unknown")

    with cols[1]:
        info_card("Risk level", selected["risk_level"].upper())

    with cols[2]:
        info_card(
            "Risk score",
            f"{number(selected['risk_score']):.1f}/13",
        )

    timeline = selected["timeline"]

    if not isinstance(timeline, list) or not timeline:
        st.info("No authentication timeline available for this incident.")
        return

    timeline_df = pd.DataFrame(timeline)

    expected = [
        "timestamp",
        "event_type",
        "username",
        "rule_id",
        "description",
    ]

    for column in expected:
        if column not in timeline_df.columns:
            timeline_df[column] = ""

    timeline_df["event_type"] = (
        timeline_df["event_type"].astype(str).str.lower()
    )

    timeline_df["parsed_time"] = pd.to_datetime(
        timeline_df["timestamp"],
        errors="coerce",
        utc=True,
    )

    timeline_df = timeline_df.dropna(
        subset=["parsed_time"]
    ).sort_values("parsed_time")

    section_title("Authentication Event Timeline")

    if not timeline_df.empty:
        timeline_df["event_number"] = range(1, len(timeline_df) + 1)

        fig = px.scatter(
            timeline_df,
            x="parsed_time",
            y="event_number",
            color="event_type",
            color_discrete_map=COLORS,
            hover_data=["username", "rule_id", "description"],
            labels={
                "parsed_time": "Event time",
                "event_number": "Event sequence",
                "event_type": "Event",
            },
        )
        fig.update_traces(
            marker={"size": 13, "line": {"width": 2, "color": BG}}
        )
        fig.update_yaxes(showticklabels=False, title="Event sequence")

        st.plotly_chart(apply_chart_style(fig, 300), width="stretch")

    st.dataframe(
        timeline_df[expected],
        width="stretch",
        hide_index=True,
        column_config={
            "timestamp": "Timestamp",
            "event_type": "Event",
            "username": "Username",
            "rule_id": "Rule ID",
            "description": "Description",
        },
    )

    timeline_csv = timeline_df[expected].to_csv(index=False).encode("utf-8-sig")

    st.download_button(
        "⬇ Download authentication timeline",
        data=timeline_csv,
        file_name="authentication_timeline.csv",
        mime="text/csv",
        key="timeline_download",
    )


# ---------------------------------------------------------
# INCIDENT REPORTS
# ---------------------------------------------------------

def render_reports(data):
    page_header(
        "INCIDENT MANAGEMENT",
        "Incident Reports",
        "Inspect reports, AI reasoning, correlation details and original JSON data.",
    )

    if data.empty:
        st.info("No reports available.")
        return

    st.markdown(
        f'<span class="status-pill">{len(data)} REPORTS AVAILABLE</span>',
        unsafe_allow_html=True,
    )

    st.write("")

    display = data[
        [
            "event_time",
            "alert_id",
            "rule_id",
            "source_ip",
            "severity",
            "action",
            "risk_score",
        ]
    ].copy()

    display["event_time"] = display["event_time"].astype(str)

    st.dataframe(
        display,
        width="stretch",
        hide_index=True,
        column_config={
            "event_time": "Event time (UTC)",
            "alert_id": "Alert ID",
            "rule_id": "Wazuh rule",
            "source_ip": "Source IP",
            "severity": "Severity",
            "action": "AI decision",
            "risk_score": st.column_config.ProgressColumn(
                "Risk score",
                min_value=0,
                max_value=13,
                format="%.1f/13",
            ),
        },
    )

    section_title("Report Investigation")

    selected_index = st.selectbox(
        "Choose a report",
        options=list(range(len(data))),
        format_func=lambda index: (
            f"{data.iloc[index]['report_file']} "
            f"({data.iloc[index]['severity'].upper()})"
        ),
        key="report_selector",
    )

    selected = data.iloc[selected_index]
    raw_report = selected["raw_report"]

    if raw_report.get("demo") is True:
        st.warning("This is a fictitious demonstration report.")

    section_title("AI Triage Analysis")

    st.markdown(
        f"""
        <div class="info-panel">
            <div class="info-label">AI justification</div>
            <div class="info-value" style="font-weight:400;line-height:1.7">
                {safe_text(selected['justification'])}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.write("")

    cols = st.columns(3)

    with cols[0]:
        info_card("Wazuh rule", selected["rule_id"] or "Unknown")

    with cols[1]:
        info_card("Severity", selected["severity"].upper())

    with cols[2]:
        info_card("AI decision", selected["action"].upper())

    cols = st.columns(3)

    with cols[0]:
        info_card("Source IP", selected["source_ip"] or "Unknown")

    with cols[1]:
        info_card(
            "Correlation risk",
            f"{number(selected['risk_score']):.1f}/13",
        )

    with cols[2]:
        info_card("Risk level", selected["risk_level"].upper())

    section_title("Authentication Summary")

    cols = st.columns(3)

    with cols[0]:
        metric_card(
            "FAILED LOGINS",
            int(number(selected["failure_count"])),
            "Correlated failures",
            RED,
        )

    with cols[1]:
        metric_card(
            "SUCCESSFUL LOGINS",
            int(number(selected["success_count"])),
            "Correlated successes",
            GREEN,
        )

    with cols[2]:
        metric_card(
            "SUCCESS AFTER FAILURE",
            "Yes" if selected["success_after_failure"] else "No",
            "Authentication sequence",
            ORANGE,
        )

    json_bytes = json.dumps(
        raw_report,
        indent=2,
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")

    st.download_button(
        "⬇ Download original JSON report",
        data=json_bytes,
        file_name=selected["report_file"],
        mime="application/json",
        key="selected_json_download",
    )

    with st.expander("View complete JSON report"):
        st.json(raw_report)

    render_export_controls(data, "reports")


# ---------------------------------------------------------
# MAIN APPLICATION
# ---------------------------------------------------------

def main():
    reports = load_reports()
    data = build_dataframe(reports)

    page, filtered = apply_sidebar_filters(data)

    st.markdown(
        """
        <div style="
            display:flex;
            justify-content:space-between;
            align-items:center;
            gap:10px;
            margin-bottom:24px;
            flex-wrap:wrap;
        ">
            <div style="color:#8B9BB4;font-size:12px">
                SECURITY MONITORING / INCIDENT RESPONSE
            </div>
            <div class="status-pill">● DASHBOARD READY</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if data.empty:
        st.info(
            "No valid SOC reports found. "
            "Generate reports with the SOC agent and refresh this dashboard."
        )
        return

    if filtered.empty:
        st.warning(
            "No reports match the current search and filters. "
            "Adjust the filters to see more incidents."
        )
        return

    if page == "Overview":
        render_overview(filtered, len(data))

    elif page == "Alert Analytics":
        render_analytics(filtered)

    elif page == "Authentication Correlation":
        render_correlation(filtered)

    elif page == "Incident Reports":
        render_reports(filtered)


if __name__ == "__main__":
    main()
