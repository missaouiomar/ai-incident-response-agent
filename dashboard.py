
"""Modern SOC dashboard for AI-assisted incident response."""

import html
import json
import logging
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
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
PANEL = "#111827"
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
}

CHART_LAYOUT = {
    "template": "plotly_dark",
    "paper_bgcolor": "rgba(0,0,0,0)",
    "plot_bgcolor": "rgba(0,0,0,0)",
    "font": {"family": "Inter, sans-serif", "color": TEXT},
    "margin": {"l": 15, "r": 15, "t": 55, "b": 15},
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
        max-width: 1500px;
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
        padding: 18px 20px;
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

    div[data-testid="stSelectbox"] label,
    div[data-testid="stMultiSelect"] label {
        color: #AFC0D8;
    }

    .stButton > button {
        background: #14243A;
        color: #38BDF8;
        border: 1px solid #285477;
        border-radius: 9px;
        font-weight: 600;
        transition: all 0.2s ease;
    }

    .stButton > button:hover {
        background: #1B3654;
        border-color: #38BDF8;
        color: white;
    }

    div[role="radiogroup"] label {
        background: transparent;
        border-radius: 8px;
        padding: 8px 10px;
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
        min-height: 125px;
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
# DATA
# ---------------------------------------------------------


@st.cache_data(ttl=10)
def load_reports():
    """Load valid JSON SOC reports."""

    reports = []

    if not REPORT_DIR.exists():
        return reports

    for path in sorted(REPORT_DIR.glob("alert_*.json")):
        try:
            with path.open("r", encoding="utf-8") as file:
                report = json.load(file)

            if not isinstance(report, dict):
                continue

            alert = report.get("alert") or {}
            triage = report.get("triage") or {}
            correlation = report.get("correlation") or {}

            if not all(
                isinstance(item, dict)
                for item in (alert, triage, correlation)
            ):
                continue

            rule = alert.get("rule") or {}

            if not isinstance(rule, dict):
                rule = {}

            reports.append({
                "report_file": path.name,
                "generated_at": report.get("generated_at", ""),
                "timestamp": alert.get("timestamp", ""),
                "alert_id": alert.get("alert_id", ""),
                "source_ip": alert.get("source_ip", ""),
                "rule_id": str(rule.get("id", "")),
                "rule_level": rule.get("level"),
                "description": rule.get("description", ""),
                "action": str(triage.get("action", "unknown")).lower(),
                "severity": str(triage.get("severity", "unknown")).lower(),
                "justification": triage.get("justification", ""),
                "risk_score": correlation.get("risk_score", 0),
                "risk_level": str(
                    correlation.get("risk_level", "unknown")
                ).lower(),
                "failure_count": correlation.get("failure_count", 0),
                "success_count": correlation.get("success_count", 0),
                "success_after_failure": correlation.get(
                    "success_after_failure", False
                ),
                "timeline": correlation.get("timeline", []),
                "raw_report": report,
            })

        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Cannot load %s: %s", path, exc)

    return reports


def number(value, default=0):
    try:
        return float(value)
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


# ---------------------------------------------------------
# OVERVIEW
# ---------------------------------------------------------


def render_overview(data):
    page_header(
        "SOC COMMAND CENTER",
        "Security Overview",
        "Real-time view of AI-assisted security incidents and triage activity.",
    )

    total = len(data)

    critical_high = int(
        data["severity"].isin(["critical", "high"]).sum()
    ) if total else 0

    monitor_count = int(
        (data["action"] == "monitor").sum()
    ) if total else 0

    block_count = int(
        (data["action"] == "block").sum()
    ) if total else 0

    avg_risk = (
        data["risk_score"].apply(number).mean()
        if total else 0
    )

    cols = st.columns(4)

    with cols[0]:
        metric_card("TOTAL INCIDENTS", total, "Loaded SOC reports", CYAN)

    with cols[1]:
        metric_card(
            "HIGH / CRITICAL",
            critical_high,
            "Incidents requiring attention",
            RED,
        )

    with cols[2]:
        metric_card("MONITOR DECISIONS", monitor_count, "Observe and investigate", ORANGE)

    with cols[3]:
        metric_card("BLOCK DECISIONS", block_count, "Recorded triage decisions", PURPLE)

    st.write("")

    left, right = st.columns([1.1, 1])

    with left:
        section_title("Incident Severity")

        severity_counts = (
            data["severity"].value_counts()
            .rename_axis("Severity")
            .reset_index(name="Count")
        )

        if not severity_counts.empty:
            fig = px.pie(
                severity_counts,
                names="Severity",
                values="Count",
                hole=0.72,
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
        section_title("Triage Distribution")

        action_counts = (
            data["action"].value_counts()
            .rename_axis("Action")
            .reset_index(name="Count")
        )

        if not action_counts.empty:
            fig = px.bar(
                action_counts,
                x="Action",
                y="Count",
                color="Action",
                text="Count",
                color_discrete_map=COLORS,
            )
            fig.update_traces(
                textposition="outside",
                marker_line_width=0,
            )
            st.plotly_chart(
                apply_chart_style(fig, 320),
                width="stretch",
            )

    cols = st.columns(2)

    with cols[0]:
        metric_card(
            "AVERAGE RISK SCORE",
            f"{avg_risk:.1f}/10",
            "Average correlation score",
            PURPLE,
        )

    with cols[1]:
        metric_card(
            "REPORTS AVAILABLE",
            total,
            "Local JSON report files",
            GREEN,
        )

    section_title("Recent Incidents")

    if total:
        recent = data.copy()
        recent["generated_at"] = pd.to_datetime(
            recent["generated_at"],
            errors="coerce",
            utc=True,
        )
        recent = recent.sort_values(
            "generated_at",
            ascending=False,
        )

        display = recent[
            [
                "generated_at",
                "rule_id",
                "source_ip",
                "severity",
                "action",
                "risk_score",
            ]
        ].copy()

        display["generated_at"] = display["generated_at"].astype(str)

        st.dataframe(
            display,
            width="stretch",
            hide_index=True,
            column_config={
                "generated_at": "Generated at",
                "rule_id": "Wazuh rule",
                "source_ip": "Source IP",
                "severity": "Severity",
                "action": "AI decision",
                "risk_score": st.column_config.ProgressColumn(
                    "Risk score",
                    min_value=0,
                    max_value=10,
                    format="%.0f/10",
                ),
            },
        )
    else:
        st.info("No incidents match the current filters.")


# ---------------------------------------------------------
# ALERT ANALYTICS
# ---------------------------------------------------------


def render_analytics(data):
    page_header(
        "THREAT INTELLIGENCE",
        "Alert Analytics",
        "Explore severity, detection rules and AI triage decisions.",
    )

    if data.empty:
        st.info("No alert data available.")
        return

    col1, col2 = st.columns(2)

    with col1:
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
        fig.update_traces(
            marker={"line": {"color": BG, "width": 3}}
        )
        st.plotly_chart(
            apply_chart_style(fig),
            width="stretch",
        )

    with col2:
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
        fig.update_traces(
            textposition="outside",
            marker_line_width=0,
        )
        st.plotly_chart(
            apply_chart_style(fig),
            width="stretch",
        )

    section_title("Top Wazuh Detection Rules")

    rules = (
        data["rule_id"]
        .replace("", "Unknown")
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
    st.plotly_chart(
        apply_chart_style(fig, 350),
        width="stretch",
    )

    section_title("Incident Severity Details")

    st.dataframe(
        data[
            [
                "rule_id",
                "description",
                "severity",
                "action",
                "source_ip",
            ]
        ],
        width="stretch",
        hide_index=True,
        column_config={
            "rule_id": "Rule",
            "description": "Description",
            "severity": "Severity",
            "action": "AI decision",
            "source_ip": "Source IP",
        },
    )


# ---------------------------------------------------------
# AUTHENTICATION CORRELATION
# ---------------------------------------------------------


def render_correlation(data):
    page_header(
        "BEHAVIORAL ANALYSIS",
        "Authentication Correlation",
        "Investigate authentication failures, successful logins and risk patterns.",
    )

    if data.empty:
        st.info("No correlation data available.")
        return

    failures = sum(data["failure_count"].apply(number))
    successes = sum(data["success_count"].apply(number))

    suspicious = int(
        data["success_after_failure"].apply(
            lambda value: value is True
        ).sum()
    )

    cols = st.columns(3)

    with cols[0]:
        metric_card("FAILED LOGINS", int(failures), "Correlated failed attempts", RED)

    with cols[1]:
        metric_card("SUCCESSFUL LOGINS", int(successes), "Correlated successful attempts", GREEN)

    with cols[2]:
        metric_card("SUCCESS AFTER FAILURE", suspicious, "Potentially suspicious sequences", ORANGE)

    section_title("Risk Score Distribution")

    risk_data = data.copy()
    risk_data["risk_score"] = risk_data["risk_score"].apply(number)

    fig = px.histogram(
        risk_data,
        x="risk_score",
        nbins=10,
        color_discrete_sequence=[CYAN],
    )
    fig.update_traces(
        marker_line_color=BG,
        marker_line_width=2,
    )
    fig.update_layout(
        xaxis_title="Risk score",
        yaxis_title="Number of incidents",
        bargap=0.15,
    )

    st.plotly_chart(
        apply_chart_style(fig, 270),
        width="stretch",
    )

    section_title("Incident Investigation")

    selected_index = st.selectbox(
        "Select an incident to investigate",
        options=list(range(len(data))),
        format_func=lambda index: (
            f"Rule {data.iloc[index]['rule_id']} | "
            f"{data.iloc[index]['severity'].upper()} | "
            f"{data.iloc[index]['source_ip']}"
        ),
        key="correlation_selector",
    )

    selected = data.iloc[selected_index]
    timeline = selected["timeline"]

    c1, c2, c3 = st.columns(3)

    with c1:
        info_card("Source IP", selected["source_ip"])

    with c2:
        info_card("Risk level", selected["risk_level"].upper())

    with c3:
        info_card(
            "Risk score",
            f"{number(selected['risk_score']):.0f}/10",
        )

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
            hover_data=[
                "username",
                "rule_id",
                "description",
            ],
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

        st.plotly_chart(
            apply_chart_style(fig, 300),
            width="stretch",
        )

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


# ---------------------------------------------------------
# INCIDENT REPORTS
# ---------------------------------------------------------


def render_reports(data):
    page_header(
        "INCIDENT MANAGEMENT",
        "Incident Reports",
        "Inspect generated reports, AI reasoning and incident details.",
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
            "generated_at",
            "alert_id",
            "rule_id",
            "source_ip",
            "severity",
            "action",
            "risk_score",
        ]
    ].copy()

    st.dataframe(
        display,
        width="stretch",
        hide_index=True,
        column_config={
            "generated_at": "Generated at",
            "alert_id": "Alert ID",
            "rule_id": "Wazuh rule",
            "source_ip": "Source IP",
            "severity": "Severity",
            "action": "AI decision",
            "risk_score": st.column_config.ProgressColumn(
                "Risk score",
                min_value=0,
                max_value=10,
                format="%.0f/10",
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

    if selected["raw_report"].get("demo") is True:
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
        info_card("Wazuh rule", selected["rule_id"])

    with cols[1]:
        info_card("Severity", selected["severity"].upper())

    with cols[2]:
        info_card("AI decision", selected["action"].upper())

    cols = st.columns(3)

    with cols[0]:
        info_card("Source IP", selected["source_ip"])

    with cols[1]:
        info_card("Correlation risk", f"{number(selected['risk_score']):.0f}/10")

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
            "Yes" if selected["success_after_failure"] is True else "No",
            "Authentication sequence",
            ORANGE,
        )

    with st.expander("View complete JSON report"):
        st.json(selected["raw_report"])


# ---------------------------------------------------------
# MAIN APPLICATION
# ---------------------------------------------------------


def main():
    reports = load_reports()

    if reports:
        data = pd.DataFrame(reports)
    else:
        data = pd.DataFrame(
            columns=[
                "report_file",
                "generated_at",
                "timestamp",
                "alert_id",
                "source_ip",
                "rule_id",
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
        )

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

        if st.button("↻  Refresh Reports", width="stretch"):
            load_reports.clear()
            st.rerun()

        st.caption(f"{len(data)} reports loaded")

        st.divider()

        st.markdown("**FILTERS**")

        if not data.empty:
            severities = sorted(data["severity"].dropna().unique())
            actions = sorted(data["action"].dropna().unique())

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

            search_query = st.text_input(
                "Search incidents",
                placeholder="IP, rule ID, alert ID, description",
            )

            filtered = data[
                data["severity"].isin(selected_severities)
                & data["action"].isin(selected_actions)
            ].copy()

            if search_query.strip():
                searchable = filtered[
                    ["source_ip", "rule_id", "alert_id", "description"]
                ].astype(str).agg(" ".join, axis=1)

                filtered = filtered[
                    searchable.str.contains(
                        search_query.strip(),
                        case=False,
                        regex=False,
                        na=False,
                    )
                ]

            filtered = filtered.reset_index(drop=True)

        else:
            filtered = data.copy()

        st.caption(
            f"{len(filtered)} of {len(data)} reports displayed"
        )

        st.markdown(
            """
            <div class="sidebar-footer">
                <b>AI INCIDENT RESPONSE</b><br>
                Wazuh + Gemini<br>
                Data source: Local JSON reports<br>
                Mode: Read-only
            </div>
            """,
            unsafe_allow_html=True,
        )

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
            <div class="status-pill">● SYSTEM READY</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if filtered.empty:
        st.warning(
            "No reports match the current filters. "
            "Adjust the filters or generate reports with the SOC agent."
        )
        return

    if page == "Overview":
        render_overview(filtered)

    elif page == "Alert Analytics":
        render_analytics(filtered)

    elif page == "Authentication Correlation":
        render_correlation(filtered)

    elif page == "Incident Reports":
        render_reports(filtered)


if __name__ == "__main__":
    main()
