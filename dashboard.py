
"""Interactive SOC dashboard for AI-assisted incident response."""

import json
import logging
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

REPORT_DIR = Path(__file__).resolve().parent / "reports"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

st.set_page_config(
    page_title="AI SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------
# GLOBAL STYLE
# ---------------------------------------------------------

st.markdown(
    """
    <style>
    .main {
        background-color: #0b1120;
    }

    [data-testid="stSidebar"] {
        background-color: #111827;
    }

    [data-testid="stMetric"] {
        background-color: #172033;
        border: 1px solid #273449;
        padding: 16px;
        border-radius: 10px;
    }

    div[data-testid="stMetricValue"] {
        color: #38bdf8;
    }

    h1, h2, h3 {
        color: #e2e8f0;
    }

    .soc-subtitle {
        color: #94a3b8;
        font-size: 14px;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------
# DATA LOADING
# ---------------------------------------------------------

@st.cache_data(ttl=10)
def load_reports():
    """Load valid JSON reports from the reports directory."""

    reports = []

    if not REPORT_DIR.exists():
        return reports

    for file_path in sorted(REPORT_DIR.glob("alert_*.json")):

        try:
            with file_path.open("r", encoding="utf-8") as file:
                report = json.load(file)

            if not isinstance(report, dict):
                continue

            alert = report.get("alert", {})
            triage = report.get("triage", {})
            correlation = report.get("correlation") or {}

            if not isinstance(alert, dict):
                alert = {}

            if not isinstance(triage, dict):
                triage = {}

            if not isinstance(correlation, dict):
                correlation = {}

            rule = alert.get("rule", {})

            if not isinstance(rule, dict):
                rule = {}

            reports.append(
                {
                    "report_file": file_path.name,
                    "generated_at": report.get("generated_at", ""),
                    "timestamp": alert.get("timestamp", ""),
                    "alert_id": alert.get("alert_id", ""),
                    "source_ip": alert.get("source_ip", ""),
                    "rule_id": rule.get("id", ""),
                    "rule_level": rule.get("level"),
                    "description": rule.get("description", ""),
                    "action": str(
                        triage.get("action", "unknown")
                    ).lower(),
                    "severity": str(
                        triage.get("severity", "unknown")
                    ).lower(),
                    "justification": triage.get("justification", ""),
                    "risk_score": correlation.get("risk_score", 0),
                    "risk_level": str(
                        correlation.get("risk_level", "unknown")
                    ).lower(),
                    "failure_count": correlation.get(
                        "failure_count", 0
                    ),
                    "success_count": correlation.get(
                        "success_count", 0
                    ),
                    "success_after_failure": correlation.get(
                        "success_after_failure", False
                    ),
                    "timeline": correlation.get("timeline", []),
                    "correlation": correlation,
                    "raw_report": report,
                }
            )

        except (OSError, json.JSONDecodeError) as exc:
            logger.warning(
                "Could not load report %s: %s",
                file_path,
                exc,
            )

    return reports


def safe_number(value, default=0):
    """Convert a value to a number safely."""

    try:
        return float(value)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------
# OVERVIEW
# ---------------------------------------------------------

def render_overview(data):

    st.subheader("Security Operations Overview")

    total = len(data)

    critical = (
        int(data["severity"].isin(["critical", "high"]).sum())
        if total else 0
    )

    monitored = (
        int((data["action"] == "monitor").sum())
        if total else 0
    )

    blocked = (
        int((data["action"] == "block").sum())
        if total else 0
    )

    average_risk = (
        data["risk_score"].apply(safe_number).mean()
        if total else 0
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Incidents", total)
    col2.metric("High / Critical", critical)
    col3.metric("Monitor Decisions", monitored)
    col4.metric("Block Decisions", blocked)

    st.divider()

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Average Correlation Risk Score",
            f"{average_risk:.1f}/10",
        )

    with col2:
        st.metric("Reports Generated", total)

    if total:

        st.markdown("### Recent Incidents")

        recent = data.sort_values(
            "generated_at",
            ascending=False,
        ).head(10)

        st.dataframe(
            recent[
                [
                    "generated_at",
                    "rule_id",
                    "severity",
                    "action",
                    "risk_score",
                ]
            ],
            width="stretch",
            hide_index=True,
        )

    else:
        st.info("No incidents match the selected filters.")


# ---------------------------------------------------------
# ALERT ANALYTICS
# ---------------------------------------------------------

def render_analytics(data):

    st.subheader("Alert Analytics")

    if data.empty:
        st.info("No alert data available.")
        return

    col1, col2 = st.columns(2)

    with col1:

        severity_counts = (
            data["severity"]
            .value_counts()
            .rename_axis("Severity")
            .reset_index(name="Count")
        )

        fig = px.pie(
            severity_counts,
            names="Severity",
            values="Count",
            hole=0.55,
            title="Alerts by Severity",
            template="plotly_dark",
        )

        st.plotly_chart(
            fig,
            width="stretch",
        )

    with col2:

        action_counts = (
            data["action"]
            .value_counts()
            .rename_axis("Action")
            .reset_index(name="Count")
        )

        fig = px.bar(
            action_counts,
            x="Action",
            y="Count",
            color="Action",
            title="AI Triage Decisions",
            text="Count",
            template="plotly_dark",
        )

        st.plotly_chart(
            fig,
            width="stretch",
        )

    rule_counts = (
        data["rule_id"]
        .replace("", "Unknown")
        .value_counts()
        .head(10)
        .rename_axis("Wazuh Rule")
        .reset_index(name="Count")
    )

    fig = px.bar(
        rule_counts,
        x="Wazuh Rule",
        y="Count",
        title="Top Wazuh Rules",
        text="Count",
        template="plotly_dark",
    )

    st.plotly_chart(
        fig,
        width="stretch",
    )


# ---------------------------------------------------------
# AUTHENTICATION CORRELATION
# ---------------------------------------------------------

def render_correlation(data):

    st.subheader("Authentication Correlation")

    if data.empty:
        st.info("No correlation data available.")
        return

    failures = sum(
        safe_number(value)
        for value in data["failure_count"]
    )

    successes = sum(
        safe_number(value)
        for value in data["success_count"]
    )

    suspicious = int(
        data["success_after_failure"].apply(
            lambda value: value is True
        ).sum()
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Failed Logins", int(failures))
    col2.metric("Successful Logins", int(successes))
    col3.metric("Success After Failure", suspicious)

    st.markdown("### Risk Score Distribution")

    risk_data = data.copy()

    risk_data["risk_score"] = risk_data["risk_score"].apply(
        safe_number
    )

    fig = px.histogram(
        risk_data,
        x="risk_score",
        nbins=10,
        title="Authentication Risk Scores",
        labels={"risk_score": "Risk Score"},
        template="plotly_dark",
    )

    st.plotly_chart(
        fig,
        width="stretch",
    )

    st.markdown("### Authentication Event Timeline")

    selected_id = st.selectbox(
        "Select an incident",
        options=data.index,
        format_func=lambda index: (
            f"Alert {data.loc[index, 'rule_id']} — "
            f"{data.loc[index, 'severity']}"
        ),
    )

    selected = data.loc[selected_id]
    timeline = selected["timeline"]

    if not isinstance(timeline, list) or not timeline:
        st.info("No authentication timeline for this incident.")
        return

    timeline_df = pd.DataFrame(timeline)

    expected_columns = [
        "timestamp",
        "event_type",
        "username",
        "rule_id",
        "description",
    ]

    for column in expected_columns:

        if column not in timeline_df.columns:
            timeline_df[column] = ""

    fig = px.scatter(
        timeline_df,
        x="timestamp",
        y="event_type",
        color="event_type",
        hover_data=[
            "username",
            "rule_id",
            "description",
        ],
        title="Authentication Event Sequence",
        template="plotly_dark",
    )

    st.plotly_chart(
        fig,
        width="stretch",
    )

    st.dataframe(
        timeline_df[expected_columns],
        width="stretch",
        hide_index=True,
    )


# ---------------------------------------------------------
# INCIDENT REPORTS
# ---------------------------------------------------------

def render_reports(data):

    st.subheader("Incident Reports")

    if data.empty:
        st.info("No reports available.")
        return

    display_data = data[
        [
            "generated_at",
            "alert_id",
            "rule_id",
            "severity",
            "action",
            "risk_level",
            "risk_score",
        ]
    ].copy()

    st.dataframe(
        display_data,
        width="stretch",
        hide_index=True,
    )

    selected_id = st.selectbox(
        "Choose a report to inspect",
        options=data.index,
        format_func=lambda index: (
            f"{data.loc[index, 'report_file']} "
            f"({data.loc[index, 'severity']})"
        ),
        key="report_selector",
    )

    selected = data.loc[selected_id]

    st.markdown("### Triage Analysis")

    st.write(selected["justification"])

    st.markdown("### Incident Details")

    details_col1, details_col2 = st.columns(2)

    with details_col1:

        st.write("**Wazuh Rule:**", selected["rule_id"])
        st.write("**Severity:**", selected["severity"])
        st.write("**AI Action:**", selected["action"])

    with details_col2:

        st.write("**Correlation Risk:**", selected["risk_score"])
        st.write("**Risk Level:**", selected["risk_level"])
        st.write("**Report:**", selected["report_file"])

    with st.expander("View complete JSON report"):

        st.json(selected["raw_report"])


# ---------------------------------------------------------
# MAIN APPLICATION
# ---------------------------------------------------------

def main():

    st.title("🛡️ AI-Powered SOC Dashboard")

    st.markdown(
        '<p class="soc-subtitle">'
        'Security monitoring and AI-assisted incident response '
        '| Wazuh + Gemini'
        '</p>',
        unsafe_allow_html=True,
    )

    with st.sidebar:

        st.title("SOC Navigation")

        page = st.radio(
            "Navigation",
            [
                "Overview",
                "Alert Analytics",
                "Authentication Correlation",
                "Incident Reports",
            ],
        )

        st.divider()

        if st.button(
            "Refresh Reports",
            width="stretch",
        ):
            load_reports.clear()
            st.rerun()

        st.caption("Data source: Local JSON SOC reports")
        st.caption("Monitoring mode: Read-only")

    reports = load_reports()

    if not reports:

        st.warning(
            "No reports found. Run the SOC agent first to "
            "generate incident reports."
        )
        return

    data = pd.DataFrame(reports)

    with st.sidebar:

        st.success(f"{len(data)} reports loaded")

        st.divider()

        st.subheader("Filters")

        severity_options = sorted(
            data["severity"].dropna().unique().tolist()
        )

        action_options = sorted(
            data["action"].dropna().unique().tolist()
        )

        selected_severities = st.multiselect(
            "Severity",
            severity_options,
            default=severity_options,
        )

        selected_actions = st.multiselect(
            "AI Action",
            action_options,
            default=action_options,
        )

    filtered = data[
        data["severity"].isin(selected_severities)
        & data["action"].isin(selected_actions)
    ].copy()

    with st.sidebar:

        st.caption(
            f"{len(filtered)} / {len(data)} reports displayed"
        )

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
