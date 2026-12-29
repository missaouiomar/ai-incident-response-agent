
# AI Incident Response Agent — Wazuh + Google Gemini

A Python-based SOC automation lab that combines Wazuh alert monitoring, historical event retrieval, deterministic authentication-event correlation, Google Gemini triage, structured JSON incident reporting, and guarded Wazuh Active Response.

> **Safety by default:** the agent runs in dry-run mode. Real blocking requires an explicit CIDR allow-list, an intentional configuration change, and typed human approval by default.

## Project overview

The AI Incident Response Agent helps a SOC analyst investigate and triage security alerts collected by Wazuh.

It retrieves recent alerts from the Wazuh Indexer, gathers related historical events, correlates authentication activity from the same source IP, and sends a structured evidence package to Google Gemini.

The application validates the AI decision and generates a structured JSON report containing the alert metadata, correlation statistics, risk assessment, and triage recommendation.

The agent supports three triage outcomes:

- **block_ip** — propose blocking when there is strong evidence of malicious activity.
- **monitor** — recommend continued monitoring when evidence is suspicious but insufficient for blocking.
- **ignore** — classify an event as non-actionable.

The LLM never chooses the target IP. The application derives it from the original Wazuh alert and applies independent validation and response safeguards.

This repository is a **lab prototype**, not a production SOAR platform.

## Key features

### 1. Wazuh alert monitoring

- Retrieves recent security alerts from the Wazuh Indexer.
- Processes alerts oldest-first within each polling batch.
- Avoids duplicate processing using persistent alert IDs.
- Retries alerts when analysis or report generation fails.

### 2. Historical event retrieval and correlation

- Retrieves related events for the same source IP.
- Correlates authentication failures and successful logins.
- Counts repeated failures and successful authentications.
- Identifies distinct usernames involved in failed or successful attempts.
- Detects successful authentication after previous failures.
- Builds an event timeline.
- Calculates a deterministic risk score and risk level.

The correlation window is configurable through `CORRELATION_WINDOW_MINUTES`.

### 3. AI-powered SOC triage

Google Gemini receives a bounded JSON evidence package containing:

- Current Wazuh alert metadata.
- Related historical events.
- Authentication correlation statistics.
- Risk score and event timeline.

Gemini returns a structured decision:

- Action.
- Severity.
- Justification in French.

The response is validated by application code before being used.

### 4. Structured SOC incident reports

Each successfully analyzed alert generates an individual JSON report.

Reports include:

- Report version and generation timestamp.
- Wazuh alert ID and timestamp.
- Source IP and rule metadata.
- Authentication correlation statistics.
- Failed and successful authentication counts.
- Risk score and risk level.
- Gemini action, severity, and justification.

Reports are stored locally in the `reports/` directory.

Example:

~~~text
reports/
└── alert_a782ab4d2d7e856e.json
~~~

Generated reports are excluded from Git because they may contain sensitive security telemetry.

### 5. Guarded Active Response

The application applies independent safeguards before any blocking request:

- Source IP validation.
- Explicit CIDR allow-list.
- Exact-IP and CIDR exclusions.
- Dry-run mode enabled by default.
- Manual approval required by default.
- Target IP derived exclusively from Wazuh telemetry.

A Gemini recommendation to block an IP does not automatically authorize the action.

## Architecture

~~~mermaid
flowchart TD
    A[Wazuh Agents] --> B[Wazuh Manager]
    B --> C[Wazuh Indexer]
    C --> D[Python SOC Agent]
    D --> E[Related Event Retrieval]
    E --> F[Authentication Correlation]
    F --> G[Risk Scoring and Timeline]
    G --> H[Google Gemini Triage]
    H --> I[Decision Validation]
    I --> J[Structured JSON SOC Report]
    I --> K{Proposed Action}
    K -->|monitor / ignore| L[Persist Processed Alert]
    K -->|block_ip| M[IP Validation and CIDR Policy]
    M --> N{Dry Run?}
    N -->|Yes| O[Log Proposed Action]
    N -->|No| P[Human Approval]
    P -->|Approved| Q[Wazuh Active Response API]
    P -->|Rejected| L
    O --> L
    Q --> L
~~~


## Dashboard preview

The Streamlit dashboard provides a visual interface for reviewing SOC activity and generated incident reports.

### Overview

![Sentinel AI dashboard overview](assets/dashboard-overview.png)

### Alert analytics

![Alert analytics](assets/dashboard-alert-analytics.png)

### Authentication correlation

![Authentication correlation](assets/dashboard-auth-correlation.png)

### Incident reports

![Incident reports](assets/dashboard-incident-reports.png)

## Processing workflow

1. Retrieve a bounded batch of recent alerts from the Wazuh Indexer.
2. Process alerts oldest-first.
3. Retrieve related events for the current source IP.
4. Correlate authentication failures and successful logins within the configured time window.
5. Calculate deterministic correlation statistics and risk indicators.
6. Send the current alert and correlation evidence to Gemini.
7. Validate the returned action, severity, and justification.
8. Generate and save a structured JSON SOC report.
9. If the proposed action is `block_ip`, apply IP validation, allow-list, exclusion, dry-run, and human approval controls.
10. Persist completed alert IDs to avoid unnecessary reprocessing.

## Repository structure

~~~text
ai-incident-response-agent/
├── .env.example
├── .gitignore
├── .github/
│   └── workflows/
│       └── ci.yml
├── agent.py
├── dashboard.py
├── assets/
│   ├── dashboard-overview.png
│   ├── dashboard-alert-analytics.png
│   ├── dashboard-auth-correlation.png
│   └── dashboard-incident-reports.png
├── config.py
├── correlation.py
├── decide_action.py
├── reporting.py
├── response_guard.py
├── wazuh_client.py
├── requirements.txt
├── README.md
├── state/
│   └── processed_alert_ids.json
├── reports/
│   └── generated JSON reports
└── tests/
    ├── test_agent_state.py
    ├── test_correlation.py
    ├── test_reporting.py
    └── test_response_guard.py
~~~

## Technology stack

| Component | Purpose |
|---|---|
| Wazuh Manager API | Authentication and Active Response |
| Wazuh Indexer / OpenSearch | Alert retrieval and historical context |
| Google Gemini | AI-assisted alert triage |
| Python | SOC automation and orchestration |
| Requests | HTTPS API communication |
| python-dotenv | Environment configuration |
| Streamlit | SOC review dashboard |
| Plotly and pandas | Dashboard visualizations and data handling |
| pytest | Automated testing |
| GitHub Actions | Continuous integration |

## Requirements

- Python 3.10 or newer.
- A Wazuh Manager and Wazuh Indexer accessible from the machine running the agent.
- A configured Wazuh agent for Active Response testing.
- A Google Gemini API key.
- Network access to the Wazuh API, Indexer, and Gemini API.

## Installation

~~~bash
git clone https://github.com/missaouiomar/ai-incident-response-agent.git
cd ai-incident-response-agent

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt

cp .env.example .env
~~~

Configure `.env` with the required API credentials, URLs, certificates, and Gemini model.

Never commit `.env` or expose API credentials.

## Configuration

Important settings:

| Variable | Default | Description |
|---|---|---|
| GEMINI_API_KEY | Empty | Gemini API key |
| GEMINI_MODEL | gemini-3.5-flash-lite | Model used for triage |
| WAZUH_API_URL | https://localhost:55000 | Wazuh Manager API |
| WAZUH_AGENT_ID | 001 | Target Wazuh agent |
| WAZUH_ACTIVE_RESPONSE_COMMAND | firewall-drop0 | Configured Active Response command |
| INDEXER_URL | https://localhost:9200 | Wazuh Indexer |
| ALERT_BATCH_SIZE | 100 | Maximum alerts retrieved per polling cycle |
| RAG_LOOKBACK_HOURS | 72 | Historical context lookback |
| CORRELATION_WINDOW_MINUTES | 15 | Authentication correlation window |
| DRY_RUN | true | Disable real blocking |
| REQUIRE_MANUAL_APPROVAL | true | Require typed human approval |
| BLOCK_ALLOWED_CIDRS | Empty | Explicit networks eligible for blocking |
| BLOCK_EXCLUDED_IPS | Loopback addresses | Addresses never eligible for blocking |
| BLOCK_EXCLUDED_CIDRS | Loopback networks | Networks never eligible for blocking |

TLS certificate verification is enabled by default. Custom CA bundles can be configured for private lab certificates.

## Running the agent

~~~bash
source .venv/bin/activate
python agent.py
~~~

Stop the agent with `Ctrl+C`.

## Launching the dashboard

Start the dashboard locally after installing the project dependencies:

~~~bash
streamlit run dashboard.py
~~~

The dashboard reads the generated incident reports from the local `reports/` directory.

## Running tests

~~~bash
python -m pytest -q
~~~

The test suite covers:

- Processed alert state persistence.
- Authentication-event correlation.
- Correlation time-window filtering.
- Duplicate event handling.
- Structured JSON report generation.
- Source IP validation.
- Active Response safeguards.

## Security safeguards

- Dry-run mode is enabled by default.
- Live blocking requires an explicit CIDR allow-list.
- Manual approval is enabled by default.
- The AI model cannot choose an arbitrary target IP.
- The source IP is derived from the original Wazuh alert.
- Exact-IP and CIDR exclusions take precedence over the allow-list.
- TLS verification is enabled by default.
- API requests use configurable timeouts.
- API credentials are loaded from `.env`.
- State files and generated SOC reports are excluded from Git.

## Current limitations

- Historical context retrieval is query-based through OpenSearch. It is RAG-style retrieval, not a vector-embedding pipeline.
- Authentication correlation currently focuses on events associated with the same source IP.
- The risk score is a deterministic heuristic, not a trained machine-learning model.
- Gemini recommendations are probabilistic and must not be treated as ground truth.
- The polling approach retrieves bounded batches and may need a more scalable design for high-volume environments.
- The project is a controlled lab prototype and has not been validated for production deployment.

## Future improvements

- Add richer incident classification and investigation recommendations.
- Add persistent database storage for audit history.
- Add structured logs, metrics, and monitoring.
- Add integration tests against an isolated Wazuh environment.
- Evaluate triage decisions against a labeled security dataset.
- Add an end-to-end demonstration.

## Academic context

Developed as a practical cybersecurity and network security lab project in the Professional Master's program in Network Services and Security at ISITCom, Tunisia.

## License

[MIT](LICENSE)

## Author

**Omar Missaoui**  
Master's student in Network Services and Security  
GitHub: https://github.com/missaouiomar
