
# Sentinel AI — Intelligent SOC Incident Response Platform

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-4A90E2)
![Gemini](https://img.shields.io/badge/AI-Google%20Gemini-8E75B2)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B)
![Tests](https://img.shields.io/badge/Tests-34%20passed-success)

**Sentinel AI** is an AI-assisted Security Operations Center (SOC)
platform that combines Wazuh security monitoring with Google Gemini to
analyze alerts, correlate authentication events, and support incident
response decisions.

The project demonstrates how AI can assist SOC analysts while keeping
security controls and human approval at the center of response
operations.

## Key Features

- **Wazuh integration:** Retrieve and analyze security alerts from
Wazuh.
- **AI-powered triage:** Use Google Gemini to assess alerts and
recommend response actions.
- **Authentication correlation:** Group authentication events, identify
repeated failures, and calculate correlation scores.
- **SOC dashboard:** Interactive Streamlit dashboard with security KPIs,
charts, filters, and incident search.
- **Incident reporting:** Generate structured JSON incident reports.
- **Response safeguards:** Validate source IP addresses, apply
allowlists, and enforce manual approval.
- **Safe testing:** Dry-run mode prevents automatic blocking during
development.

## Architecture

```mermaid
flowchart TD
    A[Wazuh SIEM] --> B[Wazuh Client]
    B --> C[Alert Processing]
    C --> D[Authentication Correlation]
    C --> E[Gemini AI Triage]
    D --> F[Incident Analysis]
    E --> F
    F --> G[Response Guard]
    G --> H[Response Decision]
    F --> I[JSON Incident Reports]
    I --> J[Streamlit SOC Dashboard]
```

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python 3.11 |
| SIEM | Wazuh |
| AI | Google Gemini API |
| Dashboard | Streamlit |
| Data visualization | Plotly, Pandas |
| Communication | REST API, HTTP |
| Testing | Pytest |
| Configuration | Python dotenv |

## Dashboard Preview

### Overview
![Sentinel AI Overview](assets/dashboard-overview.png)

### Alert Analytics
![Alert Analytics](assets/dashboard-alert-analytics.png)

### Authentication Correlation
![Authentication Correlation](assets/dashboard-auth-correlation.png)

### Incident Reports
![Incident Reports](assets/dashboard-incident-reports.png)

## Project Structure

```text
ai-incident-response-agent/
├── agent.py
├── dashboard.py
├── config.py
├── wazuh_client.py
├── decide_action.py
├── response_guard.py
├── correlation.py
├── reporting.py
├── generate_demo_reports.py
├── tests/
├── reports/
├── state/
├── .env.example
├── requirements.txt
└── README.md
```

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/missaouiomar/ai-incident-response-agent.git
cd ai-incident-response-agent
```

### 2. Create a virtual environment

```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create your local environment file:

```bash
cp .env.example .env
```

Configure your Wazuh connection and Google Gemini API credentials in
`.env`.

**Never commit your `.env` file or expose API keys and passwords.**

### 5. Run the SOC agent

```bash
python agent.py
```

### 6. Launch the dashboard

```bash
streamlit run dashboard.py
```

The dashboard provides access to:

- Overview and security KPIs
- Alert analytics
- Authentication correlation
- Incident reports and search

## Security and Safety

Sentinel AI is designed with safeguards to reduce the risk of unintended
response actions.

Recommended development configuration:

```env
DRY_RUN=true
REQUIRE_MANUAL_APPROVAL=true
BLOCK_ALLOWED_CIDRS=
```

The response guard validates source IP addresses and applies configured
restrictions before a response decision can be executed.

**Important:** Keep dry-run mode enabled during testing. Do not use
automated blocking on production systems without appropriate
authorization, testing, and approval.

## Testing

Run the automated test suite:

```bash
python -m pytest -q
```

The project includes tests covering alert processing, response
validation, decision logic, and related security mechanisms.

## Current Limitations

- AI recommendations depend on the quality and availability of alert
data.
- The platform requires a configured Wazuh environment and Gemini API
access.
- AI-generated decisions should always be reviewed by a security
analyst.
- The dashboard is intended for monitoring and investigation; it does
not independently execute response actions.

## Future Improvements

- MITRE ATT&CK technique mapping
- Advanced incident correlation
- Role-based dashboard access
- Additional threat intelligence integrations
- Extended detection and response playbooks

## Author

**Omar Missaoui**

Master's student in Services and Network Security
ISITCom — Tunisia

**Areas of interest:** Cybersecurity, SOC Operations, Network Security,
SIEM, Incident Response, and AI-assisted Security.

---

*Developed as a cybersecurity portfolio project to explore AI-assisted
security monitoring and incident response.*
