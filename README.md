# AI Incident Response Agent — Wazuh + Google Gemini

A Python-based SOC lab project that combines Wazuh alert monitoring, query-based historical context retrieval (RAG-style), Google Gemini triage, and guarded Wazuh Active Response.

> **Safety by default:** the agent starts in dry-run mode. Real blocking requires an explicit CIDR allow-list, an intentional configuration change, and a typed human confirmation by default.

## Project overview

The agent retrieves recent alerts from the Wazuh Indexer, enriches each alert with related historical events, asks Google Gemini to classify the event, and records one of three triage outcomes:

- **block_ip** — propose a block when there is strong repeated evidence.
- **monitor** — keep the event under observation.
- **ignore** — mark an event as non-actionable.

The LLM does not choose the target address. If a block is proposed, the application takes the source IP from the original Wazuh alert, validates it, checks an explicit allow-list and exclusions, and only then considers an Active Response request.

This repository is a **lab prototype**, not a production SOAR platform.

## Architecture

~~~mermaid
flowchart LR
    A[Wazuh Agents] --> B[Wazuh Manager]
    B --> C[Wazuh Indexer / OpenSearch]
    C --> D[Python Polling Agent]
    D --> E[Related Alert Retrieval]
    E --> F[Google Gemini Triage]
    F --> G{Decision}
    G -->|monitor / ignore| H[Log and Persist Outcome]
    G -->|block_ip| I[IP Validation and CIDR Policy]
    I --> J{Dry-run?}
    J -->|Yes| K[Log Proposed Action]
    J -->|No| L[Human Approval]
    L -->|Approved| M[Wazuh Active Response API]
    L -->|Rejected| H
    K --> H
    M --> H
~~~

## Processing workflow

1. Poll the Wazuh Indexer for a bounded batch of recent alerts.
2. Process the batch oldest-first to preserve event order within that batch.
3. Retrieve related events for the source IP and/or Wazuh rule within a configurable time window.
4. Send a compact evidence package to Gemini. Alert fields are treated as untrusted telemetry, not instructions.
5. Validate the returned action, severity and justification against a strict schema.
6. For a proposed block, derive the target only from the original Wazuh alert's source IP.
7. Validate the address and enforce the configured CIDR allow-list and exclusions.
8. In dry-run mode, log the proposed action without sending a Wazuh command. In live mode, require typed human approval by default.
9. Persist processed alert IDs so completed alerts are not reprocessed after a restart.

## Repository structure

~~~text
ai-incident-response-agent/
├── .env.example
├── .gitignore
├── .github/
│   └── workflows/
│       └── ci.yml
├── agent.py
├── config.py
├── decide_action.py
├── list_models.py
├── requirements.txt
├── response_guard.py
├── test_llm.py
├── wazuh_client.py
└── tests/
    └── test_response_guard.py
~~~

## Technology stack

| Component | Purpose |
|---|---|
| Wazuh Manager API | Authentication and Active Response requests |
| Wazuh Indexer / OpenSearch | Alert retrieval and historical event context |
| Google Gemini | Alert triage and decision justification |
| Python | Polling, orchestration and validation |
| Requests | HTTPS API communication |
| python-dotenv | Environment configuration |
| pytest | Unit tests for response safeguards |
| GitHub Actions | Python compilation and automated tests |

## Requirements

- Python 3.10 or newer.
- A Wazuh Manager and Wazuh Indexer accessible from the machine running the agent.
- A Wazuh agent configured to receive the selected Active Response command.
- A Google Gemini API key and access to the model configured in GEMINI_MODEL.
- Network access to the Wazuh API, Indexer and Gemini API.

The exact Wazuh version and Active Response command name depend on the lab configuration. Confirm the command name on your Wazuh Manager before enabling live response.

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

Edit .env with the correct API credentials, host URLs, agent ID and Gemini API key. Never commit .env.

## Configuration

Important settings:

| Variable | Default | Description |
|---|---|---|
| GEMINI_API_KEY | empty | Gemini API key |
| GEMINI_MODEL | gemini-3.5-flash-lite | Model used for triage; change to a model available to your API key |
| WAZUH_API_URL | https://localhost:55000 | Wazuh Manager API base URL |
| WAZUH_AGENT_ID | 001 | Wazuh endpoint that receives Active Response |
| WAZUH_ACTIVE_RESPONSE_COMMAND | firewall-drop0 | Must match the command configured in the Wazuh lab |
| INDEXER_URL | https://localhost:9200 | Wazuh Indexer URL |
| ALERT_BATCH_SIZE | 100 | Maximum number of recent alerts retrieved per polling cycle |
| RAG_LOOKBACK_HOURS | 72 | Historical context window |
| DRY_RUN | true | Log proposed blocks without executing them |
| REQUIRE_MANUAL_APPROVAL | true | Require an exact typed confirmation for live blocks |
| BLOCK_ALLOWED_CIDRS | empty | Explicit networks that may be blocked; required for live blocking |
| BLOCK_EXCLUDED_IPS | loopback addresses | Exact addresses that must never be blocked |
| BLOCK_EXCLUDED_CIDRS | loopback networks | Networks that must never be blocked |

TLS certificate verification is enabled by default. For a lab using a private CA, provide the CA file using WAZUH_CA_BUNDLE and INDEXER_CA_BUNDLE. Disabling verification should be limited to an isolated test environment; do not use that setting for production.

### Enabling live response safely

1. Run the agent with DRY_RUN=true and inspect its proposed decisions.
2. Confirm that WAZUH_AGENT_ID is the intended endpoint.
3. Confirm the Active Response command name in the Wazuh Manager configuration. The sample value firewall-drop0 must match your installation.
4. Set BLOCK_ALLOWED_CIDRS to only the source subnet(s) used by your lab. Leave it empty until those ranges are confirmed.
5. Keep REQUIRE_MANUAL_APPROVAL=true.
6. Only after validating the lab configuration, set DRY_RUN=false. The agent will still require you to type the exact confirmation phrase before a block request is sent.

Private lab addresses can be eligible when explicitly included in BLOCK_ALLOWED_CIDRS. Loopback, link-local, multicast and unspecified addresses are rejected. Excluded addresses and CIDRs take precedence over the allow-list.

The Active Response request uses the Wazuh Manager API PUT /active-response endpoint. The command must exist in the target Wazuh configuration and the selected agent must be allowed to execute it.

## Run the agent

~~~bash
source .venv/bin/activate
python agent.py
~~~

Stop the process with Ctrl+C.

## Utility scripts

Check Gemini connectivity:

~~~bash
python test_llm.py
~~~

List models available to the configured API key:

~~~bash
python list_models.py
~~~

Run the automated tests:

~~~bash
pytest -q
~~~

## Security safeguards

- Dry-run is enabled by default.
- Live blocking requires an explicit CIDR allow-list.
- Manual approval is enabled by default and requires an exact typed confirmation.
- The model returns only an action, severity and justification; it cannot select an arbitrary target IP.
- The target IP is derived from the original Wazuh alert and validated by application code.
- Exact-IP and CIDR exclusions override the allow-list.
- TLS certificate verification is enabled by default and supports custom CA bundles.
- API requests use configurable timeouts.
- Processed alert IDs are stored locally and the state directory is excluded from Git.
- Secrets are loaded from .env, which is excluded from Git.

## Current limitations

- Historical context retrieval is query-based through OpenSearch. It is RAG-style retrieval, not a vector-embedding pipeline.
- The polling approach retrieves a bounded batch. Extremely high alert volumes may require a more scalable cursor or streaming design.
- Gemini recommendations are probabilistic and must not be treated as ground truth.
- The current response path is designed for a controlled lab and must be tested against the exact Wazuh version and Active Response command installed.
- No claim of production readiness is made. Do not connect this prototype to critical infrastructure without a formal security review, testing, monitoring and change control.

## Future improvements

- Add a persistent database for processing state and audit history.
- Add a review dashboard for SOC analyst approvals.
- Add structured logs and metrics.
- Add integration tests against an isolated Wazuh lab.
- Add richer retrieval filters and evaluation datasets for triage quality.
- Add screenshots and a recorded end-to-end demonstration after lab validation.

## Academic context

Developed as a practical cybersecurity and network security lab project in the Professional Master's program in Network Services and Security at ISITCom, Tunisia.

## Author

**Omar Missaoui**  
Master's student in Network Services and Security  
GitHub: https://github.com/missaouiomar
