import requests

import agent


def make_hit(alert_id, source_ip="10.10.10.5"):
    return {
        "_id": alert_id,
        "_source": {
            "timestamp": "2026-12-08T09:00:00Z",
            "rule": {
                "id": "5710",
                "level": 5,
                "description": "SSH authentication failed",
                "groups": ["authentication_failed"],
            },
            "data": {"srcip": source_ip},
        },
    }


def mock_analysis(alert):
    return {
        "decision": {
            "action": "monitor",
            "severity": "medium",
            "justification": "Repeated authentication failures.",
        },
        "correlation": {
            "failure_count": 3,
            "success_count": 0,
            "risk_score": 2,
            "risk_level": "low",
        },
    }


def prepare_agent(monkeypatch, hits, analysis=None):
    processed = []
    analyzed = []

    monkeypatch.setattr(
        agent,
        "get_recent_alerts",
        lambda size: {"hits": {"hits": hits}},
    )

    def analyze(alert):
        analyzed.append(alert["_id"])
        if analysis:
            return analysis(alert)
        return mock_analysis(alert)

    monkeypatch.setattr(agent, "analyze_alert", analyze)
    monkeypatch.setattr(
        agent,
        "generate_report",
        lambda **kwargs: "reports/test.json",
    )
    monkeypatch.setattr(
        agent,
        "mark_processed",
        lambda alert_id, processed_ids: (
            processed_ids.append(alert_id)
            if alert_id not in processed_ids
            else None
        ),
    )

    return processed, analyzed


def test_processes_alerts_oldest_first(monkeypatch):
    hits = [make_hit("newest"), make_hit("oldest")]
    processed, analyzed = prepare_agent(monkeypatch, hits)

    count = agent.process_latest_alerts(processed)

    assert count == 2
    assert analyzed == ["oldest", "newest"]
    assert processed == ["oldest", "newest"]


def test_does_not_reprocess_known_alerts(monkeypatch):
    processed, analyzed = prepare_agent(
        monkeypatch,
        [make_hit("already-processed")],
    )
    processed.append("already-processed")

    count = agent.process_latest_alerts(processed)

    assert count == 0
    assert analyzed == []
    assert processed == ["already-processed"]


def test_analysis_failure_leaves_alert_unprocessed(monkeypatch):
    def fail_analysis(alert):
        raise RuntimeError("Simulated Gemini failure")

    processed, analyzed = prepare_agent(
        monkeypatch,
        [make_hit("retry-me")],
        analysis=fail_analysis,
    )

    count = agent.process_latest_alerts(processed)

    assert count == 0
    assert analyzed == ["retry-me"]
    assert processed == []


def test_wazuh_request_failure_leaves_block_alert_unprocessed(monkeypatch):
    block_analysis = {
        "decision": {
            "action": "block_ip",
            "severity": "high",
            "justification": "Suspicious authentication activity.",
        },
        "correlation": {},
    }

    processed, analyzed = prepare_agent(
        monkeypatch,
        [make_hit("block-retry")],
        analysis=lambda alert: block_analysis,
    )

    def fail_block(alert, decision):
        raise requests.ConnectionError("Simulated API failure")

    monkeypatch.setattr(agent, "_handle_block_decision", fail_block)

    count = agent.process_latest_alerts(processed)

    assert count == 0
    assert analyzed == ["block-retry"]
    assert processed == []


def test_dry_run_never_sends_active_response(monkeypatch):
    monkeypatch.setattr(agent, "DRY_RUN", True)
    monkeypatch.setattr(
        agent,
        "BLOCK_ALLOWED_CIDRS",
        ["10.10.10.0/24"],
    )
    monkeypatch.setattr(agent, "BLOCK_EXCLUDED_IPS", [])
    monkeypatch.setattr(agent, "BLOCK_EXCLUDED_CIDRS", [])

    def unexpected_api_call(*args, **kwargs):
        raise AssertionError("Active Response must not be called in dry-run.")

    monkeypatch.setattr(agent, "get_api_token", unexpected_api_call)
    monkeypatch.setattr(agent, "execute_block_ip", unexpected_api_call)

    agent._handle_block_decision(
        make_hit("dry-run")["_source"],
        {
            "action": "block_ip",
            "severity": "high",
            "justification": "Test dry-run safeguard.",
        },
    )


def test_skips_active_response_events(monkeypatch):
    hit = make_hit("self-generated")
    hit["_source"]["rule"]["groups"] = ["active_response"]

    processed, analyzed = prepare_agent(monkeypatch, [hit])

    count = agent.process_latest_alerts(processed)

    assert count == 1
    assert analyzed == []
    assert processed == ["self-generated"]
