import json

from reporting import build_report, generate_report


def sample_alert():
    return {
        "_id": "test-alert-123",
        "timestamp": "2026-12-07T12:00:00Z",
        "rule": {
            "id": "5710",
            "level": 5,
            "description": "SSH authentication failed",
            "groups": ["authentication_failed"],
        },
        "data": {"srcip": "192.0.2.10"},
    }


def sample_decision():
    return {
        "action": "monitor",
        "severity": "medium",
        "justification": "Repeated authentication failures.",
    }


def test_build_report_contains_alert_and_decision():
    report = build_report(sample_alert(), sample_decision())

    assert report["report_version"] == "1.0"
    assert report["alert"]["alert_id"] == "test-alert-123"
    assert report["alert"]["rule"]["id"] == "5710"
    assert report["triage"]["action"] == "monitor"
    assert report["correlation"] is None


def test_build_report_includes_correlation():
    correlation = {
        "failure_count": 6,
        "success_count": 0,
        "risk_score": 6,
        "risk_level": "medium",
    }

    report = build_report(
        sample_alert(),
        sample_decision(),
        correlation,
    )

    assert report["correlation"]["failure_count"] == 6
    assert report["correlation"]["risk_level"] == "medium"


def test_generate_report_creates_valid_json(tmp_path):
    path = generate_report(
        sample_alert(),
        sample_decision(),
        report_dir=tmp_path,
    )

    assert path.exists()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["triage"]["action"] == "monitor"
    assert payload["alert"]["source_ip"] == "192.0.2.10"
    assert not path.with_name(path.name + ".tmp").exists()


def test_report_filename_does_not_expose_alert_id(tmp_path):
    path = generate_report(
        sample_alert(),
        sample_decision(),
        report_dir=tmp_path,
    )

    assert "test-alert-123" not in path.name
    assert path.suffix == ".json"
