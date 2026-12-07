
"""Generate clearly labeled demo SOC reports for dashboard testing."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPORT_DIR = Path(__file__).resolve().parent / "reports"

DEMO_REPORTS = [
    {
        "suffix": "demo_high",
        "rule_id": "5710",
        "rule_level": 10,
        "description": "Multiple SSH authentication failures",
        "source_ip": "192.0.2.10",
        "action": "monitor",
        "severity": "high",
        "justification": "[DEMO] Repeated SSH authentication failures from one source. Investigation is recommended.",
        "failures": 12,
        "successes": 0,
        "risk_score": 8,
        "risk_level": "high",
        "success_after_failure": False,
    },
    {
        "suffix": "demo_critical",
        "rule_id": "5715",
        "rule_level": 12,
        "description": "Successful login following authentication failures",
        "source_ip": "198.51.100.20",
        "action": "monitor",
        "severity": "critical",
        "justification": "[DEMO] A successful login followed repeated failures. Immediate investigation is recommended.",
        "failures": 8,
        "successes": 1,
        "risk_score": 10,
        "risk_level": "critical",
        "success_after_failure": True,
    },
    {
        "suffix": "demo_medium",
        "rule_id": "5503",
        "rule_level": 6,
        "description": "Unusual authentication activity",
        "source_ip": "203.0.113.30",
        "action": "monitor",
        "severity": "medium",
        "justification": "[DEMO] Unusual authentication activity detected. Continue monitoring.",
        "failures": 3,
        "successes": 0,
        "risk_score": 5,
        "risk_level": "medium",
        "success_after_failure": False,
    },
    {
        "suffix": "demo_block",
        "rule_id": "5712",
        "rule_level": 10,
        "description": "Simulated suspicious source requiring containment",
        "source_ip": "192.0.2.40",
        "action": "block",
        "severity": "high",
        "justification": "[DEMO ONLY] Simulated block decision for dashboard testing. No network action was performed.",
        "failures": 15,
        "successes": 0,
        "risk_score": 9,
        "risk_level": "high",
        "success_after_failure": False,
    },
]


def build_report(item, index):
    now = datetime.now(timezone.utc)
    alert_time = now - timedelta(minutes=5 * index)

    timeline = []

    for event_index in range(item["failures"]):
        timeline.append({
            "timestamp": (
                alert_time - timedelta(minutes=item["failures"] - event_index)
            ).isoformat(),
            "event_type": "failure",
            "username": f"demo_user_{event_index % 3 + 1}",
            "rule_id": item["rule_id"],
            "description": "Simulated authentication failure",
        })

    for event_index in range(item["successes"]):
        timeline.append({
            "timestamp": alert_time.isoformat(),
            "event_type": "success",
            "username": "demo_user_1",
            "rule_id": item["rule_id"],
            "description": "Simulated successful authentication",
        })

    timeline.sort(key=lambda event: event["timestamp"])

    return {
        "report_version": "1.0",
        "generated_at": now.isoformat(),
        "demo": True,
        "alert": {
            "alert_id": f"DEMO-{item['suffix'].upper()}",
            "timestamp": alert_time.isoformat(),
            "source_ip": item["source_ip"],
            "rule": {
                "id": item["rule_id"],
                "level": item["rule_level"],
                "description": item["description"],
                "groups": ["demo", "authentication"],
            },
        },
        "triage": {
            "action": item["action"],
            "severity": item["severity"],
            "justification": item["justification"],
        },
        "correlation": {
            "source_ip": item["source_ip"],
            "window_minutes": 15,
            "failure_count": item["failures"],
            "success_count": item["successes"],
            "distinct_failed_usernames": min(item["failures"], 3),
            "distinct_successful_usernames": item["successes"],
            "success_after_failure": item["success_after_failure"],
            "risk_score": item["risk_score"],
            "risk_level": item["risk_level"],
            "timeline": timeline,
        },
    }


def main():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    created = []

    for index, item in enumerate(DEMO_REPORTS, start=1):
        filename = f"alert_{item['suffix']}.json"
        path = REPORT_DIR / filename

        if path.exists():
            print(f"Skipped existing file: {filename}")
            continue

        report = build_report(item, index)

        with path.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2, ensure_ascii=False)

        created.append(filename)
        print(f"Created: {filename}")

    print(f"\nDemo reports created: {len(created)}")
    print("These reports are fictitious. No network action was performed.")


if __name__ == "__main__":
    main()
