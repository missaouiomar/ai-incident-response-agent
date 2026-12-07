
"""Deterministic correlation of authentication events from Wazuh."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Any


def _source(event: dict) -> dict:
    """Accept either a Wazuh hit or an alert source dictionary."""
    if not isinstance(event, dict):
        return {}
    source = event.get("_source", event)
    return source if isinstance(source, dict) else {}


def _event_id(event: dict) -> str | None:
    value = event.get("_id")
    return str(value) if value is not None else None


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def _classify_event(source: dict) -> str | None:
    rule = source.get("rule", {})
    if not isinstance(rule, dict):
        rule = {}

    groups = rule.get("groups", [])
    if not isinstance(groups, list):
        groups = []

    normalized_groups = {
        str(group).strip().lower() for group in groups
    }

    if "authentication_failed" in normalized_groups:
        return "failure"

    if "authentication_success" in normalized_groups:
        return "success"

    description = str(rule.get("description", "")).lower()

    if any(term in description for term in (
        "login failed",
        "authentication failed",
        "non-existent user",
        "invalid user",
        "failed password",
    )):
        return "failure"

    if "authentication success" in description:
        return "success"

    return None


def _username(source: dict, event_type: str) -> str | None:
    data = source.get("data", {})
    if not isinstance(data, dict):
        return None

    field = "srcuser" if event_type == "failure" else "dstuser"
    value = data.get(field)

    if not isinstance(value, str) or not value.strip():
        return None

    return value.strip()[:100]


def _stable_event_key(source: dict) -> tuple:
    """Fallback deduplication key when OpenSearch does not provide _id."""
    rule = source.get("rule", {})
    data = source.get("data", {})

    if not isinstance(rule, dict):
        rule = {}
    if not isinstance(data, dict):
        data = {}

    return (
        source.get("timestamp"),
        data.get("srcip"),
        rule.get("id"),
        rule.get("description"),
        data.get("srcuser"),
        data.get("dstuser"),
    )


def correlate_authentication_events(
    current_alert: dict,
    related_alerts: list[dict],
    window_minutes: int = 15,
) -> dict:
    """
    Correlate authentication events for the current alert's source IP.

    The current alert is included even if it is not present in related_alerts.
    Events outside the time window, from another IP, or with invalid
    timestamps are ignored.
    """
    if not isinstance(window_minutes, int) or not 1 <= window_minutes <= 1440:
        raise ValueError("window_minutes must be between 1 and 1440.")

    current_source = _source(current_alert)
    current_data = current_source.get("data", {})
    if not isinstance(current_data, dict):
        current_data = {}

    raw_ip = current_data.get("srcip")
    try:
        source_ip = str(ip_address(raw_ip))
    except (ValueError, TypeError):
        return {
            "source_ip": None,
            "window_minutes": window_minutes,
            "failure_count": 0,
            "success_count": 0,
            "distinct_failed_usernames": [],
            "distinct_successful_usernames": [],
            "success_after_failure": False,
            "risk_score": 0,
            "risk_level": "low",
            "timeline": [],
            "note": "No valid source IP was available for correlation.",
        }

    candidates = [current_alert]
    if isinstance(related_alerts, list):
        candidates.extend(related_alerts)

    parsed_events = []
    seen_ids = set()
    seen_fallback_keys = set()

    for event in candidates:
        if not isinstance(event, dict):
            continue

        source = _source(event)
        data = source.get("data", {})
        if not isinstance(data, dict):
            continue

        try:
            event_ip = str(ip_address(data.get("srcip")))
        except (ValueError, TypeError):
            continue

        if event_ip != source_ip:
            continue

        timestamp = _parse_timestamp(source.get("timestamp"))
        if timestamp is None:
            continue

        event_type = _classify_event(source)
        if event_type is None:
            continue

        event_id = _event_id(event)
        if event_id:
            if event_id in seen_ids:
                continue
            seen_ids.add(event_id)
        else:
            fallback_key = _stable_event_key(source)
            if fallback_key in seen_fallback_keys:
                continue
            seen_fallback_keys.add(fallback_key)

        rule = source.get("rule", {})
        if not isinstance(rule, dict):
            rule = {}

        parsed_events.append({
            "timestamp": timestamp,
            "event_type": event_type,
            "username": _username(source, event_type),
            "rule_id": str(rule.get("id", ""))[:40],
            "description": str(rule.get("description", ""))[:200],
        })

    if not parsed_events:
        return {
            "source_ip": source_ip,
            "window_minutes": window_minutes,
            "failure_count": 0,
            "success_count": 0,
            "distinct_failed_usernames": [],
            "distinct_successful_usernames": [],
            "success_after_failure": False,
            "risk_score": 0,
            "risk_level": "low",
            "timeline": [],
        }

    # Anchor the window to the current alert timestamp.
    current_timestamp = _parse_timestamp(current_source.get("timestamp"))
    if current_timestamp is None:
        current_timestamp = max(item["timestamp"] for item in parsed_events)

    earliest = current_timestamp - timedelta(minutes=window_minutes)

    events = [
        item for item in parsed_events
        if earliest <= item["timestamp"] <= current_timestamp
    ]
    events.sort(key=lambda item: item["timestamp"])

    failures = [item for item in events if item["event_type"] == "failure"]
    successes = [item for item in events if item["event_type"] == "success"]

    failed_usernames = sorted({
        item["username"] for item in failures if item["username"]
    })
    successful_usernames = sorted({
        item["username"] for item in successes if item["username"]
    })

    first_failure_time = (
        min(item["timestamp"] for item in failures) if failures else None
    )
    success_after_failure = bool(
        first_failure_time
        and any(item["timestamp"] > first_failure_time for item in successes)
    )

    # Transparent heuristic score. This is evidence, not an enforcement rule.
    score = 0

    if len(failures) >= 2:
        score += 2
    if len(failures) >= 3:
        score += 2
    if len(failures) >= 10:
        score += 2
    if len(failed_usernames) >= 3:
        score += 2
    if any(
        "non-existent user" in item["description"].lower()
        or "invalid user" in item["description"].lower()
        for item in failures
    ):
        score += 2
    if success_after_failure:
        score += 3

    if score >= 7:
        risk_level = "high"
    elif score >= 3:
        risk_level = "medium"
    else:
        risk_level = "low"

    timeline = [
        {
            "timestamp": item["timestamp"].isoformat(),
            "event_type": item["event_type"],
            "username": item["username"],
            "rule_id": item["rule_id"],
            "description": item["description"],
        }
        for item in events
    ]

    return {
        "source_ip": source_ip,
        "window_minutes": window_minutes,
        "failure_count": len(failures),
        "success_count": len(successes),
        "distinct_failed_usernames": failed_usernames,
        "distinct_successful_usernames": successful_usernames,
        "success_after_failure": success_after_failure,
        "risk_score": score,
        "risk_level": risk_level,
        "timeline": timeline,
    }
