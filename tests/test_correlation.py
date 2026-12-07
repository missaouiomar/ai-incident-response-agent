
from correlation import correlate_authentication_events


SOURCE_IP = "172.16.167.1"


def make_alert(
    event_id,
    timestamp,
    event_type="failure",
    username="labuser",
    description=None,
    source_ip=SOURCE_IP,
):
    if event_type == "failure":
        groups = ["syslog", "sshd", "authentication_failed"]
        description = description or "PAM: User login failed."
        data = {"srcip": source_ip, "srcuser": username}
    else:
        groups = ["syslog", "sshd", "authentication_success"]
        description = description or "sshd: authentication success."
        data = {"srcip": source_ip, "dstuser": username}

    return {
        "_id": event_id,
        "_source": {
            "timestamp": timestamp,
            "rule": {
                "id": "5503" if event_type == "failure" else "5715",
                "groups": groups,
                "description": description,
            },
            "data": data,
        },
    }


def test_counts_repeated_authentication_failures():
    current = make_alert("a3", "2026-12-07T13:10:00+01:00")
    related = [
        make_alert("a1", "2026-12-07T13:08:00+01:00"),
        make_alert("a2", "2026-12-07T13:09:00+01:00"),
    ]

    result = correlate_authentication_events(current, related)

    assert result["failure_count"] == 3
    assert result["success_count"] == 0
    assert result["risk_level"] == "medium"


def test_detects_distinct_failed_usernames():
    current = make_alert(
        "a3", "2026-12-07T13:10:00+01:00", username="user3"
    )
    related = [
        make_alert("a1", "2026-12-07T13:08:00+01:00", username="user1"),
        make_alert("a2", "2026-12-07T13:09:00+01:00", username="user2"),
    ]

    result = correlate_authentication_events(current, related)

    assert result["distinct_failed_usernames"] == [
        "user1", "user2", "user3"
    ]


def test_detects_success_after_authentication_failures():
    current = make_alert(
        "a3", "2026-12-07T13:10:00+01:00", username="omar"
    )
    related = [
        make_alert("a1", "2026-12-07T13:08:00+01:00"),
        make_alert(
            "a2",
            "2026-12-07T13:09:00+01:00",
            event_type="success",
            username="omar",
        ),
    ]

    result = correlate_authentication_events(current, related)

    assert result["failure_count"] == 2
    assert result["success_count"] == 1
    assert result["success_after_failure"] is True


def test_ignores_events_outside_time_window():
    current = make_alert("a2", "2026-12-07T13:10:00+01:00")
    related = [
        make_alert("a1", "2026-12-07T12:40:00+01:00"),
    ]

    result = correlate_authentication_events(current, related)

    assert result["failure_count"] == 1


def test_ignores_events_from_another_source_ip():
    current = make_alert("a2", "2026-12-07T13:10:00+01:00")
    related = [
        make_alert(
            "a1",
            "2026-12-07T13:09:00+01:00",
            source_ip="192.168.1.20",
        ),
    ]

    result = correlate_authentication_events(current, related)

    assert result["failure_count"] == 1


def test_ignores_malformed_timestamps():
    current = make_alert("a2", "2026-12-07T13:10:00+01:00")
    malformed = make_alert("a1", "not-a-date")

    result = correlate_authentication_events(current, [malformed])

    assert result["failure_count"] == 1


def test_deduplicates_same_alert_id():
    current = make_alert("same-id", "2026-12-07T13:10:00+01:00")
    duplicate = make_alert("same-id", "2026-12-07T13:10:00+01:00")

    result = correlate_authentication_events(current, [duplicate])

    assert result["failure_count"] == 1


def test_returns_empty_correlation_for_missing_source_ip():
    current = make_alert(
        "a1", "2026-12-07T13:10:00+01:00", source_ip=None
    )

    result = correlate_authentication_events(current, [])

    assert result["source_ip"] is None
    assert result["failure_count"] == 0


def test_rejects_invalid_window():
    current = make_alert("a1", "2026-12-07T13:10:00+01:00")

    try:
        correlate_authentication_events(current, [], window_minutes=0)
    except ValueError as exc:
        assert "window_minutes" in str(exc)
    else:
        raise AssertionError("Expected ValueError for invalid window")
