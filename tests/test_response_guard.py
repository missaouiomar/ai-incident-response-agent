import pytest

from response_guard import (
    is_block_permitted,
    validate_model_decision,
    validate_source_ip,
)


def test_validate_source_ip_normalizes_address():
    assert validate_source_ip(" 10.0.0.15 ") == "10.0.0.15"


@pytest.mark.parametrize(
    "value",
    [
        "not-an-ip",
        "",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "169.254.1.2",
        "224.0.0.1",
        "255.255.255.255",
    ],
)
def test_validate_source_ip_rejects_invalid_or_special_addresses(value):
    with pytest.raises(ValueError):
        validate_source_ip(value)


def test_private_lab_ip_requires_explicit_allowlisted_cidr():
    assert is_block_permitted(
        "10.20.30.40",
        allowed_cidrs=["10.20.30.0/24"],
    )


def test_block_is_denied_when_no_allowlist_is_configured():
    assert not is_block_permitted("10.20.30.40", allowed_cidrs=[])


def test_explicit_excluded_ip_cannot_be_blocked():
    assert not is_block_permitted(
        "10.20.30.10",
        allowed_cidrs=["10.20.30.0/24"],
        excluded_ips=["10.20.30.10"],
    )


def test_excluded_network_cannot_be_blocked():
    assert not is_block_permitted(
        "10.20.30.10",
        allowed_cidrs=["10.20.30.0/24"],
        excluded_cidrs=["10.20.30.0/28"],
    )


def test_invalid_cidr_fails_closed():
    with pytest.raises(ValueError):
        is_block_permitted("10.20.30.40", allowed_cidrs=["not-a-network"])


def test_model_decision_ignores_any_model_supplied_target():
    result = validate_model_decision(
        {
            "action": "monitor",
            "severity": "medium",
            "justification": "Repeated event needs analyst review.",
            "target_ip": "203.0.113.10",
        }
    )

    assert result == {
        "action": "monitor",
        "severity": "medium",
        "justification": "Repeated event needs analyst review.",
    }
    assert "target_ip" not in result


@pytest.mark.parametrize("severity", ["low", "medium", "high", "critical"])
def test_model_decision_accepts_all_supported_severities(severity):
    result = validate_model_decision(
        {
            "action": "monitor",
            "severity": severity,
            "justification": "Valid severity.",
        }
    )

    assert result["severity"] == severity


def test_model_cannot_return_an_unsupported_action():
    with pytest.raises(ValueError):
        validate_model_decision(
            {
                "action": "run_shell",
                "severity": "high",
                "justification": "Invalid action.",
            }
        )


def test_model_decision_rejects_unsupported_severity():
    with pytest.raises(ValueError):
        validate_model_decision(
            {
                "action": "monitor",
                "severity": "urgent",
                "justification": "Unsupported severity.",
            }
        )


def test_model_decision_rejects_unexpected_types():
    with pytest.raises(ValueError):
        validate_model_decision(
            {
                "action": ["block_ip"],
                "severity": "high",
                "justification": "Malformed action.",
            }
        )


def test_model_decision_requires_justification():
    with pytest.raises(ValueError):
        validate_model_decision(
            {
                "action": "ignore",
                "severity": "low",
                "justification": " ",
            }
        )


def test_model_decision_truncates_long_justification():
    result = validate_model_decision(
        {
            "action": "monitor",
            "severity": "low",
            "justification": "A" * 1000,
        }
    )

    assert len(result["justification"]) == 600
