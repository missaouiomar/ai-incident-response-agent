"""Safety checks for AI decisions and Wazuh Active Response targets."""
from ipaddress import ip_address, ip_network
from typing import Any


ALLOWED_ACTIONS = {"block_ip", "monitor", "ignore"}
ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


def validate_source_ip(value: Any) -> str:
    """Normalize an alert source IP and reject non-routable special addresses."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("The alert does not contain a valid source IP address.")

    try:
        address = ip_address(value.strip())
    except ValueError as exc:
        raise ValueError(
            "The alert source IP is not a valid IPv4/IPv6 address."
        ) from exc

    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_multicast
        or address.is_link_local
        or address.is_reserved
    ):
        raise ValueError(f"Refusing a special-use source IP address: {address}")

    return str(address)


def _parse_networks(values: tuple[str, ...] | list[str]):
    networks = []
    for value in values:
        try:
            networks.append(ip_network(value, strict=False))
        except ValueError as exc:
            raise ValueError(
                f"Invalid CIDR entry in block policy: {value}"
            ) from exc
    return networks


def is_block_permitted(
    source_ip: str,
    allowed_cidrs: tuple[str, ...] | list[str],
    excluded_ips: tuple[str, ...] | list[str] = (),
    excluded_cidrs: tuple[str, ...] | list[str] = (),
) -> bool:
    """Return True only when the source IP is inside an explicit allow-list."""
    address = ip_address(validate_source_ip(source_ip))

    if not allowed_cidrs:
        return False

    blocked_exact = set()
    for value in excluded_ips:
        try:
            blocked_exact.add(ip_address(value))
        except ValueError as exc:
            raise ValueError(f"Invalid excluded IP address: {value}") from exc

    if address in blocked_exact:
        return False

    excluded_networks = _parse_networks(excluded_cidrs)
    if any(
        address.version == network.version and address in network
        for network in excluded_networks
    ):
        return False

    allowed_networks = _parse_networks(allowed_cidrs)
    return any(
        address.version == network.version and address in network
        for network in allowed_networks
    )


def validate_model_decision(decision: Any) -> dict[str, str]:
    """Validate the limited decision contract returned by the LLM.

    The model is deliberately not allowed to return a target IP. The caller
    must take the target exclusively from the original Wazuh alert.
    """
    if not isinstance(decision, dict):
        raise ValueError("The model decision must be a JSON object.")

    action = decision.get("action")
    severity = decision.get("severity")
    justification = decision.get("justification")

    if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
        raise ValueError(f"Unsupported action returned by the model: {action!r}")

    if not isinstance(severity, str) or severity not in ALLOWED_SEVERITIES:
        raise ValueError(
            f"Unsupported severity returned by the model: {severity!r}"
        )

    if not isinstance(justification, str) or not justification.strip():
        raise ValueError("The model must provide a non-empty justification.")

    return {
        "action": action,
        "severity": severity,
        "justification": justification.strip()[:600],
    }
