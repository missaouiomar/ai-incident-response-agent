
"""Wazuh alert polling and guarded Active Response execution."""
import json
import logging
import re
import sys
import time
from pathlib import Path

import requests

from config import (
    ALERT_BATCH_SIZE,
    BLOCK_ALLOWED_CIDRS,
    BLOCK_EXCLUDED_CIDRS,
    BLOCK_EXCLUDED_IPS,
    DRY_RUN,
    HTTP_TIMEOUT_SECONDS,
    MAX_PROCESSED_IDS,
    POLL_INTERVAL_SECONDS,
    REQUIRE_MANUAL_APPROVAL,
    STATE_FILE,
    WAZUH_ACTIVE_RESPONSE_COMMAND,
    WAZUH_AGENT_ID,
    WAZUH_API_PASSWORD,
    WAZUH_API_URL,
    WAZUH_API_USER,
    WAZUH_TLS_VERIFY,
)
from decide_action import analyze_alert
from reporting import generate_report
from response_guard import is_block_permitted, validate_source_ip
from wazuh_client import get_recent_alerts

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("soc-agent")


def load_processed_ids(state_file: Path = STATE_FILE) -> list[str]:
    """Load completed alert IDs to avoid replay after a restart."""
    try:
        payload = json.loads(state_file.read_text(encoding="utf-8"))
        if not isinstance(payload, list):
            return []
        return [str(item) for item in payload[-MAX_PROCESSED_IDS:]]
    except FileNotFoundError:
        return []
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Could not read state file %s: %s", state_file, exc)
        return []


def save_processed_ids(
    processed_ids: list[str],
    state_file: Path = STATE_FILE,
) -> None:
    """Persist alert IDs using atomic file replacement."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    payload = processed_ids[-MAX_PROCESSED_IDS:]
    temporary = state_file.with_name(state_file.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    temporary.replace(state_file)


def mark_processed(
    alert_id: str,
    processed_ids: list[str],
    state_file: Path = STATE_FILE,
) -> None:
    """Add an alert once and persist it to the configured state file."""
    if alert_id not in processed_ids:
        processed_ids.append(alert_id)
        if len(processed_ids) > MAX_PROCESSED_IDS:
            del processed_ids[:-MAX_PROCESSED_IDS]
        save_processed_ids(processed_ids, state_file)


def get_api_token() -> str:
    if not WAZUH_API_USER or not WAZUH_API_PASSWORD:
        raise RuntimeError("Set WAZUH_API_USER and WAZUH_API_PASSWORD in .env.")

    response = requests.post(
        f"{WAZUH_API_URL}/security/user/authenticate",
        auth=(WAZUH_API_USER, WAZUH_API_PASSWORD),
        verify=WAZUH_TLS_VERIFY,
        timeout=HTTP_TIMEOUT_SECONDS,
    )
    response.raise_for_status()

    token = response.json().get("data", {}).get("token")
    if not token:
        raise RuntimeError("Wazuh API authentication did not return a JWT token.")
    return token


def execute_block_ip(
    token: str,
    target_ip: str,
    agent_id: str = WAZUH_AGENT_ID,
    approval_confirmed: bool = False,
) -> dict:
    """Send an Active Response request only after all safeguards have passed."""
    if DRY_RUN:
        raise RuntimeError("DRY_RUN is enabled; Active Response requests are disabled.")

    if REQUIRE_MANUAL_APPROVAL and not approval_confirmed:
        raise PermissionError("Manual approval is required before a live block.")

    normalized_ip = validate_source_ip(target_ip)

    if not re.fullmatch(r"\d{3,}", agent_id):
        raise ValueError("WAZUH_AGENT_ID must be a numeric Wazuh agent ID.")

    if not WAZUH_ACTIVE_RESPONSE_COMMAND:
        raise RuntimeError("WAZUH_ACTIVE_RESPONSE_COMMAND is not configured.")

    if not is_block_permitted(
        normalized_ip,
        BLOCK_ALLOWED_CIDRS,
        BLOCK_EXCLUDED_IPS,
        BLOCK_EXCLUDED_CIDRS,
    ):
        raise PermissionError(
            f"Blocking {normalized_ip} is outside the configured block allow-list."
        )

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    # The target address comes from the original Wazuh alert, never from the LLM.
    body = {
        "command": WAZUH_ACTIVE_RESPONSE_COMMAND,
        "arguments": [],
        "alert": {"data": {"srcip": normalized_ip}},
    }

    response = requests.put(
        f"{WAZUH_API_URL}/active-response",
        params={"agents_list": agent_id},
        headers=headers,
        json=body,
        verify=WAZUH_TLS_VERIFY,
        timeout=HTTP_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return response.json()


def _skip_reason(alert: dict) -> str | None:
    rule = alert.get("rule", {})
    if not isinstance(rule, dict):
        return "missing rule metadata"

    if not rule.get("description"):
        return "alert has no rule description"

    groups = rule.get("groups", [])
    if not isinstance(groups, list):
        groups = []

    normalized_groups = {str(group).lower() for group in groups}
    if "active_response" in normalized_groups:
        return "self-generated Active Response event"
    if "stats" in normalized_groups:
        return "Wazuh statistics event"

    return None


def _confirm_block(target_ip: str, justification: str) -> bool:
    if not REQUIRE_MANUAL_APPROVAL:
        return True

    if not sys.stdin.isatty():
        logger.warning(
            "Manual approval is required but stdin is not interactive; blocking denied."
        )
        return False

    print(f"\nProposed block: {target_ip}")
    print(f"Reason: {justification}")
    confirmation = input(f"Type BLOCK {target_ip} to confirm: ").strip()
    return confirmation == f"BLOCK {target_ip}"


def _handle_block_decision(alert: dict, decision: dict[str, str]) -> None:
    data = alert.get("data", {})
    raw_source_ip = data.get("srcip") if isinstance(data, dict) else None

    # The model never supplies a target. The address comes from Wazuh telemetry.
    source_ip = validate_source_ip(raw_source_ip)

    if not is_block_permitted(
        source_ip,
        BLOCK_ALLOWED_CIDRS,
        BLOCK_EXCLUDED_IPS,
        BLOCK_EXCLUDED_CIDRS,
    ):
        logger.warning(
            "Block rejected by policy: %s is not in BLOCK_ALLOWED_CIDRS "
            "or is explicitly excluded.",
            source_ip,
        )
        return

    if DRY_RUN:
        logger.info(
            "[DRY RUN] Would request %s for %s on Wazuh agent %s.",
            WAZUH_ACTIVE_RESPONSE_COMMAND,
            source_ip,
            WAZUH_AGENT_ID,
        )
        return

    if not _confirm_block(source_ip, decision["justification"]):
        logger.warning("Block was not approved for %s.", source_ip)
        return

    token = get_api_token()
    result = execute_block_ip(
        token,
        source_ip,
        approval_confirmed=REQUIRE_MANUAL_APPROVAL,
    )
    logger.info("Wazuh Active Response accepted the request: %s", result)


def process_latest_alerts(processed_ids: list[str]) -> int:
    """Process a bounded batch oldest-first and persist completed alert IDs."""
    payload = get_recent_alerts(size=ALERT_BATCH_SIZE)
    hits = payload.get("hits", {}).get("hits", [])
    processed_count = 0

    # Indexer results are newest-first. Process oldest-first within this batch.
    for hit in reversed(hits):
        alert_id = hit.get("_id")
        if not alert_id:
            logger.warning("Ignoring an Indexer result without _id.")
            continue

        alert_id = str(alert_id)
        if alert_id in processed_ids:
            continue

        alert = hit.get("_source", {})
        if not isinstance(alert, dict):
            logger.warning("Ignoring malformed alert %s.", alert_id)
            mark_processed(alert_id, processed_ids)
            processed_count += 1
            continue

        reason = _skip_reason(alert)
        if reason:
            logger.info("Skipping alert %s: %s.", alert_id, reason)
            mark_processed(alert_id, processed_ids)
            processed_count += 1
            continue

        data = alert.get("data", {})
        source_ip = data.get("srcip") if isinstance(data, dict) else None
        if not source_ip:
            logger.info("Skipping alert %s: no source IP is available.", alert_id)
            mark_processed(alert_id, processed_ids)
            processed_count += 1
            continue

        rule = alert.get("rule", {})
        description = rule.get("description", "Unknown alert")
        logger.info(
            "New alert: %s | source_ip=%s | id=%s",
            description,
            source_ip,
            alert_id,
        )

        # Keep failed analyses or report writes unprocessed so they can be retried.
        alert_with_id = {**alert, "_id": alert_id}

        try:
            analysis = analyze_alert(alert_with_id)
            decision = analysis["decision"]
            correlation = analysis["correlation"]

            report_path = generate_report(
                alert=alert_with_id,
                decision=decision,
                correlation=correlation,
            )
            logger.info("SOC report saved: %s", report_path)

        except Exception:
            logger.exception(
                "Triage or report generation failed for alert %s; "
                "it will be retried.",
                alert_id,
            )
            continue

        logger.info(
            "Triage decision: action=%s severity=%s reason=%s",
            decision["action"],
            decision["severity"],
            decision["justification"],
        )

        if decision["action"] == "block_ip":
            try:
                _handle_block_decision(alert, decision)
            except (ValueError, PermissionError) as exc:
                logger.warning("Block rejected for alert %s: %s", alert_id, exc)
            except requests.RequestException:
                logger.exception(
                    "Wazuh API request failed for alert %s; it will be retried.",
                    alert_id,
                )
                continue

        mark_processed(alert_id, processed_ids)
        processed_count += 1

    return processed_count


def main() -> None:
    logger.info(
        "AI Incident Response Agent started | dry_run=%s | manual_approval=%s",
        DRY_RUN,
        REQUIRE_MANUAL_APPROVAL,
    )

    if not DRY_RUN and not BLOCK_ALLOWED_CIDRS:
        raise RuntimeError(
            "Live blocking is disabled until BLOCK_ALLOWED_CIDRS contains "
            "the exact lab source subnet(s) you have reviewed."
        )

    processed_ids = load_processed_ids()

    while True:
        try:
            count = process_latest_alerts(processed_ids)
            if count:
                logger.info("Completed %d alert(s) in this polling cycle.", count)
        except KeyboardInterrupt:
            logger.info("Agent stopped by user.")
            break
        except Exception:
            logger.exception("Polling cycle failed; unprocessed alerts will be retried.")

        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
