"""Centralized environment configuration for the SOC response agent."""
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean value (true/false).")


def env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return value


def env_csv(name: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in os.getenv(name, "").split(",") if item.strip())


def tls_verify_value(prefix: str):
    """Return a CA-bundle path when set, otherwise the configured TLS boolean."""
    ca_bundle = os.getenv(f"{prefix}_CA_BUNDLE", "").strip()
    if ca_bundle:
        return ca_bundle
    return env_bool(f"{prefix}_VERIFY_TLS", True)


GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "https://localhost:55000").rstrip("/")
WAZUH_API_USER = os.getenv("WAZUH_API_USER", "").strip()
WAZUH_API_PASSWORD = os.getenv("WAZUH_API_PASSWORD", "")
WAZUH_AGENT_ID = os.getenv("WAZUH_AGENT_ID", "001").strip()
WAZUH_ACTIVE_RESPONSE_COMMAND = os.getenv(
    "WAZUH_ACTIVE_RESPONSE_COMMAND", "firewall-drop0"
).strip()
WAZUH_TLS_VERIFY = tls_verify_value("WAZUH")

INDEXER_URL = os.getenv("INDEXER_URL", "https://localhost:9200").rstrip("/")
INDEXER_USER = os.getenv("INDEXER_USER", "").strip()
INDEXER_PASSWORD = os.getenv("INDEXER_PASSWORD", "")
INDEXER_TLS_VERIFY = tls_verify_value("INDEXER")

HTTP_TIMEOUT_SECONDS = env_int("HTTP_TIMEOUT_SECONDS", 10, 1, 120)
POLL_INTERVAL_SECONDS = env_int("POLL_INTERVAL_SECONDS", 15, 1, 3600)
ALERT_BATCH_SIZE = env_int("ALERT_BATCH_SIZE", 100, 1, 1000)
RAG_LOOKBACK_HOURS = env_int("RAG_LOOKBACK_HOURS", 72, 1, 8760)
CORRELATION_WINDOW_MINUTES = env_int("CORRELATION_WINDOW_MINUTES", 15, 1, 1440)
MAX_PROCESSED_IDS = env_int("MAX_PROCESSED_IDS", 5000, 100, 100000)

DRY_RUN = env_bool("DRY_RUN", True)
REQUIRE_MANUAL_APPROVAL = env_bool("REQUIRE_MANUAL_APPROVAL", True)

BLOCK_ALLOWED_CIDRS = env_csv("BLOCK_ALLOWED_CIDRS")
BLOCK_EXCLUDED_IPS = env_csv("BLOCK_EXCLUDED_IPS")
BLOCK_EXCLUDED_CIDRS = env_csv("BLOCK_EXCLUDED_CIDRS")

STATE_FILE = Path(os.getenv("STATE_FILE", "state/processed_alert_ids.json"))
