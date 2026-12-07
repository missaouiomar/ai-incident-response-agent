"""HTTP client for Wazuh Indexer alert retrieval."""
import logging

import requests

from config import (
    HTTP_TIMEOUT_SECONDS,
    INDEXER_PASSWORD,
    INDEXER_TLS_VERIFY,
    INDEXER_URL,
    INDEXER_USER,
    RAG_LOOKBACK_HOURS,
)

logger = logging.getLogger(__name__)


def _indexer_auth() -> tuple[str, str]:
    if not INDEXER_USER or not INDEXER_PASSWORD:
        raise RuntimeError("Set INDEXER_USER and INDEXER_PASSWORD in your .env file.")
    return INDEXER_USER, INDEXER_PASSWORD


def get_recent_alerts(size: int = 100) -> dict:
    """Retrieve the newest Wazuh alerts, newest first."""
    if not 1 <= size <= 1000:
        raise ValueError("Alert batch size must be between 1 and 1000.")

    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"match_all": {}},
    }

    response = requests.get(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        auth=_indexer_auth(),
        json=query,
        verify=INDEXER_TLS_VERIFY,
        timeout=HTTP_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return response.json()


def search_related_alerts(
    src_ip: str | None = None,
    rule_id: str | int | None = None,
    size: int = 10,
    exclude_id: str | None = None,
) -> list[dict]:
    """Retrieve recent events related to an IP and/or Wazuh rule.

    The current alert can be excluded by its index document ID. The query is
    intentionally bounded by RAG_LOOKBACK_HOURS to avoid unbounded history.
    """
    if not 1 <= size <= 100:
        raise ValueError("Related-alert result size must be between 1 and 100.")

    should_clauses = []
    if src_ip:
        should_clauses.append({"term": {"data.srcip": src_ip}})
    if rule_id is not None:
        should_clauses.append({"term": {"rule.id": rule_id}})

    if not should_clauses:
        return []

    bool_query = {
        "should": should_clauses,
        "minimum_should_match": 1,
        "filter": [
            {
                "range": {
                    "timestamp": {
                        "gte": f"now-{RAG_LOOKBACK_HOURS}h"
                    }
                }
            }
        ],
    }

    if exclude_id:
        bool_query["must_not"] = [{"ids": {"values": [exclude_id]}}]

    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": bool_query},
    }

    response = requests.get(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        auth=_indexer_auth(),
        json=query,
        verify=INDEXER_TLS_VERIFY,
        timeout=HTTP_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    payload = response.json()
    return payload.get("hits", {}).get("hits", [])


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    payload = get_recent_alerts(size=10)
    hits = payload.get("hits", {}).get("hits", [])
    logger.info("Retrieved %d recent alerts.", len(hits))

    for hit in hits:
        source = hit.get("_source", {})
        rule = source.get("rule", {})
        logger.info(
            "%s | %s | srcip=%s | rule_id=%s",
            source.get("timestamp"),
            rule.get("description"),
            source.get("data", {}).get("srcip"),
            rule.get("id"),
        )
