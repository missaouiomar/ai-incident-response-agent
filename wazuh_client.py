import requests
import urllib3
urllib3.disable_warnings()  # certificat auto-signé, acceptable en labo

import os
from dotenv import load_dotenv
load_dotenv()

INDEXER_URL = "https://localhost:9200"
INDEXER_USER = os.getenv("INDEXER_USER")
INDEXER_PASSWORD = os.getenv("INDEXER_PASSWORD")

def get_recent_alerts(size=10):
    """Récupère les alertes les plus récentes, toutes confondues."""
    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"match_all": {}}
    }
    response = requests.get(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        auth=(INDEXER_USER, INDEXER_PASSWORD),
        json=query,
        verify=False
    )
    response.raise_for_status()
    return response.json()


def search_related_alerts(src_ip=None, rule_id=None, size=5, exclude_id=None):
    """Cherche des alertes passées liées à la même IP source ou la même règle (contexte RAG)."""
    must_clauses = []
    if src_ip:
        must_clauses.append({"match": {"data.srcip": src_ip}})
    if rule_id:
        must_clauses.append({"match": {"rule.id": rule_id}})

    if not must_clauses:
        return []

    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"should": must_clauses, "minimum_should_match": 1}}
    }
    response = requests.get(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        auth=(INDEXER_USER, INDEXER_PASSWORD),
        json=query,
        verify=False
    )
    response.raise_for_status()
    return response.json().get("hits", {}).get("hits", [])


if __name__ == "__main__":
    data = get_recent_alerts(size=5)
    hits = data.get("hits", {}).get("hits", [])
    print(f"{len(hits)} alertes récentes :\n")
    for h in hits:
        src = h["_source"]
        print("-", src.get("timestamp"), "|", src.get("rule", {}).get("description"),
              "| srcip:", src.get("data", {}).get("srcip"), "| rule_id:", src.get("rule", {}).get("id"))

    # Test du contexte RAG sur la première alerte qui a une IP source
    for h in hits:
        src_ip = h["_source"].get("data", {}).get("srcip")
        if src_ip:
            print(f"\n--- Alertes liées à l'IP {src_ip} ---")
            related = search_related_alerts(src_ip=src_ip, size=5)
            for r in related:
                print("-", r["_source"].get("timestamp"), "|", r["_source"].get("rule", {}).get("description"))
            break
