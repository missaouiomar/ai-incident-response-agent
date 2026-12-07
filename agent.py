import os
import json
import time
import requests
import urllib3
from dotenv import load_dotenv
from wazuh_client import get_recent_alerts, search_related_alerts
from decide_action import decide

urllib3.disable_warnings()
load_dotenv()

API_URL = "https://localhost:55000"
API_USER = os.getenv("WAZUH_API_USER")
API_PASSWORD = os.getenv("WAZUH_API_PASSWORD")

AGENT_ID_VICTIME = "001"  # à adapter si besoin


def get_api_token():
    response = requests.post(
        f"{API_URL}/security/user/authenticate",
        auth=(API_USER, API_PASSWORD),
        verify=False
    )
    response.raise_for_status()
    return response.json()["data"]["token"]


def execute_block_ip(token, target_ip, agent_id=AGENT_ID_VICTIME):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    body = {
        "command": "firewall-drop0",
        "arguments": [],
        "alert": {"data": {"srcip": target_ip}}
    }
    response = requests.put(
        f"{API_URL}/active-response?agents_list={agent_id}",
        headers=headers,
        json=body,
        verify=False
    )
    return response.json()


def process_latest_alert(seen_ids):
    data = get_recent_alerts(size=5)
    hits = data.get("hits", {}).get("hits", [])

    for h in hits:
        alert_id = h["_id"]
        if alert_id in seen_ids:
            continue
        seen_ids.add(alert_id)

        alert = h["_source"]
        rule = alert.get("rule", {})
        groups = rule.get("groups", [])
        description = rule.get("description", "")

        # Ignore les alertes sans description, les alertes internes (stats)
        # et celles générées par l'Active Response elle-même (évite les boucles)
        if not description:
            continue
        if "active_response" in groups or "stats" in groups:
            continue

        src_ip = alert.get("data", {}).get("srcip")
        if not src_ip:
            continue  # pas d'IP externe, rien à décider

        print(f"\n[Nouvelle alerte] {description} — IP: {src_ip}")
        decision = decide(alert)
        print("Décision IA :", json.dumps(decision, ensure_ascii=False))

        if decision.get("action") == "block_ip" and decision.get("target_ip"):
            token = get_api_token()
            result = execute_block_ip(token, decision["target_ip"])
            print("Résultat exécution :", json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    print("Agent IA de réponse à incident démarré. Surveillance des alertes...")
    seen_ids = set()
    while True:
        try:
            process_latest_alert(seen_ids)
        except Exception as e:
            print("Erreur:", e)
        time.sleep(15)
