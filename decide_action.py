import os
import json
from dotenv import load_dotenv
from google import genai
from wazuh_client import get_recent_alerts, search_related_alerts

load_dotenv()
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

SYSTEM_PROMPT = """Tu es un agent de réponse à incident dans un SOC (Security Operations Center).
Tu reçois une alerte de sécurité ainsi que l'historique des alertes liées à la même IP source.
Tu dois décider d'une action de réponse parmi : "block_ip", "monitor", "ignore".

Réponds UNIQUEMENT en JSON valide, sous cette forme exacte :
{"action": "block_ip|monitor|ignore", "target_ip": "<ip ou null>", "severity": "low|medium|high", "justification": "<une phrase courte en français>"}

Règles de décision :
- Si l'historique montre des attaques répétées de la même IP (plus de 2 occurrences), choisis "block_ip".
- Si c'est une alerte isolée mais suspecte, choisis "monitor".
- Si l'alerte est bénigne ou interne (pas d'IP externe), choisis "ignore".
"""


def build_prompt(alert, related_alerts):
    alert_desc = alert.get("rule", {}).get("description")
    src_ip = alert.get("data", {}).get("srcip")
    rule_level = alert.get("rule", {}).get("level")

    context_lines = [
        f"- {r['_source'].get('timestamp')} : {r['_source'].get('rule', {}).get('description')}"
        for r in related_alerts
    ]
    context_text = "\n".join(context_lines) if context_lines else "Aucun historique trouvé."

    return f"""Alerte actuelle :
- Description : {alert_desc}
- IP source : {src_ip}
- Niveau de sévérité Wazuh : {rule_level}

Historique des alertes liées à cette IP ({len(related_alerts)} trouvées) :
{context_text}
"""


def decide(alert):
    src_ip = alert.get("data", {}).get("srcip")
    related = []
    if src_ip:
        related = search_related_alerts(src_ip=src_ip, size=10)

    prompt = build_prompt(alert, related)

    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=f"{SYSTEM_PROMPT}\n\n{prompt}"
    )

    text = response.text.strip()
    # Nettoyage au cas où le modèle entoure sa réponse de ```json ... ```
    if text.startswith("```"):
        text = text.strip("`").replace("json", "", 1).strip()

    return json.loads(text)


if __name__ == "__main__":
    data = get_recent_alerts(size=1)
    hits = data.get("hits", {}).get("hits", [])
    if not hits:
        print("Aucune alerte trouvée.")
    else:
        alert = hits[0]["_source"]
        decision = decide(alert)
        print("Décision de l'agent IA :")
        print(json.dumps(decision, indent=2, ensure_ascii=False))
