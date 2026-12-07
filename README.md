# Agent IA de Réponse à Incident (RAG) — Wazuh + Gemini

Agent autonome de réponse à incident intégré à un SOC basé sur Wazuh.
Il détecte les alertes de sécurité, utilise la génération augmentée par récupération (RAG)
pour analyser l'historique des alertes similaires, prend une décision via un LLM (Google Gemini),
et exécute automatiquement une action de réponse (blocage d'IP) via l'Active Response de Wazuh.

## Architecture

1. **Détection** : surveillance continue des nouvelles alertes via l'API de l'indexeur Wazuh (OpenSearch).
2. **RAG** : récupération des alertes historiques liées à la même IP source pour construire un contexte.
3. **Décision (LLM)** : Google Gemini analyse l'alerte + le contexte historique et décide d'une action
   (`block_ip`, `monitor`, `ignore`) avec une justification.
4. **Exécution** : si la décision est `block_ip`, l'agent appelle l'API Active Response de Wazuh
   pour bloquer l'IP source via `firewall-drop` (iptables) sur l'agent concerné.

## Fichiers

- `wazuh_client.py` : accès aux alertes Wazuh (récentes + recherche d'alertes liées) via l'indexeur.
- `decide_action.py` : construction du prompt RAG et appel à Gemini pour la décision.
- `agent.py` : boucle principale — surveille, décide, exécute, en continu.
- `test_llm.py` / `list_models.py` : scripts utilitaires de test de l'API Gemini.

## Installation

\`\`\`bash
python3 -m venv venv
source venv/bin/activate
pip install requests python-dotenv google-genai
cp .env.example .env   # puis renseigner les vraies valeurs
\`\`\`

## Utilisation

\`\`\`bash
source venv/bin/activate
python agent.py
\`\`\`

## Contexte

Projet réalisé dans le cadre du master Services et Sécurité des Réseaux (ISITCom),
sur une architecture de lab à 2 sites reliés par un tunnel VPN IPsec entre deux FortiGate,
avec un SIEM Wazuh centralisant les logs et pilotant la réponse automatisée aux incidents.
