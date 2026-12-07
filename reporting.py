"""JSON report generation for SOC alert triage."""
import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_REPORT_DIR = Path("reports")


def _safe_filename(alert_id: str) -> str:
    """Create a filesystem-safe, stable filename from an alert ID."""
    digest = hashlib.sha256(str(alert_id).encode("utf-8")).hexdigest()[:16]
    return f"alert_{digest}.json"


def _extract_alert_summary(alert: dict) -> dict:
    """Keep useful alert metadata without storing the entire raw event."""
    rule = alert.get("rule", {})
    data = alert.get("data", {})

    if not isinstance(rule, dict):
        rule = {}
    if not isinstance(data, dict):
        data = {}

    return {
        "alert_id": str(alert.get("_id", ""))[:200],
        "timestamp": str(alert.get("timestamp", ""))[:80],
        "source_ip": str(data.get("srcip", ""))[:64],
        "rule": {
            "id": str(rule.get("id", ""))[:40],
            "level": rule.get("level"),
            "description": str(rule.get("description", ""))[:500],
            "groups": rule.get("groups", [])[:20]
            if isinstance(rule.get("groups", []), list) else [],
        },
    }


def build_report(
    alert: dict,
    decision: dict,
    correlation: dict | None = None,
) -> dict:
    """Build a structured SOC report from alert and triage evidence."""
    report = {
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "alert": _extract_alert_summary(alert),
        "triage": {
            "action": decision.get("action"),
            "severity": decision.get("severity"),
            "justification": str(decision.get("justification", ""))[:1000],
        },
        "correlation": correlation if isinstance(correlation, dict) else None,
    }
    return report


def save_report(
    report: dict,
    alert_id: str,
    report_dir: Path = DEFAULT_REPORT_DIR,
) -> Path:
    """Save a report atomically as UTF-8 JSON."""
    report_dir.mkdir(parents=True, exist_ok=True)
    destination = report_dir / _safe_filename(alert_id)
    temporary = destination.with_name(destination.name + ".tmp")

    try:
        temporary.write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(destination)
    except OSError:
        logger.exception("Could not save SOC report for alert %s.", alert_id)
        raise

    return destination


def generate_report(
    alert: dict,
    decision: dict,
    correlation: dict | None = None,
    report_dir: Path = DEFAULT_REPORT_DIR,
) -> Path:
    """Build and persist a SOC report."""
    alert_id = str(alert.get("_id", "unknown"))
    report = build_report(alert, decision, correlation)
    return save_report(report, alert_id, report_dir)
