"""Secure JSON report generation for SOC alert triage."""
import hashlib
import json
import logging
import os
import tempfile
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

    groups = rule.get("groups", [])
    if not isinstance(groups, list):
        groups = []

    return {
        "alert_id": str(alert.get("_id", ""))[:200],
        "timestamp": str(alert.get("timestamp", ""))[:80],
        "source_ip": str(data.get("srcip", ""))[:64],
        "rule": {
            "id": str(rule.get("id", ""))[:40],
            "level": rule.get("level"),
            "description": str(rule.get("description", ""))[:500],
            "groups": groups[:20],
        },
    }


def build_report(
    alert: dict,
    decision: dict,
    correlation: dict | None = None,
) -> dict:
    """Build a structured SOC report from alert and triage evidence."""
    return {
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


def save_report(
    report: dict,
    alert_id: str,
    report_dir: Path = DEFAULT_REPORT_DIR,
) -> Path:
    """Save a JSON report atomically with owner-only filesystem permissions."""
    report_dir.mkdir(parents=True, exist_ok=True)

    if os.name == "posix":
        os.chmod(report_dir, 0o700)

    destination = report_dir / _safe_filename(alert_id)
    temporary_path = None

    try:
        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f"{destination.name}.",
            suffix=".tmp",
            dir=report_dir,
        )
        temporary_path = Path(temporary_name)

        if os.name == "posix":
            os.fchmod(file_descriptor, 0o600)

        with os.fdopen(file_descriptor, "w", encoding="utf-8") as temporary_file:
            json.dump(report, temporary_file, ensure_ascii=False, indent=2)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        os.replace(temporary_path, destination)
    except OSError:
        logger.exception("Could not save SOC report for alert %s.", alert_id)
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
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
