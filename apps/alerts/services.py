"""
apps/alerts/services.py
========================
Core alert processing pipeline.

Handles the agent's actual JSON format:
{
  "type": "alert",
  "timestamp": "...",
  "agent": { "hostname": "...", "ip": "..." },
  "process": { "guid": "...", "pid": 0, "name": "...", "path": "...", "user": "..." },
  "classification": { "verdict": "malicious", "severity": "high", "score": 87 },
  "signals": { "yara": [], "suricata": [], "behavior": [], "ml": {} },
  "network": { "dest_ips": [], "domains": [], "ports": [], "connections": 0 },
  "files": { "created": [], "hashes": {} },
  "attack_chain_ref": { "root_guid": "...", "role": "child" },
  "reasons": [],
  "metadata": { "event_count": 0 }
}
"""

import hashlib
import logging
from datetime import timedelta
from django.utils import timezone
from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from apps.common.constants import (
    AlertStatus, AlertSeverity, AlertType, WSMessageType
)
from apps.common.exceptions import AlertValidationError

logger = logging.getLogger("apps.alerts")

DEDUP_WINDOW_SECONDS = 300  # 5 minutes


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def create_alert_from_agent(agent, payload: dict):
    """
    Full alert processing pipeline.
    Accepts the agent's nested JSON format and maps it to our flat model.
    """
    cleaned = validate_alert_payload(payload)
    dedup_hash = compute_dedup_hash(agent.id, cleaned)
    duplicate = check_duplicate(agent, dedup_hash)
    cleaned = enrich_with_mitre(cleaned)
    alert = save_alert(agent, cleaned, dedup_hash, duplicate)

    if not alert.is_duplicate:
        broadcast_alert_to_dashboard(alert)

    if not alert.is_duplicate:
        trigger_playbooks_for_alert(alert)

    return alert


# ---------------------------------------------------------------------------
# Step 1 — Validation + field mapping
# ---------------------------------------------------------------------------

def validate_alert_payload(payload: dict) -> dict:
    """
    Maps the agent's nested format to our flat model fields.
    Auto-generates alert_type and title since the agent does not send them.
    """

    # --- Extract nested sections ---
    classification = payload.get("classification", {})
    process        = payload.get("process", {})
    network        = payload.get("network", {})
    files          = payload.get("files", {})
    signals        = payload.get("signals", {})
    reasons        = payload.get("reasons", [])

    # --- Severity ---
    # Agent sends classification.severity directly ("high", "medium", etc.)
    # If missing, fall back to verdict mapping
    severity = classification.get("severity", "").lower()
    if severity not in [c[0] for c in AlertSeverity.CHOICES]:
        verdict = classification.get("verdict", "unknown").lower()
        severity = AlertSeverity.VERDICT_MAP.get(verdict, AlertSeverity.MEDIUM)

    # --- Alert type ---
    # Agent does not send alert_type — derive it from signals.behavior list
    alert_type = _derive_alert_type(signals.get("behavior", []))

    # --- Title ---
    # Agent does not send title — build one from verdict + process name
    verdict    = classification.get("verdict", "suspicious")
    proc_name  = process.get("name", "unknown process")
    title      = f"{verdict.capitalize()} activity detected: {proc_name}"

    # Append top reason if available
    if reasons:
        title = f"{title} — {reasons[0]}"

    title = title[:500]  # enforce model max_length

    # --- Network fields ---
    dest_ips  = network.get("dest_ips", [])
    ports     = network.get("ports", [])
    domains   = network.get("domains", [])

    # --- File fields ---
    hashes    = files.get("hashes", {})
    created   = files.get("created", [])

    # --- Validate minimum required fields exist ---
    errors = {}
    if not severity:
        errors["severity"] = "classification.severity is required."
    if not proc_name or proc_name == "unknown process":
        pass  # title will still be built, not a hard error

    if errors:
        raise AlertValidationError(errors)

    return {
        # Core
        "alert_type":           alert_type,
        "severity":             severity,
        "title":                title,
        "description":          _build_description(reasons, signals),
        "detected_at":          _safe_datetime(payload.get("timestamp")),

        # Process
        "process_name":         process.get("name", ""),
        "process_id":           _safe_int(process.get("pid")),
        "process_path":         process.get("path", ""),
        "parent_process_name":  process.get("parent_name", ""),
        "user_account":         process.get("user", ""),

        # Network
        "destination_ip":       dest_ips[0] if dest_ips else None,
        "destination_port":     _safe_int(ports[0]) if ports else None,
        "protocol":             "TCP",

        # File
        "file_path":            created[0] if created else "",
        "file_hash":            hashes.get("sha256", ""),

        # MITRE — agent does not send this, enriched later from signals
        "mitre_technique_id":   "",

        # Store everything in raw_data — nothing is ever lost
        "raw_data":             payload,
    }


# ---------------------------------------------------------------------------
# Step 2 — Deduplication hash
# ---------------------------------------------------------------------------

def compute_dedup_hash(agent_id, cleaned: dict) -> str:
    parts = [
        str(agent_id),
        cleaned.get("alert_type", ""),
        cleaned.get("title", ""),
        cleaned.get("process_name", ""),
    ]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


# ---------------------------------------------------------------------------
# Step 3 — Duplicate check
# ---------------------------------------------------------------------------

def check_duplicate(agent, dedup_hash: str):
    from .models import Alert
    cutoff = timezone.now() - timedelta(seconds=DEDUP_WINDOW_SECONDS)
    return Alert.objects.filter(
        agent=agent,
        dedup_hash=dedup_hash,
        created_at__gte=cutoff,
        is_duplicate=False,
    ).first()


# ---------------------------------------------------------------------------
# Step 4 — MITRE enrichment
# ---------------------------------------------------------------------------

def enrich_with_mitre(cleaned: dict) -> dict:
    technique_id = cleaned.get("mitre_technique_id", "")
    if not technique_id:
        return cleaned
    try:
        from apps.mitre.utils import get_technique
        technique = get_technique(technique_id)
        if technique:
            cleaned["mitre_technique_name"] = technique.name
            cleaned["mitre_tactic_names"]   = technique.tactic_names
    except Exception as e:
        logger.warning("MITRE enrichment failed for %s: %s", technique_id, e)
    return cleaned


# ---------------------------------------------------------------------------
# Step 5 — Save
# ---------------------------------------------------------------------------

def save_alert(agent, cleaned: dict, dedup_hash: str, duplicate=None):
    from .models import Alert
    alert = Alert.objects.create(
        agent=agent,
        dedup_hash=dedup_hash,
        is_duplicate=duplicate is not None,
        duplicate_of=duplicate,
        mitre_tactic_names=cleaned.pop("mitre_tactic_names", []),
        **{k: v for k, v in cleaned.items() if v is not None},
    )
    if duplicate:
        logger.debug("Duplicate alert suppressed: %s (original: %s)", alert.id, duplicate.id)
    return alert


# ---------------------------------------------------------------------------
# Step 6 — Broadcast to dashboard
# ---------------------------------------------------------------------------

def broadcast_alert_to_dashboard(alert):
    try:
        channel_layer = get_channel_layer()
        async_to_sync(channel_layer.group_send)(
            "dashboard",
            {
                "type": "group_message",
                "msg_type": WSMessageType.DASHBOARD_ALERT,
                "payload": _alert_to_ws_payload(alert),
                "timestamp": timezone.now().isoformat(),
            },
        )
    except Exception as e:
        logger.error("Failed to broadcast alert %s to dashboard: %s", alert.id, e)


# ---------------------------------------------------------------------------
# Step 7 — Trigger playbooks
# ---------------------------------------------------------------------------

def trigger_playbooks_for_alert(alert):
    try:
        from apps.playbooks.services import evaluate_playbooks_for_alert
        evaluate_playbooks_for_alert(alert)
    except Exception as e:
        logger.error("Playbook trigger failed for alert %s: %s", alert.id, e)


# ---------------------------------------------------------------------------
# Status management
# ---------------------------------------------------------------------------

def update_alert_status(alert, new_status: str, user, notes: str = ""):
    alert.status = new_status
    if notes:
        alert.analyst_notes = notes
    if new_status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE):
        alert.reviewed_by  = user
        alert.reviewed_at  = timezone.now()
    alert.save(update_fields=[
        "status", "analyst_notes", "reviewed_by", "reviewed_at", "updated_at"
    ])
    try:
        channel_layer = get_channel_layer()
        async_to_sync(channel_layer.group_send)(
            "dashboard",
            {
                "type": "group_message",
                "msg_type": WSMessageType.DASHBOARD_ALERT,
                "payload": {
                    "alert_id": str(alert.id),
                    "status": new_status,
                    "update_type": "status_change",
                },
                "timestamp": timezone.now().isoformat(),
            },
        )
    except Exception:
        pass
    return alert


def get_alert_stats() -> dict:
    from .models import Alert
    from django.db.models import Count
    by_status = {
        item["status"]: item["count"]
        for item in Alert.objects.values("status").annotate(count=Count("id"))
    }
    by_severity = {
        item["severity"]: item["count"]
        for item in Alert.objects.filter(
            status=AlertStatus.NEW
        ).values("severity").annotate(count=Count("id"))
    }
    return {
        "by_status": by_status,
        "by_severity": by_severity,
        "total_new": by_status.get(AlertStatus.NEW, 0),
        "total_critical": by_severity.get(AlertSeverity.CRITICAL, 0),
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _derive_alert_type(behaviors: list) -> str:
    """
    Derive alert_type from the agent's signals.behavior list.
    Returns the first match found, or ANOMALOUS_BEHAVIOR as fallback.
    """
    for behavior in behaviors:
        mapped = AlertType.BEHAVIOR_MAP.get(behavior)
        if mapped:
            return mapped
    return AlertType.ANOMALOUS_BEHAVIOR


def _build_description(reasons: list, signals: dict) -> str:
    """Build a human-readable description from reasons and signals."""
    parts = []
    if reasons:
        parts.append("Reasons: " + "; ".join(reasons))
    behaviors = signals.get("behavior", [])
    if behaviors:
        parts.append("Behaviors: " + ", ".join(behaviors))
    return "\n".join(parts)


def _alert_to_ws_payload(alert) -> dict:
    return {
        "id":                   str(alert.id),
        "alert_type":           alert.alert_type,
        "severity":             alert.severity,
        "status":               alert.status,
        "title":                alert.title,
        "agent_id":             str(alert.agent_id),
        "agent_name":           alert.agent.name,
        "mitre_technique_id":   alert.mitre_technique_id,
        "mitre_technique_name": alert.mitre_technique_name,
        "mitre_tactic_names":   alert.mitre_tactic_names,
        "detected_at":          alert.detected_at.isoformat() if alert.detected_at else None,
        "created_at":           alert.created_at.isoformat(),
    }


def _safe_int(value):
    try:
        return int(value) if value is not None else None
    except (ValueError, TypeError):
        return None


def _safe_ip(value):
    if not value:
        return None
    try:
        import ipaddress
        ipaddress.ip_address(str(value))
        return str(value)
    except ValueError:
        return None


def _safe_datetime(value):
    if not value:
        return None
    try:
        from django.utils.dateparse import parse_datetime
        return parse_datetime(str(value))
    except Exception:
        return None