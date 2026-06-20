"""
apps/incidents/services.py
===========================
Business logic for incident lifecycle management.

Key operations:
  create_incident()           → create a new incident, optionally linking alerts
  add_alerts_to_incident()    → link existing alerts to an incident
  remove_alert_from_incident()→ unlink an alert
  update_incident_status()    → status transitions with history tracking
  assign_incident()           → assign to analyst
  recalculate_severity()      → recompute from linked alerts
  broadcast_incident_update() → push changes to dashboard WebSocket
"""

import logging
from django.utils import timezone
from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from apps.common.constants import (
    IncidentStatus, AlertSeverity, WSMessageType
)
from apps.common.utils import calculate_max_severity
from apps.common.exceptions import IncidentNotFound

logger = logging.getLogger("apps.incidents")


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------

def create_incident(title: str, description: str = "", severity: str = None,
                    alert_ids: list = None, created_by=None) -> "Incident":
    """
    Create a new incident, optionally linking existing alerts.
    Severity is auto-calculated from alerts if not provided.
    """
    from .models import Incident, IncidentHistory
    from apps.alerts.models import Alert

    incident = Incident.objects.create(
        title=title,
        description=description,
        created_by=created_by,
        severity=severity or AlertSeverity.MEDIUM,
    )

    if alert_ids:
        alerts = Alert.objects.filter(id__in=alert_ids)
        _link_alerts(incident, alerts)

    if not severity:
        recalculate_severity(incident)
    else:
        incident.severity_overridden = True
        incident.save(update_fields=["severity_overridden"])

    IncidentHistory.objects.create(
        incident=incident,
        changed_by=created_by,
        field_name="status",
        old_value="",
        new_value=IncidentStatus.OPEN,
    )

    broadcast_incident_update(incident, "created")
    logger.info("Incident created: %s by %s", incident.incident_id, created_by)
    return incident


# ---------------------------------------------------------------------------
# Alert linking
# ---------------------------------------------------------------------------

def add_alerts_to_incident(incident, alert_ids: list, user=None):
    """
    Link a list of alert IDs to an incident.
    Recalculates severity and MITRE context after linking.
    """
    from apps.alerts.models import Alert

    alerts = Alert.objects.filter(id__in=alert_ids, incident__isnull=True)
    count = _link_alerts(incident, alerts)

    recalculate_severity(incident)
    _update_mitre_context(incident)
    _update_timeline(incident)

    broadcast_incident_update(incident, "alerts_added")
    logger.info(
        "%d alerts linked to incident %s by %s",
        count, incident.incident_id, user
    )
    return count


def remove_alert_from_incident(incident, alert_id: str, user=None):
    """Unlink a single alert from an incident."""
    from apps.alerts.models import Alert
    try:
        alert = Alert.objects.get(id=alert_id, incident=incident)
        alert.incident = None
        alert.save(update_fields=["incident", "updated_at"])
        incident.affected_agents.remove(alert.agent)

        recalculate_severity(incident)
        _update_mitre_context(incident)
        _update_timeline(incident)
        broadcast_incident_update(incident, "alert_removed")
    except Alert.DoesNotExist:
        pass


def _link_alerts(incident, alerts) -> int:
    """Internal: set incident FK on alerts and update affected_agents."""
    count = 0
    for alert in alerts:
        alert.incident = incident
        alert.save(update_fields=["incident", "updated_at"])
        incident.affected_agents.add(alert.agent)
        count += 1
    return count


# ---------------------------------------------------------------------------
# Status management
# ---------------------------------------------------------------------------

# Valid status transitions
ALLOWED_TRANSITIONS = {
    IncidentStatus.OPEN: [
        IncidentStatus.IN_PROGRESS,
        IncidentStatus.FALSE_POSITIVE,
        IncidentStatus.CLOSED,
    ],
    IncidentStatus.IN_PROGRESS: [
        IncidentStatus.PENDING_REVIEW,
        IncidentStatus.RESOLVED,
        IncidentStatus.FALSE_POSITIVE,
    ],
    IncidentStatus.PENDING_REVIEW: [
        IncidentStatus.IN_PROGRESS,
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED,
    ],
    IncidentStatus.RESOLVED: [IncidentStatus.CLOSED, IncidentStatus.IN_PROGRESS],
    IncidentStatus.FALSE_POSITIVE: [IncidentStatus.CLOSED],
    IncidentStatus.CLOSED: [],
}


def update_incident_status(incident, new_status: str, user, resolution_summary: str = ""):
    """
    Transition incident to a new status.
    Enforces allowed transition rules.
    Records change in IncidentHistory.
    """
    from .models import IncidentHistory

    allowed = ALLOWED_TRANSITIONS.get(incident.status, [])
    if new_status not in allowed:
        from rest_framework.exceptions import ValidationError
        raise ValidationError(
            f"Cannot transition from '{incident.status}' to '{new_status}'. "
            f"Allowed: {allowed}"
        )

    old_status = incident.status
    incident.status = new_status

    if new_status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
        incident.resolved_at = timezone.now()
        if resolution_summary:
            incident.resolution_summary = resolution_summary

    update_fields = ["status", "updated_at"]
    if incident.resolved_at:
        update_fields += ["resolved_at", "resolution_summary"]

    incident.save(update_fields=update_fields)

    IncidentHistory.objects.create(
        incident=incident,
        changed_by=user,
        field_name="status",
        old_value=old_status,
        new_value=new_status,
    )

    broadcast_incident_update(incident, "status_changed")
    logger.info(
        "Incident %s: %s → %s by %s",
        incident.incident_id, old_status, new_status, user
    )
    return incident


# ---------------------------------------------------------------------------
# Assignment
# ---------------------------------------------------------------------------

def assign_incident(incident, analyst, assigned_by):
    """Assign incident to an analyst."""
    from .models import IncidentHistory

    old_assignee = str(incident.assigned_to) if incident.assigned_to else "unassigned"
    incident.assigned_to = analyst

    if incident.status == IncidentStatus.OPEN:
        incident.status = IncidentStatus.IN_PROGRESS

    incident.save(update_fields=["assigned_to", "status", "updated_at"])

    IncidentHistory.objects.create(
        incident=incident,
        changed_by=assigned_by,
        field_name="assigned_to",
        old_value=old_assignee,
        new_value=analyst.email if analyst else "unassigned",
    )

    broadcast_incident_update(incident, "assigned")
    return incident


# ---------------------------------------------------------------------------
# Severity recalculation
# ---------------------------------------------------------------------------

def recalculate_severity(incident):
    """
    Recompute incident severity from the max severity of linked alerts.
    Skipped if severity was manually overridden.
    """
    if incident.severity_overridden:
        return

    severities = list(
        incident.alerts.values_list("severity", flat=True)
    )
    if not severities:
        return

    new_severity = calculate_max_severity(severities)
    if new_severity != incident.severity:
        incident.severity = new_severity
        incident.save(update_fields=["severity", "updated_at"])


# ---------------------------------------------------------------------------
# MITRE context aggregation
# ---------------------------------------------------------------------------

def _update_mitre_context(incident):
    """Aggregate unique MITRE technique IDs and tactic names from linked alerts."""
    alerts = incident.alerts.exclude(mitre_technique_id="")
    technique_ids = list(
        alerts.values_list("mitre_technique_id", flat=True).distinct()
    )
    tactic_names = []
    for alert in alerts:
        tactic_names.extend(alert.mitre_tactic_names or [])

    incident.mitre_technique_ids = technique_ids
    incident.mitre_tactic_names = list(set(tactic_names))
    incident.save(update_fields=["mitre_technique_ids", "mitre_tactic_names", "updated_at"])


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

def _update_timeline(incident):
    """Update first_seen and last_seen from linked alerts."""
    from django.db.models import Min, Max
    result = incident.alerts.aggregate(
        first=Min("detected_at"),
        last=Max("created_at"),
    )
    incident.first_seen = result["first"]
    incident.last_seen = result["last"]
    incident.save(update_fields=["first_seen", "last_seen", "updated_at"])


# ---------------------------------------------------------------------------
# Dashboard broadcast
# ---------------------------------------------------------------------------

def broadcast_incident_update(incident, event_type: str):
    """Push incident update to all connected dashboard clients."""
    try:
        channel_layer = get_channel_layer()
        async_to_sync(channel_layer.group_send)(
            "dashboard",
            {
                "type": "group_message",
                "msg_type": WSMessageType.DASHBOARD_INCIDENT_UPDATE,
                "payload": {
                    "incident_id": str(incident.id),
                    "incident_ref": incident.incident_id,
                    "title": incident.title,
                    "status": incident.status,
                    "severity": incident.severity,
                    "alert_count": incident.alert_count,
                    "assigned_to": incident.assigned_to.email if incident.assigned_to else None,
                    "event_type": event_type,
                },
                "timestamp": timezone.now().isoformat(),
            },
        )
    except Exception as e:
        logger.error("Failed to broadcast incident update: %s", e)


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

def get_incident_stats() -> dict:
    """Aggregate counts for dashboard — by status and severity."""
    from .models import Incident
    from django.db.models import Count

    by_status = {
        item["status"]: item["count"]
        for item in Incident.objects.values("status").annotate(count=Count("id"))
    }
    by_severity = {
        item["severity"]: item["count"]
        for item in Incident.objects.filter(
            status__in=[IncidentStatus.OPEN, IncidentStatus.IN_PROGRESS]
        ).values("severity").annotate(count=Count("id"))
    }

    return {
        "by_status": by_status,
        "by_severity": by_severity,
        "total_open": by_status.get(IncidentStatus.OPEN, 0),
        "total_in_progress": by_status.get(IncidentStatus.IN_PROGRESS, 0),
    }