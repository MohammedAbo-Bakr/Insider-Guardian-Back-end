"""
apps/dashboard/services.py
===========================
Dashboard stats aggregation — pulls summary data from all apps
into a single dict for the React frontend.

Called by:
  - DashboardConsumer._push_initial_stats()   → on WebSocket connect
  - DashboardConsumer._handle_request_refresh() → on refresh request
  - DashboardView (REST)                      → for initial page load / SSR

Kept as simple synchronous DB queries — fast enough for on-demand calls.
No caching layer needed at this scale.
"""

import logging
from django.utils import timezone
from datetime import timedelta

logger = logging.getLogger("apps.dashboard")


def get_full_dashboard_stats() -> dict:
    """
    Aggregate stats from all apps into a single dict.
    React uses this for the main dashboard overview panel.

    Structure:
    {
        "agents":    { total, online, offline }
        "alerts":    { total_new, total_critical, by_status, by_severity, recent }
        "incidents": { total_open, total_in_progress, by_status, by_severity }
        "commands":  { by_status }
        "generated_at": "<ISO8601>"
    }
    """
    try:
        return {
            "agents": _agent_stats(),
            "alerts": _alert_stats(),
            "incidents": _incident_stats(),
            "commands": _command_stats(),
            "generated_at": timezone.now().isoformat(),
        }
    except Exception as e:
        logger.error("get_full_dashboard_stats failed: %s", e)
        return {"error": "Stats temporarily unavailable.", "generated_at": timezone.now().isoformat()}


# ---------------------------------------------------------------------------
# Per-app stat collectors
# ---------------------------------------------------------------------------

def _agent_stats() -> dict:
    from apps.agents.services import get_agent_stats
    return get_agent_stats()


def _alert_stats() -> dict:
    from apps.alerts.models import Alert
    from apps.common.constants import AlertStatus, AlertSeverity
    from django.db.models import Count

    # Counts by status
    by_status = {
        item["status"]: item["count"]
        for item in Alert.objects.values("status").annotate(count=Count("id"))
    }

    # Counts by severity (new alerts only)
    by_severity = {
        item["severity"]: item["count"]
        for item in Alert.objects.filter(
            status=AlertStatus.NEW
        ).values("severity").annotate(count=Count("id"))
    }

    # Last 10 new alerts for the live feed
    recent = list(
        Alert.objects.filter(
            is_duplicate=False
        ).select_related("agent").order_by("-created_at").values(
            "id", "title", "severity", "alert_type",
            "agent__name", "mitre_technique_id", "created_at",
        )[:10]
    )

    # Stringify UUIDs and datetimes for JSON serialisation
    for item in recent:
        item["id"] = str(item["id"])
        item["created_at"] = item["created_at"].isoformat()

    return {
        "total_new": by_status.get(AlertStatus.NEW, 0),
        "total_critical": by_severity.get(AlertSeverity.CRITICAL, 0),
        "by_status": by_status,
        "by_severity": by_severity,
        "recent": recent,
    }


def _incident_stats() -> dict:
    from apps.incidents.models import Incident
    from apps.common.constants import IncidentStatus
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
        "total_open": by_status.get(IncidentStatus.OPEN, 0),
        "total_in_progress": by_status.get(IncidentStatus.IN_PROGRESS, 0),
        "by_status": by_status,
        "by_severity": by_severity,
    }


def _command_stats() -> dict:
    from apps.response.services import get_command_stats
    return {"by_status": get_command_stats()}


# ---------------------------------------------------------------------------
# Time-series data (for charts)
# ---------------------------------------------------------------------------

def get_alert_timeseries(days: int = 7) -> list:
    """
    Returns daily alert counts for the last N days.
    Used by the React alert trend chart.

    Returns:
      [ { "date": "2024-01-15", "count": 42, "critical": 5 }, ... ]
    """
    from apps.alerts.models import Alert
    from apps.common.constants import AlertSeverity
    from django.db.models import Count
    from django.db.models.functions import TruncDate

    cutoff = timezone.now() - timedelta(days=days)

    rows = (
        Alert.objects.filter(created_at__gte=cutoff, is_duplicate=False)
        .annotate(date=TruncDate("created_at"))
        .values("date")
        .annotate(count=Count("id"))
        .order_by("date")
    )

    critical_rows = (
        Alert.objects.filter(
            created_at__gte=cutoff,
            is_duplicate=False,
            severity=AlertSeverity.CRITICAL,
        )
        .annotate(date=TruncDate("created_at"))
        .values("date")
        .annotate(count=Count("id"))
    )
    critical_by_date = {str(r["date"]): r["count"] for r in critical_rows}

    return [
        {
            "date": str(row["date"]),
            "count": row["count"],
            "critical": critical_by_date.get(str(row["date"]), 0),
        }
        for row in rows
    ]


def get_top_mitre_techniques(limit: int = 10) -> list:
    """
    Returns the most frequently seen MITRE technique IDs from alerts.
    Used by the React MITRE heatmap widget.

    Returns:
      [ { "technique_id": "T1059", "name": "...", "count": 38 }, ... ]
    """
    from apps.alerts.models import Alert
    from django.db.models import Count

    rows = (
        Alert.objects.exclude(mitre_technique_id="")
        .values("mitre_technique_id", "mitre_technique_name")
        .annotate(count=Count("id"))
        .order_by("-count")[:limit]
    )

    return [
        {
            "technique_id": row["mitre_technique_id"],
            "name": row["mitre_technique_name"],
            "count": row["count"],
        }
        for row in rows
    ]


def get_agent_alert_distribution() -> list:
    """
    Returns alert counts per agent (top 10 most active).
    Used by the React agent risk chart.

    Returns:
      [ { "agent_id": "...", "agent_name": "...", "count": 15 }, ... ]
    """
    from apps.alerts.models import Alert
    from django.db.models import Count

    rows = (
        Alert.objects.filter(is_duplicate=False)
        .values("agent__id", "agent__name")
        .annotate(count=Count("id"))
        .order_by("-count")[:10]
    )

    return [
        {
            "agent_id": str(row["agent__id"]),
            "agent_name": row["agent__name"],
            "count": row["count"],
        }
        for row in rows
    ]