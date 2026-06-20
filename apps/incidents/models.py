"""
apps/incidents/models.py
=========================
Incident model — a grouping of related alerts that together represent
a security incident requiring investigation.

Models:
  Incident        → the main incident record
  IncidentComment → analyst notes/comments thread on an incident
  IncidentHistory → immutable audit trail of every status/field change

Design decisions:
  - incident_id is a human-readable string (INC-20240115-A3F2) generated
    by apps.common.utils.generate_incident_id — easier to reference in
    verbal communication than a UUID
  - severity is auto-calculated from the highest severity among linked alerts
    but can be manually overridden by a senior analyst
  - assigned_to FK allows routing incidents to specific analysts
  - IncidentHistory is append-only — never updated or deleted
  - Alerts link back via Alert.incident FK (set in incidents/services.py)
"""

import uuid
from django.db import models

from apps.common.constants import IncidentStatus, AlertSeverity
from apps.common.mixins import TimestampMixin
from apps.common.utils import generate_incident_id


class Incident(TimestampMixin):

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # Human-readable ID shown in the UI and referenced verbally
    incident_id = models.CharField(
        max_length=30,
        unique=True,
        db_index=True,
        default=generate_incident_id,
        help_text="Human-readable ID, e.g. INC-20240115-A3F2",
    )

    # ------------------------------------------------------------------
    # Core fields
    # ------------------------------------------------------------------
    title = models.CharField(max_length=500)
    description = models.TextField(blank=True)

    status = models.CharField(
        max_length=20,
        choices=IncidentStatus.CHOICES,
        default=IncidentStatus.OPEN,
        db_index=True,
    )
    severity = models.CharField(
        max_length=10,
        choices=AlertSeverity.CHOICES,
        default=AlertSeverity.MEDIUM,
        db_index=True,
        help_text="Auto-calculated from linked alerts. Can be manually overridden.",
    )
    severity_overridden = models.BooleanField(
        default=False,
        help_text="True if severity was manually set rather than auto-calculated.",
    )

    # ------------------------------------------------------------------
    # Analyst assignment
    # ------------------------------------------------------------------
    assigned_to = models.ForeignKey(
        "accounts.User",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="assigned_incidents",
        help_text="Analyst currently responsible for this incident.",
    )
    created_by = models.ForeignKey(
        "accounts.User",
        null=True,
        on_delete=models.SET_NULL,
        related_name="created_incidents",
        help_text="Analyst or system that created this incident.",
    )

    # ------------------------------------------------------------------
    # MITRE context (aggregated from linked alerts)
    # ------------------------------------------------------------------
    mitre_technique_ids = models.JSONField(
        default=list,
        blank=True,
        help_text="Unique technique IDs across all linked alerts.",
    )
    mitre_tactic_names = models.JSONField(
        default=list,
        blank=True,
        help_text="Unique tactic names across all linked alerts.",
    )

    # ------------------------------------------------------------------
    # Timeline
    # ------------------------------------------------------------------
    first_seen = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Earliest alert detected_at across linked alerts.",
    )
    last_seen = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Most recent alert created_at across linked alerts.",
    )
    resolved_at = models.DateTimeField(null=True, blank=True)

    # ------------------------------------------------------------------
    # Affected scope
    # ------------------------------------------------------------------
    affected_agents = models.ManyToManyField(
        "agents.Agent",
        related_name="incidents",
        blank=True,
        help_text="All agents involved in this incident.",
    )

    # Summary written by analyst on resolution
    resolution_summary = models.TextField(blank=True)

    class Meta:
        db_table = "incident"
        verbose_name = "Incident"
        verbose_name_plural = "Incidents"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["status", "severity"]),
            models.Index(fields=["assigned_to", "status"]),
        ]

    @property
    def alert_count(self) -> int:
        return self.alerts.count()

    @property
    def is_open(self) -> bool:
        return self.status in (IncidentStatus.OPEN, IncidentStatus.IN_PROGRESS)

    def __str__(self):
        return f"{self.incident_id} — {self.title} [{self.status}]"


class IncidentComment(TimestampMixin):
    """
    Analyst comments/notes thread on an incident.
    Supports investigation collaboration.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    incident = models.ForeignKey(
        Incident,
        on_delete=models.CASCADE,
        related_name="comments",
    )
    author = models.ForeignKey(
        "accounts.User",
        on_delete=models.SET_NULL,
        null=True,
        related_name="incident_comments",
    )
    content = models.TextField()
    is_internal = models.BooleanField(
        default=False,
        help_text="Internal notes visible only to senior analysts and admins.",
    )

    class Meta:
        db_table = "incident_comment"
        ordering = ["created_at"]

    def __str__(self):
        return f"Comment by {self.author} on {self.incident.incident_id}"


class IncidentHistory(TimestampMixin):
    """
    Immutable audit trail of every significant change to an incident.
    Written by services.py — never updated or deleted.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    incident = models.ForeignKey(
        Incident,
        on_delete=models.CASCADE,
        related_name="history",
    )
    changed_by = models.ForeignKey(
        "accounts.User",
        on_delete=models.SET_NULL,
        null=True,
    )
    field_name = models.CharField(
        max_length=50,
        help_text="Which field changed, e.g. 'status', 'assigned_to', 'severity'",
    )
    old_value = models.TextField(blank=True)
    new_value = models.TextField(blank=True)

    class Meta:
        db_table = "incident_history"
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.incident.incident_id}: {self.field_name} changed"