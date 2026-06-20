"""
apps/alerts/models.py
======================
Alert model — the core data unit of the SOC platform.

Every security event detected by a C++ agent becomes an Alert.
Alerts are then grouped into Incidents by the incidents app.

Design decisions:
  - UUID primary key — safe to expose in WebSocket/REST
  - agent FK with PROTECT — cannot delete an agent that has alerts
  - mitre_technique_id is a CharField (not FK) — agents send the ID string,
    we enrich lazily via apps.mitre.utils rather than blocking the save
  - raw_data JSONField — stores the full original payload from the agent
    so nothing is ever lost even if our schema doesn't capture a field
  - dedup_hash — SHA-256 of (agent_id + alert_type + process_name + title)
    used to detect duplicate alerts from the same agent within a time window
  - incident FK is nullable — alert starts unassigned, incidents app links it
"""

import uuid
from django.db import models

from apps.common.constants import AlertSeverity, AlertStatus, AlertType
from apps.common.mixins import TimestampMixin


class Alert(TimestampMixin):

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # ------------------------------------------------------------------
    # Source
    # ------------------------------------------------------------------
    agent = models.ForeignKey(
        "agents.Agent",
        on_delete=models.PROTECT,
        related_name="alerts",
        help_text="Agent that generated this alert.",
    )

    # ------------------------------------------------------------------
    # Classification
    # ------------------------------------------------------------------
    alert_type = models.CharField(
        max_length=50,
        choices=AlertType.CHOICES,
        db_index=True,
    )
    severity = models.CharField(
        max_length=10,
        choices=AlertSeverity.CHOICES,
        default=AlertSeverity.MEDIUM,
        db_index=True,
    )
    status = models.CharField(
        max_length=20,
        choices=AlertStatus.CHOICES,
        default=AlertStatus.NEW,
        db_index=True,
    )

    # ------------------------------------------------------------------
    # Content
    # ------------------------------------------------------------------
    title = models.CharField(max_length=500)
    description = models.TextField(blank=True)

    # Process context
    process_name = models.CharField(max_length=255, blank=True)
    process_id = models.IntegerField(null=True, blank=True)
    process_path = models.TextField(blank=True)
    parent_process_name = models.CharField(max_length=255, blank=True)
    parent_process_id = models.IntegerField(null=True, blank=True)
    command_line = models.TextField(blank=True)
    user_account = models.CharField(max_length=255, blank=True)

    # File context
    file_path = models.TextField(blank=True)
    file_hash = models.CharField(max_length=64, blank=True)

    # Network context
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    source_port = models.IntegerField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_port = models.IntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=10, blank=True)

    # ------------------------------------------------------------------
    # MITRE ATT&CK enrichment
    # ------------------------------------------------------------------
    mitre_technique_id = models.CharField(
        max_length=15,
        blank=True,
        db_index=True,
        help_text="e.g. T1059.001 — stored as string, enriched via mitre app",
    )
    mitre_technique_name = models.CharField(max_length=200, blank=True)
    mitre_tactic_names = models.JSONField(
        default=list,
        blank=True,
        help_text="List of tactic names from MITRE enrichment",
    )

    # ------------------------------------------------------------------
    # Raw payload
    # ------------------------------------------------------------------
    raw_data = models.JSONField(
        default=dict,
        blank=True,
        help_text="Full original payload from the C++ agent — never modified.",
    )

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------
    dedup_hash = models.CharField(
        max_length=64,
        blank=True,
        db_index=True,
        help_text="SHA-256 hash for deduplication within a time window.",
    )
    is_duplicate = models.BooleanField(
        default=False,
        help_text="True if this alert was suppressed as a duplicate.",
    )
    duplicate_of = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="duplicates",
        help_text="Points to the original alert if this is a duplicate.",
    )

    # ------------------------------------------------------------------
    # Incident linkage
    # ------------------------------------------------------------------
    incident = models.ForeignKey(
        "incidents.Incident",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="alerts",
        help_text="Incident this alert has been grouped into.",
    )

    # ------------------------------------------------------------------
    # Review tracking
    # ------------------------------------------------------------------
    reviewed_by = models.ForeignKey(
        "accounts.User",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="reviewed_alerts",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    analyst_notes = models.TextField(blank=True)

    # Timestamp of when the agent detected the event (may differ from created_at)
    detected_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When the agent detected the event. Falls back to created_at.",
    )

    class Meta:
        db_table = "alert"
        verbose_name = "Alert"
        verbose_name_plural = "Alerts"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["status", "severity"]),
            models.Index(fields=["agent", "created_at"]),
            models.Index(fields=["mitre_technique_id"]),
            models.Index(fields=["dedup_hash"]),
        ]

    @property
    def is_reviewed(self) -> bool:
        return self.reviewed_by is not None

    @property
    def is_linked_to_incident(self) -> bool:
        return self.incident is not None

    def __str__(self):
        return f"[{self.severity.upper()}] {self.title} — {self.agent.name}"