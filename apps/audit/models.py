"""
apps/audit/models.py
=====================
Audit log — immutable record of every analyst action in the system.

Design decisions:
  - Append-only: AuditLog rows are NEVER updated or deleted
  - No FK to User — stores email/id as strings so log survives user deletion
  - extra JSONField — flexible storage for action-specific context
    (e.g. which alert was reviewed, which command was issued)
  - Two sources of audit entries:
      1. AuditMiddleware — logs every mutating HTTP request automatically
      2. AuditableMixin / log_action() — called explicitly for important actions
"""

import uuid
from django.db import models
from apps.common.mixins import TimestampMixin


class AuditLog(TimestampMixin):

    class ActionType(models.TextChoices):
        # Auth
        LOGIN = "login", "Login"
        LOGOUT = "logout", "Logout"
        LOGIN_FAILED = "login_failed", "Login Failed"
        PASSWORD_CHANGED = "password_changed", "Password Changed"

        # Users
        USER_CREATED = "user_created", "User Created"
        USER_UPDATED = "user_updated", "User Updated"
        USER_DEACTIVATED = "user_deactivated", "User Deactivated"

        # Agents
        AGENT_REGISTERED = "agent_registered", "Agent Registered"
        AGENT_UPDATED = "agent_updated", "Agent Updated"
        AGENT_DEACTIVATED = "agent_deactivated", "Agent Deactivated"
        AGENT_KEY_ROTATED = "agent_key_rotated", "Agent Key Rotated"

        # Alerts
        ALERT_REVIEWED = "alert_reviewed", "Alert Reviewed"
        ALERT_STATUS_CHANGED = "alert_status_changed", "Alert Status Changed"

        # Incidents
        INCIDENT_CREATED = "incident_created", "Incident Created"
        INCIDENT_UPDATED = "incident_updated", "Incident Updated"
        INCIDENT_STATUS_CHANGED = "incident_status_changed", "Incident Status Changed"
        INCIDENT_ASSIGNED = "incident_assigned", "Incident Assigned"

        # Response
        COMMAND_ISSUED = "command_issued", "Command Issued"
        COMMAND_CANCELLED = "command_cancelled", "Command Cancelled"

        # Playbooks
        PLAYBOOK_CREATED = "playbook_created", "Playbook Created"
        PLAYBOOK_UPDATED = "playbook_updated", "Playbook Updated"
        PLAYBOOK_DELETED = "playbook_deleted", "Playbook Deleted"
        PLAYBOOK_TRIGGERED = "playbook_triggered", "Playbook Triggered"

        # Telemetry
        TELEMETRY_REQUESTED = "telemetry_requested", "Telemetry Requested"

        # Generic CRUD (used by AuditableMixin)
        CREATE = "create", "Create"
        UPDATE = "update", "Update"
        DELETE = "delete", "Delete"

        # HTTP catch-all (used by AuditMiddleware)
        HTTP_REQUEST = "http_request", "HTTP Request"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # ------------------------------------------------------------------
    # Who
    # ------------------------------------------------------------------
    # Stored as strings — log is valid even after user is deleted
    user_id = models.CharField(
        max_length=36,
        blank=True,
        db_index=True,
        help_text="UUID of the user who performed the action.",
    )
    user_email = models.EmailField(
        blank=True,
        db_index=True,
        help_text="Email at the time of the action.",
    )
    user_role = models.CharField(max_length=20, blank=True)

    # ------------------------------------------------------------------
    # What
    # ------------------------------------------------------------------
    action = models.CharField(
        max_length=50,
        choices=ActionType.choices,
        db_index=True,
    )
    model_name = models.CharField(
        max_length=100,
        blank=True,
        help_text="Django model name, e.g. 'Alert', 'Incident'",
    )
    object_id = models.CharField(
        max_length=36,
        blank=True,
        help_text="PK of the affected object.",
    )
    description = models.TextField(
        blank=True,
        help_text="Human-readable summary of the action.",
    )
    extra = models.JSONField(
        default=dict,
        blank=True,
        help_text="Action-specific context (e.g. old/new status, command type).",
    )

    # ------------------------------------------------------------------
    # Where / How
    # ------------------------------------------------------------------
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)

    # HTTP-specific (populated by AuditMiddleware)
    http_method = models.CharField(max_length=10, blank=True)
    http_path = models.CharField(max_length=500, blank=True)
    http_status_code = models.IntegerField(null=True, blank=True)

    class Meta:
        db_table = "audit_log"
        verbose_name = "Audit Log"
        verbose_name_plural = "Audit Logs"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user_id", "-created_at"]),
            models.Index(fields=["action", "-created_at"]),
            models.Index(fields=["model_name", "object_id"]),
        ]

    def __str__(self):
        return f"[{self.action}] {self.user_email} @ {self.created_at}"