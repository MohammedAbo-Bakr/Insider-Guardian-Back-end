"""
apps/response/models.py
========================
Command model — represents a response action dispatched to a C++ agent.

Lifecycle:
  1. Analyst creates command via POST /api/v1/response/commands/
     → status = PENDING
  2. dispatch_command() sends it to agent via WebSocket channel layer
     → status = DISPATCHED
  3. Agent receives command, sends back command_result message
     → status = ACKNOWLEDGED
  4. Agent finishes execution, sends final result
     → status = COMPLETED or FAILED
  5. If no result within COMMAND_DEFAULT_TIMEOUT seconds
     → status = TIMED_OUT (set by a periodic check)

Design decisions:
  - UUID primary key exposed in WebSocket messages so agent can reference it
  - parameters JSONField — flexible payload per command type
    (e.g. kill_process needs pid, block_ip needs ip + port)
  - output TextField — agent's stdout/stderr or structured result
  - issued_by FK tracks which analyst issued the command (full accountability)
  - incident/alert FKs are optional — command can be standalone or linked
    to the incident/alert that triggered it
"""

import uuid
from django.db import models

from apps.common.constants import CommandType, CommandStatus
from apps.common.mixins import TimestampMixin


class Command(TimestampMixin):

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # ------------------------------------------------------------------
    # Target
    # ------------------------------------------------------------------
    agent = models.ForeignKey(
        "agents.Agent",
        on_delete=models.PROTECT,
        related_name="commands",
        help_text="Agent this command is dispatched to.",
    )

    # ------------------------------------------------------------------
    # Command definition
    # ------------------------------------------------------------------
    command_type = models.CharField(
        max_length=50,
        choices=CommandType.CHOICES,
    )
    parameters = models.JSONField(
        default=dict,
        blank=True,
        help_text=(
            "Command-specific parameters. Examples:\n"
            "  kill_process:    { 'pid': 1234 }\n"
            "  block_ip:        { 'ip': '1.2.3.4', 'port': 443 }\n"
            "  quarantine_file: { 'file_path': 'C:/malware.exe' }\n"
            "  collect_telemetry: { 'telemetry_type': 'process_list' }"
        ),
    )

    # ------------------------------------------------------------------
    # Status tracking
    # ------------------------------------------------------------------
    status = models.CharField(
        max_length=20,
        choices=CommandStatus.CHOICES,
        default=CommandStatus.PENDING,
        db_index=True,
    )
    dispatched_at = models.DateTimeField(null=True, blank=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    # Timeout — set at creation, checked periodically
    timeout_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="If no result by this time, mark as timed_out.",
    )

    # ------------------------------------------------------------------
    # Result
    # ------------------------------------------------------------------
    output = models.TextField(
        blank=True,
        help_text="Agent's output or result from command execution.",
    )
    error_message = models.TextField(
        blank=True,
        help_text="Error detail if command failed.",
    )
    exit_code = models.IntegerField(
        null=True,
        blank=True,
        help_text="Process exit code returned by the agent, if applicable.",
    )

    # ------------------------------------------------------------------
    # Context — who issued it and why
    # ------------------------------------------------------------------
    issued_by = models.ForeignKey(
        "accounts.User",
        null=True,
        on_delete=models.SET_NULL,
        related_name="issued_commands",
        help_text="Analyst who issued this command.",
    )
    reason = models.TextField(
        blank=True,
        help_text="Analyst's stated reason for issuing this command.",
    )

    # Optional linkage to the incident/alert that triggered the command
    incident = models.ForeignKey(
        "incidents.Incident",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="commands",
    )
    alert = models.ForeignKey(
        "alerts.Alert",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="commands",
    )

    class Meta:
        db_table = "response_command"
        verbose_name = "Command"
        verbose_name_plural = "Commands"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["agent", "status"]),
            models.Index(fields=["status", "timeout_at"]),
        ]

    @property
    def is_terminal(self) -> bool:
        """True if command has reached a final state."""
        return self.status in (
            CommandStatus.COMPLETED,
            CommandStatus.FAILED,
            CommandStatus.TIMED_OUT,
            CommandStatus.CANCELLED,
        )

    @property
    def duration_seconds(self):
        """Time from dispatch to completion, in seconds."""
        if self.dispatched_at and self.completed_at:
            return (self.completed_at - self.dispatched_at).total_seconds()
        return None

    def __str__(self):
        return f"{self.command_type} → {self.agent.name} [{self.status}]"