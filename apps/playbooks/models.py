"""
apps/playbooks/models.py
=========================
Playbook models — automated response workflows.

A Playbook is a sequence of Steps that execute automatically
when triggered by an alert, incident, or manually by an analyst.

Models:
  Playbook       → the workflow definition (name, trigger, conditions)
  PlaybookStep   → a single action within a playbook (one command type)
  PlaybookRun    → an execution instance of a playbook
  PlaybookStepResult → the result of a single step within a run

Design decisions:
  - Steps are ordered by `order` integer — executed sequentially
  - Each step maps to a CommandType — reuses the existing command infrastructure
  - Conditions are stored as JSONField — flexible rule engine without extra tables
  - PlaybookRun tracks the full execution history for audit
  - stop_on_failure flag — some playbooks should continue even if one step fails
"""

import uuid
from django.db import models

from apps.common.constants import PlaybookTrigger, CommandType, CommandStatus
from apps.common.mixins import TimestampMixin


class Playbook(TimestampMixin):
    """
    A named, reusable automated response workflow.

    Example:
      Name: "Isolate and Investigate"
      Trigger: ON_ALERT
      Conditions: { "severity": ["critical", "high"], "alert_type": ["malware_detected"] }
      Steps:
        1. isolate_network   (no params — applies to the alert's agent)
        2. collect_telemetry { "telemetry_type": "process_list" }
        3. collect_telemetry { "telemetry_type": "network_connections" }
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    name = models.CharField(max_length=200, unique=True)
    description = models.TextField(blank=True)

    trigger = models.CharField(
        max_length=30,
        choices=PlaybookTrigger.CHOICES,
        db_index=True,
        help_text="What event auto-triggers this playbook.",
    )

    # Conditions that must match for auto-trigger (ignored for MANUAL trigger)
    # Structure: { "severity": ["critical"], "alert_type": ["malware_detected"] }
    conditions = models.JSONField(
        default=dict,
        blank=True,
        help_text=(
            "Conditions for auto-trigger. Supported keys:\n"
            "  severity: list of severity values\n"
            "  alert_type: list of alert types\n"
            "  mitre_technique_id: list of technique IDs\n"
            "Example: { \"severity\": [\"critical\", \"high\"] }"
        ),
    )

    is_active = models.BooleanField(
        default=True,
        help_text="Inactive playbooks never auto-trigger.",
    )
    stop_on_failure = models.BooleanField(
        default=True,
        help_text="If True, abort remaining steps when one step fails.",
    )

    created_by = models.ForeignKey(
        "accounts.User",
        null=True,
        on_delete=models.SET_NULL,
        related_name="created_playbooks",
    )

    class Meta:
        db_table = "playbook"
        ordering = ["name"]

    @property
    def step_count(self) -> int:
        return self.steps.count()

    def __str__(self):
        return f"{self.name} [{self.trigger}]"


class PlaybookStep(TimestampMixin):
    """
    A single action step within a playbook.
    Each step maps to a CommandType and optional parameters.

    Parameter templates support variable substitution at runtime:
      { "pid": "{{alert.process_id}}" }
      { "ip": "{{alert.source_ip}}" }
    These are resolved by the playbook runner against the triggering alert.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    playbook = models.ForeignKey(
        Playbook,
        on_delete=models.CASCADE,
        related_name="steps",
    )
    order = models.PositiveSmallIntegerField(
        help_text="Execution order within the playbook. Lower = first.",
    )
    name = models.CharField(
        max_length=200,
        help_text="Human-readable step label, e.g. 'Isolate host network'",
    )
    command_type = models.CharField(
        max_length=50,
        choices=CommandType.CHOICES,
    )
    parameters = models.JSONField(
        default=dict,
        blank=True,
        help_text=(
            "Parameters passed to the command. Supports template vars:\n"
            "  {{alert.process_id}}, {{alert.source_ip}},\n"
            "  {{alert.file_path}}, {{alert.user_account}}"
        ),
    )
    # How long to wait for this step's command result before marking failed
    timeout_seconds = models.PositiveIntegerField(default=60)

    # If True, a failure of this step does not count as a step failure
    # (useful for "best effort" cleanup steps)
    allow_failure = models.BooleanField(default=False)

    class Meta:
        db_table = "playbook_step"
        ordering = ["order"]
        unique_together = [("playbook", "order")]

    def __str__(self):
        return f"Step {self.order}: {self.name} ({self.command_type})"


class PlaybookRun(TimestampMixin):
    """
    A single execution instance of a playbook.
    Created each time a playbook is triggered (auto or manual).
    """

    class RunStatus(models.TextChoices):
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"
        ABORTED = "aborted", "Aborted"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    playbook = models.ForeignKey(
        Playbook,
        on_delete=models.PROTECT,
        related_name="runs",
    )
    status = models.CharField(
        max_length=20,
        choices=RunStatus.choices,
        default=RunStatus.RUNNING,
        db_index=True,
    )
    trigger_type = models.CharField(
        max_length=30,
        choices=PlaybookTrigger.CHOICES,
    )

    # What triggered this run
    triggered_by_alert = models.ForeignKey(
        "alerts.Alert",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="playbook_runs",
    )
    triggered_by_incident = models.ForeignKey(
        "incidents.Incident",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="playbook_runs",
    )
    triggered_by_user = models.ForeignKey(
        "accounts.User",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="triggered_playbook_runs",
    )

    # Target agent (resolved from the triggering alert or set manually)
    target_agent = models.ForeignKey(
        "agents.Agent",
        null=True,
        on_delete=models.SET_NULL,
        related_name="playbook_runs",
    )

    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    error_message = models.TextField(blank=True)

    class Meta:
        db_table = "playbook_run"
        ordering = ["-started_at"]

    @property
    def duration_seconds(self):
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

    def __str__(self):
        return f"Run of '{self.playbook.name}' [{self.status}]"


class PlaybookStepResult(TimestampMixin):
    """
    The result of executing a single step within a PlaybookRun.
    One row per step per run.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    run = models.ForeignKey(
        PlaybookRun,
        on_delete=models.CASCADE,
        related_name="step_results",
    )
    step = models.ForeignKey(
        PlaybookStep,
        on_delete=models.SET_NULL,
        null=True,
        related_name="results",
    )

    # The command that was issued for this step
    command = models.ForeignKey(
        "response.Command",
        null=True,
        on_delete=models.SET_NULL,
        related_name="playbook_step_results",
    )

    status = models.CharField(
        max_length=20,
        choices=CommandStatus.CHOICES,
        default=CommandStatus.PENDING,
    )
    output = models.TextField(blank=True)
    error_message = models.TextField(blank=True)
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "playbook_step_result"
        ordering = ["started_at"]

    def __str__(self):
        return f"StepResult: {self.step} [{self.status}]"