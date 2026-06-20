"""
apps/telemetry/models.py
=========================
Telemetry snapshot models — on-demand system state collected from agents.

Flow:
  1. Analyst requests telemetry via POST /api/v1/telemetry/requests/
     OR a playbook step issues a collect_telemetry command
  2. Backend sends COLLECT_TELEMETRY command to agent via WebSocket
  3. Agent collects the requested data and sends back telemetry_data message
  4. AgentWebSocketConsumer calls telemetry/services.save_telemetry_snapshot()
  5. Snapshot stored in DB with TTL — auto-expires after TELEMETRY_SNAPSHOT_TTL_SECONDS

Models:
  TelemetryRequest  → tracks a request for telemetry (pending → fulfilled)
  TelemetrySnapshot → the actual data returned by the agent
"""

import uuid
from django.db import models
from django.utils import timezone

from apps.common.constants import TelemetryType
from apps.common.mixins import TimestampMixin


class TelemetryRequest(TimestampMixin):
    """
    Tracks a single on-demand telemetry request.
    Links the outgoing command to the incoming snapshot.
    """

    class RequestStatus(models.TextChoices):
        PENDING = "pending", "Pending"
        FULFILLED = "fulfilled", "Fulfilled"
        FAILED = "failed", "Failed"
        TIMED_OUT = "timed_out", "Timed Out"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    agent = models.ForeignKey(
        "agents.Agent",
        on_delete=models.CASCADE,
        related_name="telemetry_requests",
    )
    telemetry_type = models.CharField(
        max_length=30,
        choices=TelemetryType.CHOICES,
        db_index=True,
    )
    status = models.RequestStatus = models.CharField(
        max_length=20,
        choices=RequestStatus.choices,
        default=RequestStatus.PENDING,
        db_index=True,
    )

    # The command issued to the agent for this request
    command = models.OneToOneField(
        "response.Command",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="telemetry_request",
    )

    requested_by = models.ForeignKey(
        "accounts.User",
        null=True,
        on_delete=models.SET_NULL,
        related_name="telemetry_requests",
    )

    # Optional linkage
    incident = models.ForeignKey(
        "incidents.Incident",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="telemetry_requests",
    )

    fulfilled_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "telemetry_request"
        ordering = ["-created_at"]

    def __str__(self):
        return f"TelemetryRequest({self.telemetry_type}, {self.agent.name}, {self.status})"


class TelemetrySnapshot(TimestampMixin):
    """
    The actual telemetry data returned by an agent.

    Data is stored as raw JSON — no schema enforcement since each
    telemetry type has a different structure:
      process_list:         [{ pid, name, cpu, memory, user, path }, ...]
      network_connections:  [{ local_ip, local_port, remote_ip, remote_port, state, pid }, ...]
      open_files:           [{ path, pid, process_name }, ...]
      logged_in_users:      [{ username, terminal, host, login_time }, ...]
      system_info:          { hostname, os, version, uptime, cpu_count, memory_total, ... }
      running_services:     [{ name, status, pid, start_type }, ...]

    TTL: snapshots expire after TELEMETRY_SNAPSHOT_TTL_SECONDS (default 24h).
    Expired snapshots should be cleaned up by a management command.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    agent = models.ForeignKey(
        "agents.Agent",
        on_delete=models.CASCADE,
        related_name="telemetry_snapshots",
    )
    request = models.OneToOneField(
        TelemetryRequest,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="snapshot",
    )
    telemetry_type = models.CharField(
        max_length=30,
        choices=TelemetryType.CHOICES,
        db_index=True,
    )

    # The raw data from the agent
    data = models.JSONField(
        default=dict,
        help_text="Raw telemetry payload from the C++ agent.",
    )

    # Record count — quickly show how many items without parsing data
    record_count = models.IntegerField(
        default=0,
        help_text="Number of items in the data (processes, connections, etc.).",
    )

    # TTL — set at creation, checked by cleanup command
    expires_at = models.DateTimeField(
        db_index=True,
        help_text="When this snapshot should be deleted.",
    )

    collected_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Timestamp reported by the agent for when data was collected.",
    )

    class Meta:
        db_table = "telemetry_snapshot"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["agent", "telemetry_type", "-created_at"]),
            models.Index(fields=["expires_at"]),
        ]

    @property
    def is_expired(self) -> bool:
        return timezone.now() > self.expires_at

    def __str__(self):
        return f"Snapshot({self.telemetry_type}, {self.agent.name}, {self.created_at})"