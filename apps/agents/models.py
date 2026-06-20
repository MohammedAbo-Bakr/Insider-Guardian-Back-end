"""
apps/agents/models.py
======================
Agent registry — every C++ agent that connects must be registered here first.

Models:
  Agent         → registered endpoint (machine running the C++ agent)
  AgentTag      → optional labels for grouping agents (e.g. "servers", "hr-dept")

Design decisions:
  - api_key stored as SHA-256 hash — raw key shown once at registration, never again
  - status updated by the WebSocket consumer on connect/disconnect/heartbeat
  - last_seen updated on every heartbeat — used to detect offline agents
  - hostname / ip / os fields updated by the agent on first connect (handshake)
  - UUID primary key — safe to expose in WebSocket URLs
"""

import uuid
from django.db import models

from apps.common.constants import AgentStatus
from apps.common.mixins import TimestampMixin


class AgentTag(TimestampMixin):
    """
    Simple label for grouping agents.
    Example: "domain-controllers", "workstations", "critical-servers"
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    color = models.CharField(
        max_length=7,
        default="#6366f1",
        help_text="Hex color for React UI badge, e.g. #6366f1",
    )

    class Meta:
        db_table = "agent_tag"
        ordering = ["name"]

    def __str__(self):
        return self.name


class Agent(TimestampMixin):
    """
    Represents a registered C++ agent installed on an endpoint.

    Lifecycle:
      1. Admin registers agent via POST /api/v1/agents/
         → backend generates api_key (shown once), stores hash
      2. C++ agent connects via WebSocket using the api_key
         → AgentWebSocketConsumer authenticates, updates status/hostname/ip
      3. Agent sends heartbeats every AGENT_HEARTBEAT_INTERVAL seconds
         → last_seen updated, status stays "online"
      4. If no heartbeat within AGENT_OFFLINE_THRESHOLD, mark "offline"
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------
    name = models.CharField(
        max_length=200,
        help_text="Human-readable label, e.g. 'DC-01' or 'HR-Workstation-12'",
    )
    description = models.TextField(blank=True)

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------
    api_key_hash = models.CharField(
        max_length=64,
        unique=True,
        db_index=True,
        help_text="SHA-256 hash of the agent API key. Raw key shown once at registration.",
    )

    # ------------------------------------------------------------------
    # Endpoint info (filled in by agent on WebSocket handshake)
    # ------------------------------------------------------------------
    hostname = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    os_type = models.CharField(
        max_length=50,
        blank=True,
        help_text="e.g. Windows, Linux, macOS",
    )
    os_version = models.CharField(max_length=100, blank=True)
    agent_version = models.CharField(
        max_length=50,
        blank=True,
        help_text="Version string of the C++ agent binary",
    )
    architecture = models.CharField(
        max_length=20,
        blank=True,
        help_text="e.g. x86_64, arm64",
    )

    # ------------------------------------------------------------------
    # Status & heartbeat
    # ------------------------------------------------------------------
    status = models.CharField(
        max_length=20,
        choices=AgentStatus.CHOICES,
        default=AgentStatus.OFFLINE,
        db_index=True,
    )
    last_seen = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Timestamp of last heartbeat received.",
    )
    connected_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When the current WebSocket session started.",
    )

    # ------------------------------------------------------------------
    # Management
    # ------------------------------------------------------------------
    is_active = models.BooleanField(
        default=True,
        help_text="Inactive agents cannot connect.",
    )
    tags = models.ManyToManyField(
        AgentTag,
        related_name="agents",
        blank=True,
    )
    registered_by = models.ForeignKey(
        "accounts.User",
        null=True,
        on_delete=models.SET_NULL,
        related_name="registered_agents",
        help_text="Analyst who registered this agent.",
    )

    class Meta:
        db_table = "agent"
        verbose_name = "Agent"
        verbose_name_plural = "Agents"
        ordering = ["name"]

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def is_online(self) -> bool:
        return self.status == AgentStatus.ONLINE

    @property
    def tag_names(self) -> list:
        return list(self.tags.values_list("name", flat=True))

    def __str__(self):
        return f"{self.name} [{self.status}] ({self.hostname or self.ip_address or 'unknown'})"


class AgentEvent(TimestampMixin):
    """
    Lightweight log of significant agent lifecycle events.
    NOT the full audit log — just connection/disconnection/status changes.

    Kept separate from alerts to avoid polluting the alert stream
    with infrastructure noise.
    """

    class EventType(models.TextChoices):
        CONNECTED = "connected", "Connected"
        DISCONNECTED = "disconnected", "Disconnected"
        HEARTBEAT_MISSED = "heartbeat_missed", "Heartbeat Missed"
        MARKED_OFFLINE = "marked_offline", "Marked Offline"
        API_KEY_ROTATED = "api_key_rotated", "API Key Rotated"
        DEACTIVATED = "deactivated", "Deactivated"
        REACTIVATED = "reactivated", "Reactivated"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    agent = models.ForeignKey(
        Agent,
        on_delete=models.CASCADE,
        related_name="events",
    )
    event_type = models.CharField(max_length=30, choices=EventType.choices)
    detail = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)

    class Meta:
        db_table = "agent_event"
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.agent.name} - {self.event_type} at {self.created_at}"