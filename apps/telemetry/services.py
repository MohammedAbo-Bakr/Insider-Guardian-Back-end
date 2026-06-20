"""
apps/telemetry/services.py
===========================
Business logic for on-demand telemetry.

Key functions:
  request_telemetry()        → issue collect_telemetry command, create TelemetryRequest
  save_telemetry_snapshot()  → called by AgentWebSocketConsumer on telemetry_data message
  get_latest_snapshot()      → fetch most recent non-expired snapshot for an agent+type
  purge_expired_snapshots()  → TTL cleanup — called by management command
"""

import logging
from datetime import timedelta
from django.utils import timezone
from django.conf import settings

from apps.common.constants import TelemetryType, CommandType, AgentStatus
from apps.common.exceptions import AgentOffline, TelemetryRequestError

logger = logging.getLogger("apps.telemetry")


# ---------------------------------------------------------------------------
# Request telemetry from an agent
# ---------------------------------------------------------------------------

def request_telemetry(agent, telemetry_type: str,
                      requested_by=None, incident=None) -> "TelemetryRequest":
    """
    Issue a collect_telemetry command to an agent and create a TelemetryRequest.
    Called by the REST API view when an analyst requests telemetry.

    Raises AgentOffline if agent is not connected.
    """
    from .models import TelemetryRequest
    from apps.response.services import issue_command

    if agent.status != AgentStatus.ONLINE:
        raise AgentOffline()

    valid_types = [t[0] for t in TelemetryType.CHOICES]
    if telemetry_type not in valid_types:
        raise TelemetryRequestError(
            detail=f"Invalid telemetry_type '{telemetry_type}'. Valid: {valid_types}"
        )

    # Create request record first so we have an ID to pass as the command reference
    request = TelemetryRequest.objects.create(
        agent=agent,
        telemetry_type=telemetry_type,
        status=TelemetryRequest.RequestStatus.PENDING,
        requested_by=requested_by,
        incident=incident,
    )

    try:
        command = issue_command(
            agent=agent,
            command_type=CommandType.COLLECT_TELEMETRY,
            parameters={
                "telemetry_type": telemetry_type,
                "request_id": str(request.id),
            },
            issued_by=requested_by,
            reason=f"Telemetry request: {telemetry_type}",
            incident=incident,
        )
        request.command = command
        request.save(update_fields=["command"])

    except Exception as e:
        request.status = TelemetryRequest.RequestStatus.FAILED
        request.save(update_fields=["status"])
        logger.error("Failed to dispatch telemetry request %s: %s", request.id, e)
        raise TelemetryRequestError(detail=str(e))

    logger.info(
        "Telemetry request created: %s for agent %s by %s",
        telemetry_type, agent.name, requested_by,
    )
    return request


# ---------------------------------------------------------------------------
# Save snapshot (called by AgentWebSocketConsumer)
# ---------------------------------------------------------------------------

def save_telemetry_snapshot(agent, payload: dict) -> "TelemetrySnapshot":
    """
    Called when the C++ agent sends back a telemetry_data WebSocket message.

    Expected payload:
      request_id     → UUID string of the TelemetryRequest
      telemetry_type → string matching TelemetryType choices
      data           → the actual telemetry content (dict or list)
      collected_at   → ISO8601 timestamp from agent (optional)
    """
    from .models import TelemetryRequest, TelemetrySnapshot

    request_id = payload.get("request_id")
    telemetry_type = payload.get("telemetry_type", "")
    data = payload.get("data", {})
    collected_at_raw = payload.get("collected_at")

    # Resolve TTL
    ttl_seconds = getattr(settings, "TELEMETRY_SNAPSHOT_TTL_SECONDS", 86400)
    expires_at = timezone.now() + timedelta(seconds=ttl_seconds)

    # Parse collected_at
    collected_at = None
    if collected_at_raw:
        try:
            from django.utils.dateparse import parse_datetime
            collected_at = parse_datetime(str(collected_at_raw))
        except Exception:
            pass

    # Calculate record count
    record_count = len(data) if isinstance(data, list) else 1

    # Create the snapshot
    snapshot = TelemetrySnapshot.objects.create(
        agent=agent,
        telemetry_type=telemetry_type,
        data=data,
        record_count=record_count,
        expires_at=expires_at,
        collected_at=collected_at,
    )

    # Mark the request as fulfilled if we can find it
    if request_id:
        try:
            request = TelemetryRequest.objects.get(id=request_id, agent=agent)
            request.status = TelemetryRequest.RequestStatus.FULFILLED
            request.fulfilled_at = timezone.now()
            request.save(update_fields=["status", "fulfilled_at"])
            snapshot.request = request
            snapshot.save(update_fields=["request"])
        except TelemetryRequest.DoesNotExist:
            logger.warning(
                "telemetry_data received with unknown request_id %s", request_id
            )

    logger.info(
        "Telemetry snapshot saved: %s for agent %s (%d records)",
        telemetry_type, agent.name, record_count,
    )
    return snapshot


# ---------------------------------------------------------------------------
# Fetch latest snapshot
# ---------------------------------------------------------------------------

def get_latest_snapshot(agent, telemetry_type: str):
    """
    Returns the most recent non-expired snapshot for an agent + type.
    Returns None if none found or all expired.
    """
    from .models import TelemetrySnapshot
    return TelemetrySnapshot.objects.filter(
        agent=agent,
        telemetry_type=telemetry_type,
        expires_at__gt=timezone.now(),
    ).order_by("-created_at").first()


def get_all_latest_snapshots(agent) -> dict:
    """
    Returns the most recent non-expired snapshot for each telemetry type.
    Used by the agent detail view to show a full system picture.
    Returns: { "process_list": snapshot | None, "network_connections": snapshot | None, ... }
    """
    result = {}
    for telemetry_type, _ in TelemetryType.CHOICES:
        result[telemetry_type] = get_latest_snapshot(agent, telemetry_type)
    return result


# ---------------------------------------------------------------------------
# TTL cleanup
# ---------------------------------------------------------------------------

def purge_expired_snapshots() -> int:
    """
    Delete all snapshots past their expires_at timestamp.
    Safe to run frequently — DB-level filter.
    Call from: python manage.py purge_telemetry
    Returns count of deleted snapshots.
    """
    from .models import TelemetrySnapshot
    expired = TelemetrySnapshot.objects.filter(expires_at__lt=timezone.now())
    count, _ = expired.delete()
    if count:
        logger.info("Purged %d expired telemetry snapshots.", count)
    return count


def purge_stale_requests() -> int:
    """
    Mark PENDING telemetry requests as TIMED_OUT if their command timed out.
    """
    from .models import TelemetryRequest
    from apps.common.constants import CommandStatus

    stale = TelemetryRequest.objects.filter(
        status=TelemetryRequest.RequestStatus.PENDING,
        command__status=CommandStatus.TIMED_OUT,
    )
    count = stale.update(status=TelemetryRequest.RequestStatus.TIMED_OUT)
    if count:
        logger.info("Marked %d telemetry requests as timed_out.", count)
    return count