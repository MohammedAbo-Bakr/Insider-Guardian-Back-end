"""
apps/response/services.py
==========================
Business logic for the command queue.

Command wire format sent to agent (matches agent's expected format):
{
  "id": "<command_uuid>",
  "action": "<command_type>",
  "parameters": { ... },
  "timestamp": "<ISO8601>"
}
"""

import logging
from datetime import timedelta
from django.utils import timezone
from django.conf import settings
from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from apps.common.constants import CommandStatus, CommandType, WSMessageType, AgentStatus
from apps.common.exceptions import AgentOffline, AgentQueueFull

logger = logging.getLogger("apps.response")

RESULT_STATUS_MAP = {
    "completed": CommandStatus.COMPLETED,
    "failed":    CommandStatus.FAILED,
}


# ---------------------------------------------------------------------------
# Issue a command
# ---------------------------------------------------------------------------

def issue_command(agent, command_type: str, parameters: dict,
                  issued_by, reason: str = "",
                  incident=None, alert=None) -> "Command":

    from .models import Command

    if agent.status != AgentStatus.ONLINE:
        raise AgentOffline()

    max_pending = getattr(settings, "MAX_COMMANDS_PER_AGENT", 10)
    pending_count = Command.objects.filter(
        agent=agent,
        status__in=[CommandStatus.PENDING, CommandStatus.DISPATCHED],
    ).count()
    if pending_count >= max_pending:
        raise AgentQueueFull()

    timeout_seconds = getattr(settings, "COMMAND_DEFAULT_TIMEOUT", 60)
    timeout_at = timezone.now() + timedelta(seconds=timeout_seconds)

    command = Command.objects.create(
        agent=agent,
        command_type=command_type,
        parameters=parameters,
        status=CommandStatus.PENDING,
        issued_by=issued_by,
        reason=reason,
        incident=incident,
        alert=alert,
        timeout_at=timeout_at,
    )

    dispatched = dispatch_command(command)

    if dispatched:
        command.status       = CommandStatus.DISPATCHED
        command.dispatched_at = timezone.now()
        command.save(update_fields=["status", "dispatched_at", "updated_at"])
        logger.info(
            "Command dispatched: %s → %s (issued by %s)",
            command.command_type, agent.name, issued_by,
        )
    else:
        logger.warning(
            "Command created but agent %s not connected via WS — staying PENDING",
            agent.name,
        )

    broadcast_command_update(command)
    return command


# ---------------------------------------------------------------------------
# Dispatch via WebSocket channel layer
# ---------------------------------------------------------------------------

def dispatch_command(command) -> bool:
    """
    Sends the command to the agent's WebSocket in the agent's expected format:
    {
      "id": "<uuid>",
      "action": "<command_type>",
      "parameters": { ... },
      "timestamp": "<ISO8601>"
    }
    """
    try:
        channel_layer = get_channel_layer()
        group_name    = f"agent_{command.agent_id}"

        async_to_sync(channel_layer.group_send)(
            group_name,
            {
                "type":    "send_command",
                "command": _command_to_ws_payload(command),
            },
        )
        return True
    except Exception as e:
        logger.error(
            "Failed to dispatch command %s to agent %s: %s",
            command.id, command.agent_id, e,
        )
        return False


# ---------------------------------------------------------------------------
# Process result (called by AgentWebSocketConsumer)
# ---------------------------------------------------------------------------

def process_command_result(agent, payload: dict):
    from .models import Command

    command_id = payload.get("command_id")
    if not command_id:
        logger.warning("command_result from agent %s missing command_id", agent.id)
        return

    try:
        command = Command.objects.get(id=command_id, agent=agent)
    except Command.DoesNotExist:
        logger.warning(
            "command_result for unknown command_id %s from agent %s",
            command_id, agent.id,
        )
        return

    if command.is_terminal:
        return

    raw_status = payload.get("status", "").lower()
    new_status  = RESULT_STATUS_MAP.get(raw_status, CommandStatus.FAILED)
    now         = timezone.now()

    if command.status == CommandStatus.DISPATCHED:
        command.acknowledged_at = now

    command.status        = new_status
    command.output        = str(payload.get("output", ""))
    command.error_message = str(payload.get("error_message", ""))
    command.exit_code     = _safe_int(payload.get("exit_code"))
    command.completed_at  = now

    command.save(update_fields=[
        "status", "output", "error_message", "exit_code",
        "acknowledged_at", "completed_at", "updated_at",
    ])

    logger.info("Command %s result: %s (exit_code=%s)", command.id, new_status, command.exit_code)
    broadcast_command_update(command)


# ---------------------------------------------------------------------------
# Cancel a command
# ---------------------------------------------------------------------------

def cancel_command(command, cancelled_by) -> "Command":
    if command.is_terminal:
        from rest_framework.exceptions import ValidationError
        raise ValidationError(
            f"Cannot cancel a command in terminal state '{command.status}'."
        )

    was_dispatched = command.status == CommandStatus.DISPATCHED

    command.status       = CommandStatus.CANCELLED
    command.completed_at = timezone.now()
    command.save(update_fields=["status", "completed_at", "updated_at"])

    if was_dispatched:
        try:
            channel_layer = get_channel_layer()
            async_to_sync(channel_layer.group_send)(
                f"agent_{command.agent_id}",
                {
                    "type":       "cancel_command",
                    "command_id": str(command.id),
                },
            )
        except Exception as e:
            logger.error("Failed to send cancel to agent: %s", e)

    broadcast_command_update(command)
    logger.info("Command %s cancelled by %s", command.id, cancelled_by)
    return command


# ---------------------------------------------------------------------------
# Timeout sweep
# ---------------------------------------------------------------------------

def mark_timed_out_commands() -> int:
    from .models import Command
    now   = timezone.now()
    stale = Command.objects.filter(
        status__in=[CommandStatus.PENDING, CommandStatus.DISPATCHED],
        timeout_at__lt=now,
    )
    count = 0
    for command in stale:
        command.status       = CommandStatus.TIMED_OUT
        command.completed_at = now
        command.save(update_fields=["status", "completed_at", "updated_at"])
        broadcast_command_update(command)
        logger.warning("Command timed out: %s → %s", command.id, command.agent.name)
        count += 1
    return count


# ---------------------------------------------------------------------------
# Dashboard broadcast
# ---------------------------------------------------------------------------

def broadcast_command_update(command):
    try:
        channel_layer = get_channel_layer()
        async_to_sync(channel_layer.group_send)(
            "dashboard",
            {
                "type":     "group_message",
                "msg_type": WSMessageType.DASHBOARD_COMMAND_UPDATE,
                "payload": {
                    "command_id":   str(command.id),
                    "command_type": command.command_type,
                    "status":       command.status,
                    "agent_id":     str(command.agent_id),
                    "agent_name":   command.agent.name,
                    "issued_by":    command.issued_by.email if command.issued_by else None,
                    "completed_at": command.completed_at.isoformat() if command.completed_at else None,
                },
                "timestamp": timezone.now().isoformat(),
            },
        )
    except Exception as e:
        logger.error("Failed to broadcast command update: %s", e)


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

def get_command_stats() -> dict:
    from .models import Command
    from django.db.models import Count
    return {
        item["status"]: item["count"]
        for item in Command.objects.values("status").annotate(count=Count("id"))
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _command_to_ws_payload(command) -> dict:
    """
    Wire format sent to the C++ agent.
    Matches exactly what the agent expects.
    """
    return {
        "id":         str(command.id),        # agent calls it "id"
        "action":     command.command_type,   # agent calls it "action"
        "parameters": command.parameters,
        "timestamp":  command.created_at.isoformat(),  # agent calls it "timestamp"
    }


def _safe_int(value):
    try:
        return int(value) if value is not None else None
    except (ValueError, TypeError):
        return None