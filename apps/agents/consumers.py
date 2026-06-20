"""
apps/agents/consumers.py
=========================
WebSocket consumer for C++ agent connections.

URL: ws://<host>/ws/agents/<agent_id>/?api_key=<key>

Agent message flow:
  register       → update hostname/ip/os in DB (sent once on connect)
  heartbeat      → update last_seen
  alert          → save alert, broadcast to dashboard
  command_result → update command status, broadcast to dashboard
  telemetry_data → save snapshot

Backend → Agent:
  send_command   → dispatched via channel layer from response/services.py
  cancel_command → dispatched via channel layer from response/services.py
"""

import logging
from django.utils import timezone

from channels.db import database_sync_to_async
from apps.common.consumers import BaseAgentConsumer
from apps.common.constants import WSMessageType, AgentStatus

logger = logging.getLogger("apps.agents")


class AgentWebSocketConsumer(BaseAgentConsumer):

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    async def connect(self):
        await super().connect()
        if not self.agent:
            return

        await self._mark_online()

        await self.send_ack(
            ref_id=str(self.agent.id),
            extra={
                "status":      "connected",
                "agent_id":    str(self.agent.id),
                "server_time": timezone.now().isoformat(),
            },
        )

        await self._broadcast_agent_status(AgentStatus.ONLINE)
        logger.info("Agent connected: %s (%s)", self.agent.name, self.agent.id)

    async def disconnect(self, close_code):
        if self.agent:
            await self._mark_offline()
            await self._broadcast_agent_status(AgentStatus.OFFLINE)
            await self._log_event("disconnected", f"Close code: {close_code}")
            logger.info("Agent disconnected: %s (code=%s)", self.agent.name, close_code)
        await super().disconnect(close_code)

    # ------------------------------------------------------------------
    # Incoming message dispatch
    # ------------------------------------------------------------------

    async def handle_message(self, data: dict):
        """
        Dispatch by "type" field.

        Agent message formats:
          register:       { "type": "register", "agent": { "hostname": "...", "ip": "...", "os": "..." } }
          heartbeat:      { "type": "heartbeat", "value": "HB:1", "timestamp": "..." }
          alert:          { "type": "alert", "timestamp": "...", "classification": {...}, ... }
          command_result: { "type": "command_result", "payload": { "command_id": "...", ... } }
          telemetry_data: { "type": "telemetry_data", "payload": { ... } }
        """
        msg_type = data.get("type")

        if not msg_type:
            await self.send_error("missing_type", "Message must include a 'type' field.")
            return

        handlers = {
            WSMessageType.REGISTER:        self._handle_register,
            WSMessageType.HEARTBEAT:       self._handle_heartbeat,
            WSMessageType.ALERT:           self._handle_alert,
            WSMessageType.COMMAND_RESULT:  self._handle_command_result,
            WSMessageType.TELEMETRY_DATA:  self._handle_telemetry_data,
        }

        handler = handlers.get(msg_type)
        if not handler:
            await self.send_error("unknown_type", f"Unknown message type: {msg_type}")
            return

        try:
            await handler(data)
        except Exception as e:
            logger.exception(
                "Error handling message type '%s' from agent %s: %s",
                msg_type, self.agent.id, e,
            )
            await self.send_error("handler_error", "Failed to process message.")

    # ------------------------------------------------------------------
    # Register (sent once on connection — updates agent info in DB)
    # ------------------------------------------------------------------

    async def _handle_register(self, data: dict):
        """
        Agent sends this once after connecting to provide its system info.

        Format:
        {
          "type": "register",
          "agent": {
            "hostname": "<machine_name>",
            "ip": "<local_ip>",
            "os": "Windows"
          }
        }
        """
        agent_info = data.get("agent", {})
        if agent_info:
            await self._update_agent_info(agent_info)

        await self.send_ack(
            ref_id=str(self.agent.id),
            extra={"status": "registered"},
        )
        logger.info(
            "Agent registered: %s — hostname=%s ip=%s os=%s",
            self.agent.name,
            agent_info.get("hostname", ""),
            agent_info.get("ip", ""),
            agent_info.get("os", ""),
        )

    # ------------------------------------------------------------------
    # Heartbeat
    # ------------------------------------------------------------------

    async def _handle_heartbeat(self, data: dict):
        """
        Agent sends heartbeat every 30 seconds.

        Format:
        {
          "type": "heartbeat",
          "value": "HB:1",
          "timestamp": "<iso8601>"
        }

        Note: fields are at top level, not inside "payload".
        """
        await self._update_last_seen()
        await self.send_ack(extra={"server_time": timezone.now().isoformat()})

    # ------------------------------------------------------------------
    # Alert
    # ------------------------------------------------------------------

    async def _handle_alert(self, data: dict):
        """
        Agent detected a security event.
        The entire data dict is passed as the payload since the agent
        puts all fields at the top level (not nested under "payload").
        """
        from apps.alerts.services import create_alert_from_agent
        try:
            alert = await database_sync_to_async(create_alert_from_agent)(
                agent=self.agent,
                payload=data,   # pass full message — services.py maps the fields
            )
            await self.send_ack(ref_id=str(alert.id))
            logger.info(
                "Alert received from agent %s: %s [%s]",
                self.agent.name, alert.title, alert.severity,
            )
        except Exception as e:
            logger.error("Failed to save alert from agent %s: %s", self.agent.id, e)
            await self.send_error("alert_error", f"Alert rejected: {str(e)}")

    # ------------------------------------------------------------------
    # Command result
    # ------------------------------------------------------------------

    async def _handle_command_result(self, data: dict):
        """
        Agent reports the result of a command.
        Payload is inside the "payload" key.
        """
        from apps.response.services import process_command_result
        payload = data.get("payload", {})
        try:
            await database_sync_to_async(process_command_result)(
                agent=self.agent,
                payload=payload,
            )
            await self.send_ack(ref_id=payload.get("command_id"))
        except Exception as e:
            logger.error(
                "Failed to process command result from agent %s: %s",
                self.agent.id, e,
            )
            await self.send_error("command_result_error", str(e))

    # ------------------------------------------------------------------
    # Telemetry
    # ------------------------------------------------------------------

    async def _handle_telemetry_data(self, data: dict):
        from apps.telemetry.services import save_telemetry_snapshot
        payload = data.get("payload", {})
        try:
            await database_sync_to_async(save_telemetry_snapshot)(
                agent=self.agent,
                payload=payload,
            )
            await self.send_ack(ref_id=payload.get("request_id"))
        except Exception as e:
            logger.error(
                "Failed to save telemetry from agent %s: %s",
                self.agent.id, e,
            )
            await self.send_error("telemetry_error", str(e))

    # ------------------------------------------------------------------
    # Receive commands from backend via channel layer
    # ------------------------------------------------------------------

    async def send_command(self, event: dict):
        """Push a command to this agent's WebSocket."""
        await self.send_json(WSMessageType.COMMAND, event.get("command", {}))

    async def cancel_command(self, event: dict):
        """Tell agent to cancel a pending command."""
        await self.send_json(
            WSMessageType.COMMAND_CANCEL,
            {"command_id": event.get("command_id")},
        )

    # ------------------------------------------------------------------
    # DB helpers
    # ------------------------------------------------------------------

    @database_sync_to_async
    def _mark_online(self):
        from .models import Agent, AgentEvent
        now = timezone.now()
        Agent.objects.filter(pk=self.agent.pk).update(
            status=AgentStatus.ONLINE,
            connected_at=now,
            last_seen=now,
        )
        AgentEvent.objects.create(
            agent=self.agent,
            event_type=AgentEvent.EventType.CONNECTED,
            ip_address=self._get_peer_ip(),
        )

    @database_sync_to_async
    def _mark_offline(self):
        from .models import Agent
        Agent.objects.filter(pk=self.agent.pk).update(status=AgentStatus.OFFLINE)

    @database_sync_to_async
    def _update_last_seen(self):
        from .models import Agent
        Agent.objects.filter(pk=self.agent.pk).update(last_seen=timezone.now())

    @database_sync_to_async
    def _update_agent_info(self, agent_info: dict):
        """Update hostname, ip_address, os_type from the register message."""
        from .models import Agent
        update_fields = {}
        if agent_info.get("hostname"):
            update_fields["hostname"] = agent_info["hostname"]
        if agent_info.get("ip"):
            update_fields["ip_address"] = agent_info["ip"]
        if agent_info.get("os"):
            update_fields["os_type"] = agent_info["os"]
        if update_fields:
            update_fields["updated_at"] = timezone.now()
            Agent.objects.filter(pk=self.agent.pk).update(**update_fields)

    @database_sync_to_async
    def _log_event(self, event_type: str, detail: str = ""):
        from .models import AgentEvent
        AgentEvent.objects.create(
            agent=self.agent,
            event_type=event_type,
            detail=detail,
        )

    async def _broadcast_agent_status(self, status: str):
        await self.channel_layer.group_send(
            "dashboard",
            {
                "type":     "group_message",
                "msg_type": WSMessageType.DASHBOARD_AGENT_STATUS,
                "payload": {
                    "agent_id":   str(self.agent.id),
                    "agent_name": self.agent.name,
                    "status":     status,
                    "hostname":   self.agent.hostname,
                    "ip_address": str(self.agent.ip_address or ""),
                },
                "timestamp": timezone.now().isoformat(),
            },
        )

    def _get_peer_ip(self) -> str:
        client = self.scope.get("client")
        if client:
            return client[0]
        return ""