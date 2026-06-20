"""
apps/common/consumers.py
=========================
Base WebSocket consumer classes.
All app-level consumers inherit from these.
"""

import json
import logging
from datetime import datetime, timezone

from channels.generic.websocket import AsyncWebsocketConsumer

from apps.common.constants import WSMessageType

logger = logging.getLogger("apps.common")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class BaseConsumer(AsyncWebsocketConsumer):
    """
    Root base class for all consumers.
    Provides structured send/error helpers and logging.
    """

    group_name: str | None = None

    async def connect(self):
        """Accept connection first, then join group."""
        await self.accept()
        if self.group_name:
            await self.channel_layer.group_add(self.group_name, self.channel_name)
        logger.info(
            "%s connected (channel=%s)", self.__class__.__name__, self.channel_name
        )

    async def disconnect(self, close_code):
        if hasattr(self, "group_name") and self.group_name and hasattr(self, "channel_name"):
            await self.channel_layer.group_discard(self.group_name, self.channel_name)
        if hasattr(self, "channel_name"):
            logger.info(
                "%s disconnected (channel=%s, code=%s)",
                self.__class__.__name__,
                self.channel_name,
                close_code,
            )

    async def receive(self, text_data=None, bytes_data=None):
        if not text_data:
            return
        try:
            data = json.loads(text_data)
        except json.JSONDecodeError:
            await self.send_error("invalid_json", "Message must be valid JSON.")
            return
        await self.handle_message(data)

    async def handle_message(self, data: dict):
        pass

    async def send_json(self, msg_type: str, payload: dict):
        await self.send(
            text_data=json.dumps(
                {
                    "type": msg_type,
                    "payload": payload,
                    "timestamp": _now_iso(),
                }
            )
        )

    async def send_ack(self, ref_id: str = None, extra: dict = None):
        payload = {"status": "ok"}
        if ref_id:
            payload["ref_id"] = ref_id
        if extra:
            payload.update(extra)
        await self.send_json(WSMessageType.ACK, payload)

    async def send_error(self, code: str, message: str, details: dict = None):
        await self.send_json(
            WSMessageType.ERROR,
            {
                "code": code,
                "message": message,
                "details": details or {},
            },
        )

    async def send_to_group(self, msg_type: str, payload: dict):
        if not self.group_name:
            return
        await self.channel_layer.group_send(
            self.group_name,
            {
                "type": "group_message",
                "msg_type": msg_type,
                "payload": payload,
                "timestamp": _now_iso(),
            },
        )

    async def group_message(self, event: dict):
        await self.send(
            text_data=json.dumps(
                {
                    "type": event["msg_type"],
                    "payload": event["payload"],
                    "timestamp": event.get("timestamp", _now_iso()),
                }
            )
        )


class BaseAgentConsumer(BaseConsumer):
    """
    Base class for agent-facing WebSocket consumers.
    Accepts the connection first, then checks authentication.
    """

    async def connect(self):
        # MUST accept before accessing channel_name or calling close()
        await self.accept()

        self.agent = self.scope.get("agent")

        if not self.agent:
            logger.warning("AgentConsumer: rejected unauthenticated connection")
            await self.close(code=4001)
            return

        # Join agent-specific group
        self.group_name = f"agent_{self.agent.id}"
        await self.channel_layer.group_add(self.group_name, self.channel_name)

        logger.info(
            "AgentConsumer connected: agent=%s channel=%s",
            self.agent.id,
            self.channel_name,
        )

    async def disconnect(self, close_code):
        if hasattr(self, "group_name") and self.group_name and hasattr(self, "channel_name"):
            await self.channel_layer.group_discard(self.group_name, self.channel_name)
        if hasattr(self, "channel_name"):
            logger.info(
                "AgentConsumer disconnected: channel=%s code=%s",
                self.channel_name,
                close_code,
            )


class BaseDashboardConsumer(BaseConsumer):
    """
    Base class for analyst-facing dashboard WebSocket consumers.
    Accepts the connection first, then checks authentication.
    """

    async def connect(self):
        # MUST accept before accessing channel_name or calling close()
        await self.accept()

        self.user = self.scope.get("user")

        if not self.user or not self.user.is_authenticated:
            logger.warning("DashboardConsumer: rejected unauthenticated connection")
            await self.close(code=4001)
            return

        # All analysts share one broadcast group
        self.group_name = "dashboard"
        await self.channel_layer.group_add(self.group_name, self.channel_name)

        logger.info(
            "DashboardConsumer connected: user=%s channel=%s",
            self.user.email,
            self.channel_name,
        )

    async def disconnect(self, close_code):
        if hasattr(self, "group_name") and self.group_name and hasattr(self, "channel_name"):
            await self.channel_layer.group_discard(self.group_name, self.channel_name)
        if hasattr(self, "channel_name"):
            logger.info(
                "DashboardConsumer disconnected: channel=%s code=%s",
                self.channel_name,
                close_code,
            )