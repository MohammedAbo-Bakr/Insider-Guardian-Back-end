"""
apps/dashboard/consumers.py
============================
WebSocket consumer for the React frontend dashboard.

URL: ws://<host>/ws/dashboard/?token=<jwt_access_token>

This consumer does two things:
  1. Joins the "dashboard" channel group on connect
     → receives all real-time broadcasts pushed by other apps:
         - New alerts        (from alerts/services.py)
         - Incident updates  (from incidents/services.py)
         - Agent status      (from agents/consumers.py)
         - Command updates   (from response/services.py)
         - Stats refreshes   (from dashboard/services.py)

  2. Handles requests FROM the React client:
         - ping              → pong (keepalive)
         - subscribe_stats   → push current stats immediately
         - request_refresh   → force a full stats refresh broadcast

All real-time pushes to the React frontend go through this consumer.
The React app opens ONE WebSocket to /ws/dashboard/ and receives
everything through it — no need for multiple WS connections.
"""

import logging
from channels.db import database_sync_to_async
from apps.common.consumers import BaseDashboardConsumer
from apps.common.constants import WSMessageType

logger = logging.getLogger("apps.dashboard")


class DashboardConsumer(BaseDashboardConsumer):
    """
    Analyst-facing WebSocket consumer.
    Inherits auth enforcement from BaseDashboardConsumer —
    unauthenticated connections are rejected with close code 4001.
    """

    async def connect(self):
        """
        Join the shared "dashboard" group and send initial state.
        All connected analysts receive the same broadcasts.
        """
        await super().connect()
        if not self.user or not self.user.is_authenticated:
            return

        logger.info(
            "Dashboard connected: %s (channel=%s)",
            self.user.email, self.channel_name,
        )

        # Push current stats immediately on connect
        # so React doesn't need a separate REST call for the initial load
        await self._push_initial_stats()

    async def disconnect(self, close_code):
        logger.info(
            "Dashboard disconnected: %s (code=%s)",
            getattr(self, "user", "unknown"), close_code,
        )
        await super().disconnect(close_code)

    # ------------------------------------------------------------------
    # Incoming messages from React
    # ------------------------------------------------------------------

    async def handle_message(self, data: dict):
        """
        Handle messages sent FROM the React frontend TO the backend.
        React can request data or send keepalive pings.
        """
        msg_type = data.get("type")

        handlers = {
            "ping": self._handle_ping,
            "subscribe_stats": self._handle_subscribe_stats,
            "request_refresh": self._handle_request_refresh,
        }

        handler = handlers.get(msg_type)
        if handler:
            await handler(data.get("payload", {}))
        else:
            await self.send_error(
                "unknown_type",
                f"Unknown message type '{msg_type}'. "
                "Valid types: ping, subscribe_stats, request_refresh",
            )

    async def _handle_ping(self, payload: dict):
        """Keepalive — React sends ping every 30s to keep the WS alive."""
        await self.send_json("pong", {"status": "ok"})

    async def _handle_subscribe_stats(self, payload: dict):
        """React requests current dashboard stats — push them immediately."""
        await self._push_initial_stats()

    async def _handle_request_refresh(self, payload: dict):
        """
        React requests a full data refresh.
        Push stats to all connected analysts (not just the requester).
        """
        stats = await self._get_dashboard_stats()
        await self.send_to_group(WSMessageType.DASHBOARD_STATS, stats)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    async def _push_initial_stats(self):
        """Fetch current stats and push directly to this connection."""
        stats = await self._get_dashboard_stats()
        await self.send_json(WSMessageType.DASHBOARD_STATS, stats)

    @database_sync_to_async
    def _get_dashboard_stats(self) -> dict:
        """Fetch aggregated stats from all apps — sent on connect and on request."""
        from apps.dashboard.services import get_full_dashboard_stats
        return get_full_dashboard_stats()