"""
InsiderGuardian – Central WebSocket URL Routing
=================================================
Aggregates WebSocket routes from all apps.

Pattern convention:
  /ws/agents/<uuid:agent_id>/   → AgentWebSocketConsumer  (C++ agent connection)
  /ws/dashboard/                → DashboardConsumer        (React frontend)
"""

from django.urls import re_path

from apps.agents.consumers import AgentWebSocketConsumer
from apps.dashboard.consumers import DashboardConsumer

websocket_urlpatterns = [
    # C++ agent connects here to send alerts/heartbeats and receive commands
    re_path(
        r"^ws/agents/(?P<agent_id>[0-9a-f-]{36})/$",
        AgentWebSocketConsumer.as_asgi(),
    ),

    # React frontend connects here to receive real-time updates
    re_path(
        r"^ws/dashboard/$",
        DashboardConsumer.as_asgi(),
    ),
]