"""
InsiderGuardian – ASGI Configuration
======================================
Handles both:
  - HTTP requests  → Django (via WSGI adapter)
  - WebSocket connections → Django Channels consumers

WebSocket URL structure:
  ws://<host>/ws/agents/<agent_id>/    ← C++ agent ↔ backend
  ws://<host>/ws/dashboard/            ← React frontend ↔ backend
"""

import os
import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "insiderguardian.settings")
django.setup()

from channels.auth import AuthMiddlewareStack
from channels.routing import ProtocolTypeRouter, URLRouter
from channels.security.websocket import AllowedHostsOriginValidator
from django.core.asgi import get_asgi_application

from apps.common.auth import AgentOrSessionAuthMiddleware
from insiderguardian.routing import websocket_urlpatterns

application = ProtocolTypeRouter(
    {
        # Standard HTTP → Django views / DRF
        "http": get_asgi_application(),

        # WebSocket → Channels consumers
        # Two middleware layers:
        #   1. AllowedHostsOriginValidator  – blocks unknown origins
        #   2. AgentOrSessionAuthMiddleware – authenticates both agents (API key)
        #                                    and analysts (JWT / session)
        "websocket": AllowedHostsOriginValidator(
            AgentOrSessionAuthMiddleware(
                URLRouter(websocket_urlpatterns)
            )
        ),
    }
)