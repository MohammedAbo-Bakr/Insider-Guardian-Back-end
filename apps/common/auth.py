"""
apps/common/auth.py
====================
WebSocket Authentication Middleware.

Handles two completely different connection types on the same WebSocket server:

1. C++ AGENT connections
   - Authenticate via X-Agent-Api-Key header (passed as query param in WS URL)
   - URL: ws://host/ws/agents/<agent_id>/?api_key=<key>
   - Sets scope["agent"] to the Agent model instance

2. ANALYST (React frontend) connections
   - Authenticate via JWT token (passed as query param)
   - URL: ws://host/ws/dashboard/?token=<jwt_access_token>
   - Falls back to Django session cookie
   - Sets scope["user"] to the User model instance

Why query params and not headers?
  Browser WebSocket API does not support custom headers.
  Query params are the standard workaround.
"""

import logging
from urllib.parse import parse_qs

from channels.db import database_sync_to_async
from channels.middleware import BaseMiddleware
from django.contrib.auth.models import AnonymousUser

logger = logging.getLogger("apps.common")


class AgentOrSessionAuthMiddleware(BaseMiddleware):
    """
    Authenticates WebSocket connections for both agents and analysts.
    Attaches the authenticated principal to scope before the consumer runs.
    """

    async def __call__(self, scope, receive, send):
        # Parse query string once
        query_params = parse_qs(scope.get("query_string", b"").decode())

        # ------------------------------------------------------------------
        # Try agent authentication first (api_key param)
        # ------------------------------------------------------------------
        api_key = self._get_param(query_params, "api_key")
        if api_key:
            agent = await self._get_agent_by_api_key(api_key)
            if agent:
                scope["agent"] = agent
                scope["user"] = AnonymousUser()  # Not an analyst
                logger.debug("WebSocket: agent %s authenticated", agent.id)
            else:
                scope["agent"] = None
                scope["user"] = AnonymousUser()
                logger.warning("WebSocket: invalid agent api_key presented")
        else:
            # ------------------------------------------------------------------
            # Try analyst JWT authentication (token param)
            # ------------------------------------------------------------------
            scope["agent"] = None
            token = self._get_param(query_params, "token")
            if token:
                user = await self._get_user_from_jwt(token)
                scope["user"] = user or AnonymousUser()
            else:
                # Fall back to Django session (for browser clients using cookies)
                scope["user"] = await self._get_user_from_session(scope)

        return await super().__call__(scope, receive, send)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _get_param(query_params: dict, key: str):
        """Safely extract first value of a query parameter."""
        values = query_params.get(key, [])
        return values[0] if values else None

    @database_sync_to_async
    def _get_agent_by_api_key(self, api_key: str):
        """Look up agent by hashed API key. Returns Agent or None."""
        try:
            from apps.agents.models import Agent
            from apps.common.utils import hash_api_key
            return Agent.objects.select_related().get(
                api_key_hash=hash_api_key(api_key), is_active=True
            )
        except Exception:
            return None

    @database_sync_to_async
    def _get_user_from_jwt(self, token: str):
        """Validate JWT access token and return User or None."""
        try:
            from rest_framework_simplejwt.tokens import AccessToken
            from django.contrib.auth import get_user_model

            User = get_user_model()
            validated = AccessToken(token)
            user_id = validated["user_id"]
            return User.objects.get(id=user_id, is_active=True)
        except Exception:
            return None

    @database_sync_to_async
    def _get_user_from_session(self, scope):
        """
        Attempt Django session-based auth for WebSocket connections.
        Works when the browser sends the session cookie.
        """
        try:
            from django.contrib.sessions.backends.db import SessionStore
            from django.contrib.auth import get_user_model
            from django.contrib.auth import SESSION_KEY, BACKEND_SESSION_KEY

            User = get_user_model()

            # Extract session cookie from headers
            headers = dict(scope.get("headers", []))
            cookie_header = headers.get(b"cookie", b"").decode()
            cookies = {}
            for part in cookie_header.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    cookies[k.strip()] = v.strip()

            session_key = cookies.get("sessionid")
            if not session_key:
                return AnonymousUser()

            session = SessionStore(session_key)
            user_id = session.get(SESSION_KEY)
            if not user_id:
                return AnonymousUser()

            return User.objects.get(id=user_id, is_active=True)
        except Exception:
            return AnonymousUser()