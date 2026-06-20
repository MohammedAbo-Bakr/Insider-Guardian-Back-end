"""
apps/audit/utils.py
====================
Core logging utility used by all apps to write audit log entries.

Usage (from any service or view):
    from apps.audit.utils import log_action
    from apps.audit.models import AuditLog

    log_action(
        user=request.user,
        action=AuditLog.ActionType.COMMAND_ISSUED,
        model_name="Command",
        object_id=str(command.id),
        ip_address=get_client_ip(request),
        description=f"Issued {command.command_type} to {agent.name}",
        extra={"command_type": command.command_type, "agent_id": str(agent.id)},
    )
"""

import logging
from apps.common.utils import get_client_ip

logger = logging.getLogger("apps.audit")


def log_action(
    user=None,
    action: str = "http_request",
    model_name: str = "",
    object_id: str = "",
    description: str = "",
    ip_address: str = "",
    user_agent: str = "",
    http_method: str = "",
    http_path: str = "",
    http_status_code: int = None,
    extra: dict = None,
):
    """
    Write a single audit log entry.
    Never raises — audit logging must never break the main request flow.

    Called from:
      - AuditMiddleware      (every mutating HTTP request)
      - AuditableMixin       (generic create/update/delete)
      - Individual services  (important domain events)
    """
    try:
        from .models import AuditLog

        # Extract user fields safely
        user_id = ""
        user_email = ""
        user_role = ""

        if user and hasattr(user, "pk") and user.pk:
            user_id = str(user.pk)
            user_email = getattr(user, "email", "")
            user_role = getattr(user, "role", "")

        AuditLog.objects.create(
            user_id=user_id,
            user_email=user_email,
            user_role=user_role,
            action=action,
            model_name=model_name,
            object_id=object_id,
            description=description,
            ip_address=ip_address or None,
            user_agent=user_agent,
            http_method=http_method,
            http_path=http_path,
            http_status_code=http_status_code,
            extra=extra or {},
        )
    except Exception as e:
        # Log to Python logger but never raise — audit must not crash the app
        logger.error("Failed to write audit log entry: %s", e)


def log_action_from_request(request, action: str, model_name: str = "",
                             object_id: str = "", description: str = "", extra: dict = None):
    """
    Convenience wrapper that extracts user + request context automatically.
    Use this in views and services that have access to a request object.
    """
    log_action(
        user=getattr(request, "user", None),
        action=action,
        model_name=model_name,
        object_id=object_id,
        description=description,
        ip_address=get_client_ip(request),
        user_agent=request.META.get("HTTP_USER_AGENT", ""),
        http_method=request.method,
        http_path=request.path,
        extra=extra or {},
    )