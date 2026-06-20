"""
apps/common/decorators.py
==========================
Reusable decorators for views, consumers, and service functions.
"""

import logging
import functools
import time
from rest_framework.response import Response
from rest_framework import status

logger = logging.getLogger("apps.common")


# ---------------------------------------------------------------------------
# Permission decorators (for function-based views / custom checks)
# ---------------------------------------------------------------------------

def require_permission(permission: str):
    """
    Decorator for DRF view methods.
    Checks that the authenticated user has the given permission string
    (from AnalystRole.PERMISSIONS in constants.py).

    Usage:
        @require_permission("issue_commands")
        def post(self, request, *args, **kwargs):
            ...
    """
    def decorator(view_func):
        @functools.wraps(view_func)
        def wrapper(self, request, *args, **kwargs):
            user = request.user
            if not user.is_authenticated:
                return Response(
                    {"success": False, "error": {"code": "not_authenticated", "message": "Authentication required."}},
                    status=status.HTTP_401_UNAUTHORIZED,
                )
            if not _user_has_permission(user, permission):
                return Response(
                    {"success": False, "error": {"code": "permission_denied", "message": f"Permission '{permission}' required."}},
                    status=status.HTTP_403_FORBIDDEN,
                )
            return view_func(self, request, *args, **kwargs)
        return wrapper
    return decorator


def _user_has_permission(user, permission: str) -> bool:
    """Check if user's role grants the given permission."""
    from apps.common.constants import AnalystRole
    role = getattr(user, "role", None)
    if not role:
        return False
    allowed = AnalystRole.PERMISSIONS.get(role, [])
    return permission in allowed


# ---------------------------------------------------------------------------
# Timing / performance decorator
# ---------------------------------------------------------------------------

def log_execution_time(func):
    """
    Logs the execution time of any function.
    Useful on service functions that do DB queries or WS dispatches.
    """
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        start = time.monotonic()
        result = func(*args, **kwargs)
        elapsed = (time.monotonic() - start) * 1000
        logger.debug("%s completed in %.2fms", func.__qualname__, elapsed)
        return result
    return wrapper


def async_log_execution_time(func):
    """Async version of log_execution_time."""
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        start = time.monotonic()
        result = await func(*args, **kwargs)
        elapsed = (time.monotonic() - start) * 1000
        logger.debug("%s completed in %.2fms", func.__qualname__, elapsed)
        return result
    return wrapper


# ---------------------------------------------------------------------------
# Error suppression with logging (for non-critical paths)
# ---------------------------------------------------------------------------

def suppress_errors(default=None, log_level="warning"):
    """
    Catches all exceptions in a function, logs them, and returns default.
    Use ONLY on non-critical paths (e.g. broadcast notifications).
    Never use on data-mutation paths.

    Usage:
        @suppress_errors(default=False)
        def notify_dashboard(data):
            ...
    """
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except Exception as e:
                log_fn = getattr(logger, log_level, logger.warning)
                log_fn("suppress_errors: %s raised %s: %s", func.__qualname__, type(e).__name__, e)
                return default
        return wrapper
    return decorator