"""
apps/audit/middleware.py
=========================
AuditMiddleware — referenced in settings.py MIDDLEWARE list.

Automatically logs every mutating HTTP request (POST, PUT, PATCH, DELETE)
after the response is returned. Read-only requests (GET, HEAD, OPTIONS)
are skipped to avoid log noise.

Paths excluded from logging:
  - /admin/        (Django admin has its own logging)
  - /api/v1/auth/token/refresh/  (too frequent, low value)
  - /api/v1/auth/login/          (login success/failure logged separately)

The middleware logs AFTER the response so it can capture the HTTP status code.
"""

import logging

logger = logging.getLogger("apps.audit")

# HTTP methods that represent state mutations
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Paths to skip entirely
EXCLUDED_PATHS = {
    "/api/v1/auth/token/refresh/",
    "/api/v1/auth/login/",
    "/admin/",
}


class AuditMiddleware:
    """
    WSGI middleware that writes an AuditLog entry for every mutating request.
    Skipped for excluded paths and non-mutating methods.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Process the request normally
        response = self.get_response(request)

        # Log after response so we have the status code
        try:
            self._maybe_log(request, response)
        except Exception as e:
            logger.error("AuditMiddleware error: %s", e)

        return response

    def _maybe_log(self, request, response):
        """Decide whether to log this request and write the entry."""

        # Only log mutating methods
        if request.method not in MUTATING_METHODS:
            return

        # Skip excluded paths
        path = request.path
        for excluded in EXCLUDED_PATHS:
            if path.startswith(excluded):
                return

        # Skip unauthenticated requests (login failures logged elsewhere)
        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return

        # Skip 4xx client errors on auth endpoints — noise
        if response.status_code in (401, 403):
            return

        from apps.audit.utils import log_action
        from apps.audit.models import AuditLog
        from apps.common.utils import get_client_ip

        log_action(
            user=user,
            action=AuditLog.ActionType.HTTP_REQUEST,
            http_method=request.method,
            http_path=path,
            http_status_code=response.status_code,
            ip_address=get_client_ip(request),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            description=f"{request.method} {path} → {response.status_code}",
        )