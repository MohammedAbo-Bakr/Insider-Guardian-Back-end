"""
apps/common/exceptions.py
==========================
Custom exception handler for Django REST Framework.
Returns consistent JSON error responses across all endpoints.

Response format:
{
    "success": false,
    "error": {
        "code": "permission_denied",
        "message": "You do not have permission to perform this action.",
        "details": {}   ← optional extra context
    }
}
"""

import logging
from rest_framework.views import exception_handler
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    NotAuthenticated,
    PermissionDenied,
    NotFound,
    ValidationError,
    Throttled,
    MethodNotAllowed,
)
from rest_framework.response import Response
from rest_framework import status

logger = logging.getLogger("apps.common")


def custom_exception_handler(exc, context):
    """
    Wraps DRF's default exception handler to enforce a consistent
    error envelope across the entire API.
    """
    # Let DRF handle the exception first (sets response.status_code etc.)
    response = exception_handler(exc, context)

    if response is None:
        # Unhandled exception (500) — log it and return a generic error
        logger.exception(
            "Unhandled exception in view %s",
            context.get("view", "unknown"),
            exc_info=exc,
        )
        return Response(
            {
                "success": False,
                "error": {
                    "code": "internal_server_error",
                    "message": "An unexpected error occurred. Please try again later.",
                    "details": {},
                },
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    # Map exception type → short error code
    error_code = _get_error_code(exc)

    # Normalise the detail field (can be string, list, or dict)
    message, details = _parse_detail(exc)

    response.data = {
        "success": False,
        "error": {
            "code": error_code,
            "message": message,
            "details": details,
        },
    }

    return response


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_error_code(exc) -> str:
    """Maps exception class to a snake_case error code string."""
    mapping = {
        NotAuthenticated: "not_authenticated",
        AuthenticationFailed: "authentication_failed",
        PermissionDenied: "permission_denied",
        NotFound: "not_found",
        ValidationError: "validation_error",
        Throttled: "throttled",
        MethodNotAllowed: "method_not_allowed",
    }
    for exc_class, code in mapping.items():
        if isinstance(exc, exc_class):
            return code

    # Fallback for any other APIException subclass
    if isinstance(exc, APIException):
        return getattr(exc, "default_code", "api_error")

    return "error"


def _parse_detail(exc):
    """
    Returns (message: str, details: dict) by normalising the exc.detail field.
    DRF detail can be:
      - a string                 → message = string,  details = {}
      - a list of strings        → message = first,   details = {"errors": list}
      - a dict of field errors   → message = generic, details = dict
    """
    detail = getattr(exc, "detail", str(exc))

    if isinstance(detail, str):
        return detail, {}

    if isinstance(detail, list):
        messages = [str(d) for d in detail]
        return messages[0] if messages else "An error occurred.", {"errors": messages}

    if isinstance(detail, dict):
        # ValidationError with field-level errors
        flat = {field: [str(e) for e in errors] for field, errors in detail.items()}
        # Build a readable top-level message from the first field error
        first_field = next(iter(flat), None)
        if first_field and flat[first_field]:
            message = f"{first_field}: {flat[first_field][0]}"
        else:
            message = "Validation failed."
        return message, flat

    return str(detail), {}


# ---------------------------------------------------------------------------
# Custom Exception Classes
# ---------------------------------------------------------------------------

class AgentNotFound(NotFound):
    default_detail = "Agent not found or is not registered."
    default_code = "agent_not_found"


class AgentOffline(APIException):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    default_detail = "Agent is currently offline. Command cannot be dispatched."
    default_code = "agent_offline"


class AgentQueueFull(APIException):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    default_detail = "Agent command queue is full. Try again later."
    default_code = "agent_queue_full"


class AlertValidationError(ValidationError):
    default_detail = "Alert payload failed validation."
    default_code = "alert_validation_error"


class IncidentNotFound(NotFound):
    default_detail = "Incident not found."
    default_code = "incident_not_found"


class PlaybookExecutionError(APIException):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    default_detail = "Playbook execution encountered an error."
    default_code = "playbook_execution_error"


class TelemetryRequestError(APIException):
    status_code = status.HTTP_502_BAD_GATEWAY
    default_detail = "Failed to request telemetry from agent."
    default_code = "telemetry_request_error"


class InsufficientPermissions(PermissionDenied):
    default_detail = "Your role does not permit this action."
    default_code = "insufficient_permissions"