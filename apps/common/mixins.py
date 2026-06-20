"""
apps/common/mixins.py
======================
Reusable mixins for DRF views and serializers.

ResponseMixin  → wraps all API responses in a consistent success envelope
AuditableMixin → triggers audit log creation on mutating actions
TimestampMixin → adds created_at / updated_at to any model
"""

import logging
from rest_framework.response import Response
from rest_framework import status

logger = logging.getLogger("apps.common")


# ---------------------------------------------------------------------------
# API Response Envelope
# ---------------------------------------------------------------------------

class ResponseMixin:
    """
    Mixin for DRF APIView / ViewSet subclasses.
    Wraps responses in:
    {
        "success": true,
        "data": { ... },
        "meta": { "count": N }   ← optional, for list responses
    }
    """

    def success_response(self, data=None, message: str = None, status_code=status.HTTP_200_OK, meta: dict = None):
        body = {"success": True}
        if message:
            body["message"] = message
        body["data"] = data if data is not None else {}
        if meta:
            body["meta"] = meta
        return Response(body, status=status_code)

    def created_response(self, data=None, message: str = "Created successfully."):
        return self.success_response(data=data, message=message, status_code=status.HTTP_201_CREATED)

    def no_content_response(self):
        return Response(status=status.HTTP_204_NO_CONTENT)

    def list_response(self, data, count: int = None, extra_meta: dict = None):
        meta = {"count": count if count is not None else len(data)}
        if extra_meta:
            meta.update(extra_meta)
        return self.success_response(data=data, meta=meta)


# ---------------------------------------------------------------------------
# Audit Logging Trigger
# ---------------------------------------------------------------------------

class AuditableMixin:
    """
    Mixin that triggers an audit log entry on create / update / delete actions.
    Works with DRF generic views (CreateAPIView, UpdateAPIView, DestroyAPIView).

    The actual log writing is handled by apps.audit.utils.async_log_writer
    so we don't block the request.
    """

    def perform_create(self, serializer):
        instance = serializer.save()
        self._log_action("create", instance)
        return instance

    def perform_update(self, serializer):
        instance = serializer.save()
        self._log_action("update", instance)
        return instance

    def perform_destroy(self, instance):
        self._log_action("delete", instance)
        instance.delete()

    def _log_action(self, action: str, instance):
        try:
            from apps.audit.utils import log_action
            request = self.request
            log_action(
                user=request.user,
                action=action,
                model_name=instance.__class__.__name__,
                object_id=str(instance.pk),
                ip_address=_get_client_ip(request),
                extra={},
            )
        except Exception as e:
            # Never let audit logging break the main request
            logger.error("AuditableMixin: failed to log action: %s", e)


# ---------------------------------------------------------------------------
# Shared Model Mixins
# ---------------------------------------------------------------------------

from django.db import models


class TimestampMixin(models.Model):
    """
    Abstract model mixin — adds created_at and updated_at to any model.
    Usage: class MyModel(TimestampMixin): ...
    """
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class UUIDPrimaryKeyMixin(models.Model):
    """
    Abstract model mixin — replaces integer PK with UUID.
    Safer for external-facing IDs (agents, commands, incidents).
    """
    import uuid as _uuid

    id = models.UUIDField(
        primary_key=True,
        default=_uuid.uuid4,
        editable=False,
    )

    class Meta:
        abstract = True


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_client_ip(request) -> str:
    """Extract real client IP, accounting for reverse proxies."""
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "")