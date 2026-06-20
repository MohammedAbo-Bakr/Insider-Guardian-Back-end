"""
apps/audit/views.py
====================
Read-only REST API for audit log access.

GET /api/v1/audit/        → paginated list (filterable, admin only)
GET /api/v1/audit/<id>/   → single entry detail
GET /api/v1/audit/me/     → current user's own audit trail

Query params for list:
  ?user_email=analyst@example.com
  ?action=command_issued
  ?model_name=Command
  ?object_id=<uuid>
  ?from_date=<ISO8601>
  ?to_date=<ISO8601>
  ?http_method=POST
  ?search=<text>          → searches description + http_path
"""

import logging
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView
from rest_framework.response import Response

from apps.common.mixins import ResponseMixin
from apps.accounts.permissions import CanViewAuditLogs
from .models import AuditLog
from .serializers import AuditLogSerializer

logger = logging.getLogger("apps.audit")


class AuditLogListView(ResponseMixin, APIView):
    """
    GET /api/v1/audit/
    Admin-only — full audit log access with rich filtering.
    """
    permission_classes = [IsAuthenticated, CanViewAuditLogs]

    def get(self, request):
        qs = AuditLog.objects.all()
        p = request.query_params

        if p.get("user_email"):
            qs = qs.filter(user_email__icontains=p["user_email"])
        if p.get("user_id"):
            qs = qs.filter(user_id=p["user_id"])
        if p.get("action"):
            qs = qs.filter(action=p["action"])
        if p.get("model_name"):
            qs = qs.filter(model_name=p["model_name"])
        if p.get("object_id"):
            qs = qs.filter(object_id=p["object_id"])
        if p.get("http_method"):
            qs = qs.filter(http_method=p["http_method"].upper())
        if p.get("from_date"):
            qs = qs.filter(created_at__gte=p["from_date"])
        if p.get("to_date"):
            qs = qs.filter(created_at__lte=p["to_date"])
        if p.get("search"):
            from django.db.models import Q
            qs = qs.filter(
                Q(description__icontains=p["search"]) |
                Q(http_path__icontains=p["search"])
            )

        qs = qs.order_by("-created_at")
        # Cap at 1000 rows per request — use date filters for larger exports
        total = qs.count()
        serializer = AuditLogSerializer(qs[:1000], many=True)
        return self.list_response(
            data=serializer.data,
            count=total,
            extra_meta={"capped_at": 1000},
        )


class AuditLogDetailView(ResponseMixin, APIView):
    """GET /api/v1/audit/<id>/"""
    permission_classes = [IsAuthenticated, CanViewAuditLogs]

    def get(self, request, id):
        try:
            entry = AuditLog.objects.get(id=id)
        except AuditLog.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Audit log entry not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        return self.success_response(data=AuditLogSerializer(entry).data)


class MyAuditLogView(ResponseMixin, APIView):
    """
    GET /api/v1/audit/me/
    Any authenticated analyst can view their own action history.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        qs = AuditLog.objects.filter(
            user_id=str(request.user.id)
        ).order_by("-created_at")[:200]
        serializer = AuditLogSerializer(qs, many=True)
        return self.list_response(data=serializer.data)