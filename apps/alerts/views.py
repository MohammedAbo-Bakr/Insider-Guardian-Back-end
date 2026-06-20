"""
apps/alerts/views.py
=====================
REST API views for alert management.

GET    /api/v1/alerts/                  → paginated alert list (filterable)
GET    /api/v1/alerts/<id>/             → alert detail
PATCH  /api/v1/alerts/<id>/status/      → update alert status
GET    /api/v1/alerts/stats/            → counts by status/severity
"""

import logging
from django.utils import timezone
from rest_framework.permissions import IsAuthenticated
from rest_framework.generics import ListAPIView, RetrieveAPIView
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status

from apps.common.mixins import ResponseMixin
from apps.accounts.permissions import CanViewAlerts, CanReviewAlerts
from .models import Alert
from .serializers import (
    AlertListSerializer,
    AlertDetailSerializer,
    AlertStatusUpdateSerializer,
)
from .services import update_alert_status, get_alert_stats

logger = logging.getLogger("apps.alerts")


class AlertListView(ResponseMixin, ListAPIView):
    """
    GET /api/v1/alerts/
    Query params:
      ?status=new|under_review|escalated|false_positive|resolved
      ?severity=critical|high|medium|low|info
      ?alert_type=process_creation|...
      ?agent_id=<uuid>
      ?mitre_technique_id=T1059
      ?search=<text>           → searches title + description
      ?from_date=<ISO8601>
      ?to_date=<ISO8601>
      ?unlinked=true           → alerts not yet assigned to an incident
    """
    permission_classes = [IsAuthenticated, CanViewAlerts]
    serializer_class = AlertListSerializer

    def get_queryset(self):
        qs = Alert.objects.select_related(
            "agent", "reviewed_by", "incident"
        ).filter(is_duplicate=False)

        p = self.request.query_params

        if p.get("status"):
            qs = qs.filter(status=p["status"])
        if p.get("severity"):
            qs = qs.filter(severity=p["severity"])
        if p.get("alert_type"):
            qs = qs.filter(alert_type=p["alert_type"])
        if p.get("agent_id"):
            qs = qs.filter(agent_id=p["agent_id"])
        if p.get("mitre_technique_id"):
            qs = qs.filter(mitre_technique_id=p["mitre_technique_id"])
        if p.get("search"):
            from django.db.models import Q
            qs = qs.filter(
                Q(title__icontains=p["search"]) |
                Q(description__icontains=p["search"])
            )
        if p.get("from_date"):
            qs = qs.filter(created_at__gte=p["from_date"])
        if p.get("to_date"):
            qs = qs.filter(created_at__lte=p["to_date"])
        if p.get("unlinked") == "true":
            qs = qs.filter(incident__isnull=True)

        return qs.order_by("-created_at")

    def list(self, request, *args, **kwargs):
        qs = self.filter_queryset(self.get_queryset())
        page = self.paginate_queryset(qs)
        serializer = AlertListSerializer(page, many=True)
        return self.get_paginated_response(serializer.data)


class AlertDetailView(ResponseMixin, RetrieveAPIView):
    """GET /api/v1/alerts/<id>/"""
    permission_classes = [IsAuthenticated, CanViewAlerts]
    serializer_class = AlertDetailSerializer
    queryset = Alert.objects.select_related(
        "agent", "reviewed_by", "incident", "duplicate_of"
    )
    lookup_field = "id"

    def retrieve(self, request, *args, **kwargs):
        alert = self.get_object()
        return self.success_response(data=AlertDetailSerializer(alert).data)


class AlertStatusUpdateView(ResponseMixin, APIView):
    """
    PATCH /api/v1/alerts/<id>/status/
    Body: { "status": "under_review", "analyst_notes": "..." }
    """
    permission_classes = [IsAuthenticated, CanReviewAlerts]

    def patch(self, request, id):
        try:
            alert = Alert.objects.get(id=id)
        except Alert.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Alert not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )

        serializer = AlertStatusUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        updated = update_alert_status(
            alert=alert,
            new_status=serializer.validated_data["status"],
            user=request.user,
            notes=serializer.validated_data.get("analyst_notes", ""),
        )

        logger.info(
            "Alert %s status → %s by %s", alert.id, updated.status, request.user.email
        )
        return self.success_response(
            data=AlertDetailSerializer(updated).data,
            message="Alert status updated.",
        )


class AlertStatsView(ResponseMixin, APIView):
    """
    GET /api/v1/alerts/stats/
    Returns counts by status and severity for dashboard widgets.
    """
    permission_classes = [IsAuthenticated, CanViewAlerts]

    def get(self, request):
        return self.success_response(data=get_alert_stats())