"""
apps/incidents/views.py
========================
REST API views for incident lifecycle management.

GET    /api/v1/incidents/                        → list incidents
POST   /api/v1/incidents/                        → create incident
GET    /api/v1/incidents/stats/                  → counts by status/severity
GET    /api/v1/incidents/<id>/                   → incident detail
PATCH  /api/v1/incidents/<id>/                   → update title/description/severity
PATCH  /api/v1/incidents/<id>/status/            → status transition
POST   /api/v1/incidents/<id>/assign/            → assign to analyst
POST   /api/v1/incidents/<id>/alerts/            → add alerts to incident
DELETE /api/v1/incidents/<id>/alerts/<alert_id>/ → remove alert
GET    /api/v1/incidents/<id>/comments/          → list comments
POST   /api/v1/incidents/<id>/comments/          → add comment
GET    /api/v1/incidents/<id>/history/           → change history
"""

import logging
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.generics import ListAPIView

from apps.common.mixins import ResponseMixin
from apps.accounts.permissions import CanManageIncidents, CanViewAlerts
from apps.accounts.models import User
from .models import Incident, IncidentComment, IncidentHistory
from .serializers import (
    IncidentListSerializer,
    IncidentDetailSerializer,
    IncidentCreateSerializer,
    IncidentUpdateSerializer,
    IncidentStatusUpdateSerializer,
    IncidentAssignSerializer,
    IncidentAddAlertsSerializer,
    IncidentCommentSerializer,
    IncidentCommentCreateSerializer,
    IncidentHistorySerializer,
)
from .services import (
    create_incident,
    update_incident_status,
    assign_incident,
    add_alerts_to_incident,
    remove_alert_from_incident,
    get_incident_stats,
)

logger = logging.getLogger("apps.incidents")


def _get_incident_or_404(incident_id):
    try:
        return Incident.objects.get(id=incident_id)
    except Incident.DoesNotExist:
        return None


class IncidentListCreateView(ResponseMixin, APIView):
    """
    GET  /api/v1/incidents/   → list incidents (filterable)
    POST /api/v1/incidents/   → create new incident
    """
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def get(self, request):
        qs = Incident.objects.select_related(
            "assigned_to", "created_by"
        ).prefetch_related("alerts")

        p = request.query_params
        if p.get("status"):
            qs = qs.filter(status=p["status"])
        if p.get("severity"):
            qs = qs.filter(severity=p["severity"])
        if p.get("assigned_to_me") == "true":
            qs = qs.filter(assigned_to=request.user)
        if p.get("search"):
            from django.db.models import Q
            qs = qs.filter(
                Q(title__icontains=p["search"]) |
                Q(incident_id__icontains=p["search"])
            )

        qs = qs.order_by("-created_at")
        serializer = IncidentListSerializer(qs, many=True)
        return self.list_response(data=serializer.data, count=qs.count())

    def post(self, request):
        serializer = IncidentCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        d = serializer.validated_data

        assigned_to = None
        if d.get("assigned_to_id"):
            try:
                assigned_to = User.objects.get(id=d["assigned_to_id"], is_active=True)
            except User.DoesNotExist:
                pass

        incident = create_incident(
            title=d["title"],
            description=d.get("description", ""),
            severity=d.get("severity"),
            alert_ids=d.get("alert_ids", []),
            created_by=request.user,
        )

        if assigned_to:
            assign_incident(incident, assigned_to, assigned_by=request.user)

        logger.info("Incident created: %s by %s", incident.incident_id, request.user.email)
        return self.created_response(
            data=IncidentDetailSerializer(incident, context={"request": request}).data,
            message=f"Incident {incident.incident_id} created.",
        )


class IncidentStatsView(ResponseMixin, APIView):
    """GET /api/v1/incidents/stats/"""
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def get(self, request):
        return self.success_response(data=get_incident_stats())


class IncidentDetailView(ResponseMixin, APIView):
    """
    GET   /api/v1/incidents/<id>/  → full detail
    PATCH /api/v1/incidents/<id>/  → update title/description/severity
    """
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def get(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        return self.success_response(
            data=IncidentDetailSerializer(incident, context={"request": request}).data
        )

    def patch(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        serializer = IncidentUpdateSerializer(incident, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return self.success_response(
            data=IncidentDetailSerializer(incident, context={"request": request}).data,
            message="Incident updated.",
        )


class IncidentStatusUpdateView(ResponseMixin, APIView):
    """PATCH /api/v1/incidents/<id>/status/"""
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def patch(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        serializer = IncidentStatusUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        updated = update_incident_status(
            incident=incident,
            new_status=serializer.validated_data["status"],
            user=request.user,
            resolution_summary=serializer.validated_data.get("resolution_summary", ""),
        )
        return self.success_response(
            data=IncidentDetailSerializer(updated, context={"request": request}).data,
            message="Incident status updated.",
        )


class IncidentAssignView(ResponseMixin, APIView):
    """POST /api/v1/incidents/<id>/assign/"""
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def post(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        serializer = IncidentAssignSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        analyst_id = serializer.validated_data["analyst_id"]
        analyst = None
        if analyst_id:
            try:
                analyst = User.objects.get(id=analyst_id, is_active=True)
            except User.DoesNotExist:
                return Response(
                    {"success": False, "error": {"code": "not_found", "message": "Analyst not found."}},
                    status=status.HTTP_404_NOT_FOUND,
                )

        updated = assign_incident(incident, analyst, assigned_by=request.user)
        return self.success_response(
            data=IncidentDetailSerializer(updated, context={"request": request}).data,
            message=f"Incident assigned to {analyst.email if analyst else 'nobody'}.",
        )


class IncidentAlertView(ResponseMixin, APIView):
    """
    POST   /api/v1/incidents/<id>/alerts/            → add alerts
    DELETE /api/v1/incidents/<id>/alerts/<alert_id>/ → remove alert
    """
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def post(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        serializer = IncidentAddAlertsSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        count = add_alerts_to_incident(
            incident,
            serializer.validated_data["alert_ids"],
            user=request.user,
        )
        return self.success_response(message=f"{count} alert(s) added to incident.")

    def delete(self, request, id, alert_id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        remove_alert_from_incident(incident, str(alert_id), user=request.user)
        return self.success_response(message="Alert removed from incident.")


class IncidentCommentView(ResponseMixin, APIView):
    """
    GET  /api/v1/incidents/<id>/comments/  → list comments
    POST /api/v1/incidents/<id>/comments/  → add comment
    """
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def get(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        qs = incident.comments.select_related("author")
        if not request.user.has_analyst_permission("manage_incidents"):
            qs = qs.filter(is_internal=False)
        return self.list_response(data=IncidentCommentSerializer(qs, many=True).data)

    def post(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        serializer = IncidentCommentCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        comment = IncidentComment.objects.create(
            incident=incident,
            author=request.user,
            **serializer.validated_data,
        )
        return self.created_response(
            data=IncidentCommentSerializer(comment).data,
            message="Comment added.",
        )


class IncidentHistoryView(ResponseMixin, APIView):
    """GET /api/v1/incidents/<id>/history/"""
    permission_classes = [IsAuthenticated, CanManageIncidents]

    def get(self, request, id):
        incident = _get_incident_or_404(id)
        if not incident:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Incident not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        history = IncidentHistory.objects.filter(
            incident=incident
        ).select_related("changed_by").order_by("-created_at")
        return self.list_response(data=IncidentHistorySerializer(history, many=True).data)