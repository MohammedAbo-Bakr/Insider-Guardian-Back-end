"""
apps/telemetry/views.py
========================
REST API views for on-demand telemetry.

POST   /api/v1/telemetry/requests/              → request telemetry from agent
GET    /api/v1/telemetry/requests/              → list requests
GET    /api/v1/telemetry/requests/<id>/         → request detail + status
GET    /api/v1/telemetry/snapshots/             → list snapshots (filterable)
GET    /api/v1/telemetry/snapshots/<id>/        → snapshot detail with data
GET    /api/v1/telemetry/agents/<agent_id>/latest/ → latest snapshot per type for agent
"""

import logging
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView
from rest_framework.response import Response

from apps.common.mixins import ResponseMixin
from apps.accounts.permissions import CanViewTelemetry
from apps.agents.models import Agent
from apps.incidents.models import Incident
from .models import TelemetryRequest, TelemetrySnapshot
from .serializers import (
    TelemetryRequestSerializer,
    TelemetryRequestCreateSerializer,
    TelemetrySnapshotListSerializer,
    TelemetrySnapshotDetailSerializer,
)
from .services import (
    request_telemetry,
    get_latest_snapshot,
    get_all_latest_snapshots,
)

logger = logging.getLogger("apps.telemetry")


class TelemetryRequestListCreateView(ResponseMixin, APIView):
    """
    POST /api/v1/telemetry/requests/  → request telemetry from an agent
    GET  /api/v1/telemetry/requests/  → list past requests
    """
    permission_classes = [IsAuthenticated, CanViewTelemetry]

    def get(self, request):
        qs = TelemetryRequest.objects.select_related(
            "agent", "requested_by"
        ).order_by("-created_at")

        if request.query_params.get("agent_id"):
            qs = qs.filter(agent_id=request.query_params["agent_id"])
        if request.query_params.get("telemetry_type"):
            qs = qs.filter(telemetry_type=request.query_params["telemetry_type"])
        if request.query_params.get("status"):
            qs = qs.filter(status=request.query_params["status"])

        serializer = TelemetryRequestSerializer(qs[:100], many=True)
        return self.list_response(data=serializer.data)

    def post(self, request):
        serializer = TelemetryRequestCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        d = serializer.validated_data

        try:
            agent = Agent.objects.get(id=d["agent_id"], is_active=True)
        except Agent.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Agent not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )

        incident = None
        if d.get("incident_id"):
            try:
                incident = Incident.objects.get(id=d["incident_id"])
            except Incident.DoesNotExist:
                pass

        telemetry_request = request_telemetry(
            agent=agent,
            telemetry_type=d["telemetry_type"],
            requested_by=request.user,
            incident=incident,
        )

        logger.info(
            "Telemetry request: %s for %s by %s",
            d["telemetry_type"], agent.name, request.user.email,
        )
        return self.created_response(
            data=TelemetryRequestSerializer(telemetry_request).data,
            message=f"Telemetry request sent to {agent.name}.",
        )


class TelemetryRequestDetailView(ResponseMixin, APIView):
    """GET /api/v1/telemetry/requests/<id>/"""
    permission_classes = [IsAuthenticated, CanViewTelemetry]

    def get(self, request, id):
        try:
            tel_request = TelemetryRequest.objects.select_related(
                "agent", "requested_by", "command"
            ).get(id=id)
        except TelemetryRequest.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Request not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        data = TelemetryRequestSerializer(tel_request).data
        # Attach snapshot if fulfilled
        if hasattr(tel_request, "snapshot"):
            data["snapshot"] = TelemetrySnapshotDetailSerializer(tel_request.snapshot).data
        return self.success_response(data=data)


class TelemetrySnapshotListView(ResponseMixin, APIView):
    """GET /api/v1/telemetry/snapshots/"""
    permission_classes = [IsAuthenticated, CanViewTelemetry]

    def get(self, request):
        qs = TelemetrySnapshot.objects.select_related("agent").order_by("-created_at")

        if request.query_params.get("agent_id"):
            qs = qs.filter(agent_id=request.query_params["agent_id"])
        if request.query_params.get("telemetry_type"):
            qs = qs.filter(telemetry_type=request.query_params["telemetry_type"])
        if request.query_params.get("exclude_expired") == "true":
            from django.utils import timezone
            qs = qs.filter(expires_at__gt=timezone.now())

        serializer = TelemetrySnapshotListSerializer(qs[:200], many=True)
        return self.list_response(data=serializer.data)


class TelemetrySnapshotDetailView(ResponseMixin, APIView):
    """GET /api/v1/telemetry/snapshots/<id>/"""
    permission_classes = [IsAuthenticated, CanViewTelemetry]

    def get(self, request, id):
        try:
            snapshot = TelemetrySnapshot.objects.select_related("agent").get(id=id)
        except TelemetrySnapshot.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Snapshot not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        return self.success_response(data=TelemetrySnapshotDetailSerializer(snapshot).data)


class AgentLatestTelemetryView(ResponseMixin, APIView):
    """
    GET /api/v1/telemetry/agents/<agent_id>/latest/
    Returns the most recent non-expired snapshot for each telemetry type.
    React uses this to populate the agent detail panel.
    """
    permission_classes = [IsAuthenticated, CanViewTelemetry]

    def get(self, request, agent_id):
        try:
            agent = Agent.objects.get(id=agent_id, is_active=True)
        except Agent.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Agent not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )

        snapshots = get_all_latest_snapshots(agent)
        data = {
            telemetry_type: (
                TelemetrySnapshotDetailSerializer(snapshot).data
                if snapshot else None
            )
            for telemetry_type, snapshot in snapshots.items()
        }
        return self.success_response(data=data)