"""
apps/response/views.py
=======================
REST API views for command queue management.

GET    /api/v1/response/commands/              → list commands
POST   /api/v1/response/commands/              → issue a command
GET    /api/v1/response/commands/stats/        → counts by status
GET    /api/v1/response/commands/<id>/         → command detail
POST   /api/v1/response/commands/<id>/cancel/  → cancel a command
"""

import logging
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView
from rest_framework.response import Response

from apps.common.mixins import ResponseMixin
from apps.accounts.permissions import CanIssueCommands, CanViewDashboard
from apps.agents.models import Agent
from apps.incidents.models import Incident
from apps.alerts.models import Alert
from .models import Command
from .serializers import (
    CommandListSerializer,
    CommandDetailSerializer,
    CommandCreateSerializer,
)
from .services import issue_command, cancel_command, get_command_stats

logger = logging.getLogger("apps.response")


class CommandListCreateView(ResponseMixin, APIView):
    """
    GET  /api/v1/response/commands/  → list commands (filterable)
    POST /api/v1/response/commands/  → issue a new command to an agent
    """

    def get_permissions(self):
        if self.request.method == "POST":
            return [IsAuthenticated(), CanIssueCommands()]
        return [IsAuthenticated(), CanViewDashboard()]

    def get(self, request):
        qs = Command.objects.select_related(
            "agent", "issued_by", "incident", "alert"
        )

        p = request.query_params
        if p.get("agent_id"):
            qs = qs.filter(agent_id=p["agent_id"])
        if p.get("status"):
            qs = qs.filter(status=p["status"])
        if p.get("command_type"):
            qs = qs.filter(command_type=p["command_type"])
        if p.get("incident_id"):
            qs = qs.filter(incident_id=p["incident_id"])

        qs = qs.order_by("-created_at")
        serializer = CommandListSerializer(qs[:200], many=True)
        return self.list_response(data=serializer.data, count=qs.count())

    def post(self, request):
        serializer = CommandCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        d = serializer.validated_data

        # Resolve agent
        try:
            agent = Agent.objects.get(id=d["agent_id"], is_active=True)
        except Agent.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Agent not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )

        # Optionally resolve incident and alert
        incident = None
        if d.get("incident_id"):
            try:
                incident = Incident.objects.get(id=d["incident_id"])
            except Incident.DoesNotExist:
                pass

        alert = None
        if d.get("alert_id"):
            try:
                alert = Alert.objects.get(id=d["alert_id"])
            except Alert.DoesNotExist:
                pass

        command = issue_command(
            agent=agent,
            command_type=d["command_type"],
            parameters=d.get("parameters", {}),
            issued_by=request.user,
            reason=d.get("reason", ""),
            incident=incident,
            alert=alert,
        )

        logger.info(
            "Command issued: %s → %s by %s",
            command.command_type, agent.name, request.user.email,
        )
        return self.created_response(
            data=CommandDetailSerializer(command).data,
            message=f"Command '{command.command_type}' dispatched to {agent.name}.",
        )


class CommandStatsView(ResponseMixin, APIView):
    """GET /api/v1/response/commands/stats/"""
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request):
        return self.success_response(data=get_command_stats())


class CommandDetailView(ResponseMixin, APIView):
    """GET /api/v1/response/commands/<id>/"""
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request, id):
        try:
            command = Command.objects.select_related(
                "agent", "issued_by", "incident", "alert"
            ).get(id=id)
        except Command.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Command not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        return self.success_response(data=CommandDetailSerializer(command).data)


class CommandCancelView(ResponseMixin, APIView):
    """POST /api/v1/response/commands/<id>/cancel/"""
    permission_classes = [IsAuthenticated, CanIssueCommands]

    def post(self, request, id):
        try:
            command = Command.objects.select_related("agent").get(id=id)
        except Command.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Command not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )

        cancelled = cancel_command(command, cancelled_by=request.user)
        logger.info(
            "Command %s cancelled by %s", command.id, request.user.email
        )
        return self.success_response(
            data=CommandDetailSerializer(cancelled).data,
            message="Command cancelled.",
        )