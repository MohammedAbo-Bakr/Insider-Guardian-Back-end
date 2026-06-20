"""
apps/playbooks/views.py
========================
REST API views for playbook management.

GET    /api/v1/playbooks/                         → list playbooks
POST   /api/v1/playbooks/                         → create playbook
GET    /api/v1/playbooks/<id>/                    → playbook detail
PATCH  /api/v1/playbooks/<id>/                    → update playbook
DELETE /api/v1/playbooks/<id>/                    → delete playbook
POST   /api/v1/playbooks/<id>/trigger/            → manually trigger
GET    /api/v1/playbooks/<id>/runs/               → run history
GET    /api/v1/playbooks/runs/<run_id>/           → single run detail
POST   /api/v1/playbooks/<id>/steps/              → add a step
DELETE /api/v1/playbooks/<id>/steps/<step_id>/   → remove a step
"""

import logging
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView
from rest_framework.response import Response

from apps.common.mixins import ResponseMixin
from apps.accounts.permissions import CanManagePlaybooks, CanViewDashboard
from apps.agents.models import Agent
from .models import Playbook, PlaybookStep, PlaybookRun
from .serializers import (
    PlaybookListSerializer,
    PlaybookDetailSerializer,
    PlaybookCreateSerializer,
    PlaybookUpdateSerializer,
    PlaybookTriggerSerializer,
    PlaybookStepCreateSerializer,
    PlaybookRunSerializer,
)
from .services import trigger_playbook_manually

logger = logging.getLogger("apps.playbooks")


def _get_playbook_or_404(playbook_id):
    try:
        return Playbook.objects.prefetch_related("steps").get(id=playbook_id)
    except Playbook.DoesNotExist:
        return None


class PlaybookListCreateView(ResponseMixin, APIView):
    """
    GET  /api/v1/playbooks/  → list all playbooks
    POST /api/v1/playbooks/  → create a new playbook with steps
    """
    permission_classes = [IsAuthenticated, CanManagePlaybooks]

    def get(self, request):
        qs = Playbook.objects.prefetch_related("steps").select_related("created_by")

        if request.query_params.get("trigger"):
            qs = qs.filter(trigger=request.query_params["trigger"])
        if request.query_params.get("active_only") == "true":
            qs = qs.filter(is_active=True)

        serializer = PlaybookListSerializer(qs, many=True)
        return self.list_response(data=serializer.data, count=qs.count())

    def post(self, request):
        serializer = PlaybookCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        playbook = serializer.save(created_by=request.user)
        logger.info("Playbook created: '%s' by %s", playbook.name, request.user.email)
        return self.created_response(
            data=PlaybookDetailSerializer(playbook).data,
            message=f"Playbook '{playbook.name}' created.",
        )


class PlaybookDetailView(ResponseMixin, APIView):
    """
    GET    /api/v1/playbooks/<id>/  → full detail
    PATCH  /api/v1/playbooks/<id>/  → update metadata
    DELETE /api/v1/playbooks/<id>/  → delete playbook
    """
    permission_classes = [IsAuthenticated, CanManagePlaybooks]

    def get(self, request, id):
        playbook = _get_playbook_or_404(id)
        if not playbook:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Playbook not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        return self.success_response(data=PlaybookDetailSerializer(playbook).data)

    def patch(self, request, id):
        playbook = _get_playbook_or_404(id)
        if not playbook:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Playbook not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        serializer = PlaybookUpdateSerializer(playbook, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return self.success_response(
            data=PlaybookDetailSerializer(playbook).data,
            message="Playbook updated.",
        )

    def delete(self, request, id):
        playbook = _get_playbook_or_404(id)
        if not playbook:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Playbook not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        name = playbook.name
        playbook.delete()
        logger.info("Playbook deleted: '%s' by %s", name, request.user.email)
        return self.success_response(message=f"Playbook '{name}' deleted.")


class PlaybookTriggerView(ResponseMixin, APIView):
    """
    POST /api/v1/playbooks/<id>/trigger/
    Body: { "agent_id": "<uuid>" }
    Manually runs a playbook against a specific agent.
    """
    permission_classes = [IsAuthenticated, CanManagePlaybooks]

    def post(self, request, id):
        playbook = _get_playbook_or_404(id)
        if not playbook:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Playbook not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )

        serializer = PlaybookTriggerSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        try:
            agent = Agent.objects.get(
                id=serializer.validated_data["agent_id"], is_active=True
            )
        except Agent.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Agent not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )

        run = trigger_playbook_manually(playbook, agent, user=request.user)
        logger.info(
            "Playbook '%s' manually triggered on agent %s by %s",
            playbook.name, agent.name, request.user.email,
        )
        return self.created_response(
            data=PlaybookRunSerializer(run).data,
            message=f"Playbook '{playbook.name}' triggered on {agent.name}.",
        )


class PlaybookRunListView(ResponseMixin, APIView):
    """GET /api/v1/playbooks/<id>/runs/"""
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request, id):
        playbook = _get_playbook_or_404(id)
        if not playbook:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Playbook not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        runs = PlaybookRun.objects.filter(
            playbook=playbook
        ).prefetch_related("step_results__step").order_by("-started_at")[:100]
        return self.list_response(data=PlaybookRunSerializer(runs, many=True).data)


class PlaybookRunDetailView(ResponseMixin, APIView):
    """GET /api/v1/playbooks/runs/<run_id>/"""
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request, run_id):
        try:
            run = PlaybookRun.objects.prefetch_related(
                "step_results__step"
            ).get(id=run_id)
        except PlaybookRun.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Run not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        return self.success_response(data=PlaybookRunSerializer(run).data)


class PlaybookStepView(ResponseMixin, APIView):
    """
    POST   /api/v1/playbooks/<id>/steps/            → add a step
    DELETE /api/v1/playbooks/<id>/steps/<step_id>/  → remove a step
    """
    permission_classes = [IsAuthenticated, CanManagePlaybooks]

    def post(self, request, id):
        playbook = _get_playbook_or_404(id)
        if not playbook:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Playbook not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        serializer = PlaybookStepCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        step = PlaybookStep.objects.create(playbook=playbook, **serializer.validated_data)
        return self.created_response(
            data=PlaybookStepCreateSerializer(step).data,
            message="Step added.",
        )

    def delete(self, request, id, step_id):
        try:
            step = PlaybookStep.objects.get(id=step_id, playbook_id=id)
        except PlaybookStep.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Step not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        step.delete()
        return self.success_response(message="Step removed.")