"""
apps/agents/views.py
=====================
REST API views for agent management.
WebSocket is handled separately in consumers.py.

GET    /api/v1/agents/                  → list agents
POST   /api/v1/agents/                  → register new agent
GET    /api/v1/agents/<id>/             → agent detail
PATCH  /api/v1/agents/<id>/             → update agent
DELETE /api/v1/agents/<id>/             → deactivate agent
POST   /api/v1/agents/<id>/rotate-key/  → rotate API key
GET    /api/v1/agents/<id>/events/      → agent lifecycle events
GET    /api/v1/agents/stats/            → aggregate counts for dashboard
GET    /api/v1/agents/tags/             → list tags
POST   /api/v1/agents/tags/             → create tag
"""

import logging
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.generics import ListCreateAPIView, RetrieveUpdateDestroyAPIView

from apps.common.mixins import ResponseMixin, AuditableMixin
from apps.accounts.permissions import CanManageAgents, CanViewDashboard
from .models import Agent, AgentTag, AgentEvent
from .serializers import (
    AgentListSerializer,
    AgentDetailSerializer,
    AgentRegisterSerializer,
    AgentUpdateSerializer,
    AgentEventSerializer,
    AgentTagSerializer,
)
from .services import rotate_agent_api_key, get_agent_stats

logger = logging.getLogger("apps.agents")


class AgentListCreateView(ResponseMixin, AuditableMixin, ListCreateAPIView):
    """
    GET  /api/v1/agents/  → list all agents
    POST /api/v1/agents/  → register a new agent (returns raw API key once)
    """
    queryset = Agent.objects.prefetch_related("tags").select_related("registered_by")

    def get_permissions(self):
        if self.request.method == "POST":
            return [IsAuthenticated(), CanManageAgents()]
        return [IsAuthenticated(), CanViewDashboard()]

    def get_serializer_class(self):
        if self.request.method == "POST":
            return AgentRegisterSerializer
        return AgentListSerializer

    def list(self, request, *args, **kwargs):
        qs = self.get_queryset()

        # Filters
        status_filter = request.query_params.get("status")
        tag = request.query_params.get("tag")
        search = request.query_params.get("search")

        if status_filter:
            qs = qs.filter(status=status_filter)
        if tag:
            qs = qs.filter(tags__name=tag)
        if search:
            qs = qs.filter(name__icontains=search) | qs.filter(hostname__icontains=search)

        qs = qs.filter(is_active=True).distinct()
        serializer = AgentListSerializer(qs, many=True)
        return self.list_response(data=serializer.data, count=qs.count())

    def create(self, request, *args, **kwargs):
        serializer = AgentRegisterSerializer(
            data=request.data, context={"request": request}
        )
        serializer.is_valid(raise_exception=True)
        agent = serializer.save()

        logger.info("Agent registered: %s by %s", agent.name, request.user.email)

        # Return raw API key ONCE — never retrievable again
        return self.created_response(
            data={
                **AgentDetailSerializer(agent).data,
                "api_key": agent._raw_api_key,
                "api_key_warning": "Store this key securely. It will not be shown again.",
            },
            message=f"Agent '{agent.name}' registered successfully.",
        )


class AgentDetailView(ResponseMixin, AuditableMixin, RetrieveUpdateDestroyAPIView):
    """
    GET    /api/v1/agents/<id>/  → agent detail
    PATCH  /api/v1/agents/<id>/  → update name/description/tags/active
    DELETE /api/v1/agents/<id>/  → deactivate agent
    """
    queryset = Agent.objects.prefetch_related("tags").select_related("registered_by")
    lookup_field = "id"

    def get_permissions(self):
        if self.request.method == "GET":
            return [IsAuthenticated(), CanViewDashboard()]
        return [IsAuthenticated(), CanManageAgents()]

    def get_serializer_class(self):
        if self.request.method in ("PATCH", "PUT"):
            return AgentUpdateSerializer
        return AgentDetailSerializer

    def retrieve(self, request, *args, **kwargs):
        agent = self.get_object()
        return self.success_response(data=AgentDetailSerializer(agent).data)

    def update(self, request, *args, **kwargs):
        agent = self.get_object()
        serializer = AgentUpdateSerializer(agent, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return self.success_response(
            data=AgentDetailSerializer(agent).data,
            message="Agent updated.",
        )

    def destroy(self, request, *args, **kwargs):
        agent = self.get_object()
        agent.is_active = False
        agent.save(update_fields=["is_active", "updated_at"])
        logger.info("Agent deactivated: %s by %s", agent.name, request.user.email)
        return self.success_response(message=f"Agent '{agent.name}' deactivated.")


class AgentRotateKeyView(ResponseMixin, APIView):
    """
    POST /api/v1/agents/<id>/rotate-key/
    Generates a new API key. Old key is immediately invalidated.
    New raw key returned once — store it securely.
    """
    permission_classes = [IsAuthenticated, CanManageAgents]

    def post(self, request, id):
        try:
            agent = Agent.objects.get(id=id, is_active=True)
        except Agent.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Agent not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        raw_key = rotate_agent_api_key(agent)
        logger.info("API key rotated for agent %s by %s", agent.name, request.user.email)
        return self.success_response(
            data={
                "agent_id": str(agent.id),
                "api_key": raw_key,
                "api_key_warning": "Store this key securely. It will not be shown again.",
            },
            message="API key rotated successfully.",
        )


class AgentEventListView(ResponseMixin, APIView):
    """
    GET /api/v1/agents/<id>/events/
    Returns lifecycle events for a specific agent (last 100).
    """
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request, id):
        try:
            agent = Agent.objects.get(id=id)
        except Agent.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Agent not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        events = AgentEvent.objects.filter(agent=agent).order_by("-created_at")[:100]
        serializer = AgentEventSerializer(events, many=True)
        return self.list_response(data=serializer.data)


class AgentStatsView(ResponseMixin, APIView):
    """
    GET /api/v1/agents/stats/
    Returns online/offline/total counts for the dashboard header.
    """
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request):
        return self.success_response(data=get_agent_stats())


class AgentTagListCreateView(ResponseMixin, APIView):
    """
    GET  /api/v1/agents/tags/  → list all tags
    POST /api/v1/agents/tags/  → create a tag
    """
    permission_classes = [IsAuthenticated, CanManageAgents]

    def get(self, request):
        tags = AgentTag.objects.all()
        serializer = AgentTagSerializer(tags, many=True)
        return self.list_response(data=serializer.data)

    def post(self, request):
        serializer = AgentTagSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        tag = serializer.save()
        return self.created_response(
            data=AgentTagSerializer(tag).data,
            message=f"Tag '{tag.name}' created.",
        )