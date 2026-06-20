"""
apps/mitre/views.py
====================
Read-only REST endpoints for MITRE ATT&CK reference data.

GET /api/v1/mitre/tactics/                    → all tactics
GET /api/v1/mitre/techniques/                 → all techniques (filterable)
GET /api/v1/mitre/techniques/<technique_id>/  → technique detail + sub-techniques
GET /api/v1/mitre/groups/                     → all threat actor groups
GET /api/v1/mitre/groups/<group_id>/          → group detail + techniques
GET /api/v1/mitre/search/?q=<query>           → search across all three models
"""

import logging
from django.db.models import Q
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.generics import ListAPIView, RetrieveAPIView

from apps.common.mixins import ResponseMixin
from .models import MitreTactic, MitreTechnique, MitreGroup
from .serializers import (
    MitreTacticSerializer,
    MitreTechniqueListSerializer,
    MitreTechniqueDetailSerializer,
    MitreGroupSerializer,
)

logger = logging.getLogger("apps.mitre")


class MitreTacticListView(ResponseMixin, ListAPIView):
    """
    GET /api/v1/mitre/tactics/
    Returns all 14 MITRE tactics.
    """
    permission_classes = [IsAuthenticated]
    serializer_class = MitreTacticSerializer
    queryset = MitreTactic.objects.all()
    pagination_class = None  # Small fixed dataset — no pagination needed

    def list(self, request, *args, **kwargs):
        serializer = self.get_serializer(self.get_queryset(), many=True)
        return self.list_response(data=serializer.data)


class MitreTechniqueListView(ResponseMixin, ListAPIView):
    """
    GET /api/v1/mitre/techniques/
    Query params:
      ?tactic=TA0001          → filter by tactic ID
      ?platform=Windows       → filter by platform
      ?sub_techniques=false   → exclude sub-techniques (top-level only)
      ?search=powershell      → search by name or technique_id
    """
    permission_classes = [IsAuthenticated]
    serializer_class = MitreTechniqueListSerializer
    pagination_class = None

    def get_queryset(self):
        qs = MitreTechnique.objects.prefetch_related("tactics").select_related("parent")

        tactic = self.request.query_params.get("tactic")
        platform = self.request.query_params.get("platform")
        sub_techniques = self.request.query_params.get("sub_techniques", "true")
        search = self.request.query_params.get("search")

        if tactic:
            qs = qs.filter(tactics__tactic_id=tactic)
        if platform:
            qs = qs.filter(platforms__icontains=platform)
        if sub_techniques.lower() == "false":
            qs = qs.filter(parent__isnull=True)
        if search:
            qs = qs.filter(
                Q(name__icontains=search) | Q(technique_id__icontains=search)
            )

        return qs.distinct()

    def list(self, request, *args, **kwargs):
        qs = self.get_queryset()
        serializer = self.get_serializer(qs, many=True)
        return self.list_response(data=serializer.data, count=qs.count())


class MitreTechniqueDetailView(ResponseMixin, RetrieveAPIView):
    """
    GET /api/v1/mitre/techniques/<technique_id>/
    e.g. /api/v1/mitre/techniques/T1059.001/
    Returns full detail including sub-techniques and detection notes.
    """
    permission_classes = [IsAuthenticated]
    serializer_class = MitreTechniqueDetailSerializer
    queryset = MitreTechnique.objects.prefetch_related(
        "tactics", "sub_techniques", "sub_techniques__tactics"
    ).select_related("parent")
    lookup_field = "technique_id"

    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        serializer = self.get_serializer(instance)
        return self.success_response(data=serializer.data)


class MitreGroupListView(ResponseMixin, ListAPIView):
    """
    GET /api/v1/mitre/groups/
    Query params:
      ?search=APT29  → search by name or alias
    """
    permission_classes = [IsAuthenticated]
    serializer_class = MitreGroupSerializer
    pagination_class = None

    def get_queryset(self):
        qs = MitreGroup.objects.prefetch_related("techniques")
        search = self.request.query_params.get("search")
        if search:
            qs = qs.filter(
                Q(name__icontains=search)
                | Q(group_id__icontains=search)
                | Q(aliases__icontains=search)
            )
        return qs

    def list(self, request, *args, **kwargs):
        qs = self.get_queryset()
        serializer = self.get_serializer(qs, many=True)
        return self.list_response(data=serializer.data, count=qs.count())


class MitreGroupDetailView(ResponseMixin, RetrieveAPIView):
    """
    GET /api/v1/mitre/groups/<group_id>/
    e.g. /api/v1/mitre/groups/G0016/
    """
    permission_classes = [IsAuthenticated]
    serializer_class = MitreGroupSerializer
    queryset = MitreGroup.objects.prefetch_related("techniques__tactics")
    lookup_field = "group_id"

    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        serializer = self.get_serializer(instance)
        return self.success_response(data=serializer.data)


class MitreSearchView(ResponseMixin, APIView):
    """
    GET /api/v1/mitre/search/?q=<query>
    Searches across tactics, techniques, and groups in one call.
    React uses this for the global MITRE search bar.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        query = request.query_params.get("q", "").strip()
        if not query or len(query) < 2:
            return self.success_response(
                data={"tactics": [], "techniques": [], "groups": []},
                message="Query too short. Minimum 2 characters.",
            )

        tactics = MitreTactic.objects.filter(
            Q(name__icontains=query) | Q(tactic_id__icontains=query)
        )
        techniques = MitreTechnique.objects.filter(
            Q(name__icontains=query) | Q(technique_id__icontains=query)
        ).select_related("parent")
        groups = MitreGroup.objects.filter(
            Q(name__icontains=query)
            | Q(group_id__icontains=query)
            | Q(aliases__icontains=query)
        )

        return self.success_response(
            data={
                "tactics": MitreTacticSerializer(tactics, many=True).data,
                "techniques": MitreTechniqueListSerializer(techniques, many=True).data,
                "groups": MitreGroupSerializer(groups, many=True).data,
            }
        )