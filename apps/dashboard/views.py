"""
apps/dashboard/views.py
========================
REST API views for the dashboard.

These are the HTTP fallback for the React frontend —
used for the initial page load and chart data that doesn't
need real-time updates.

Real-time data flows through the WebSocket consumer instead.

GET /api/v1/dashboard/stats/            → full stats snapshot
GET /api/v1/dashboard/alerts/timeseries/ → daily alert counts (last N days)
GET /api/v1/dashboard/mitre/top/        → top MITRE techniques
GET /api/v1/dashboard/agents/activity/  → alert count per agent
"""

import logging
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView

from apps.common.mixins import ResponseMixin
from apps.accounts.permissions import CanViewDashboard
from .services import (
    get_full_dashboard_stats,
    get_alert_timeseries,
    get_top_mitre_techniques,
    get_agent_alert_distribution,
)

logger = logging.getLogger("apps.dashboard")


class DashboardStatsView(ResponseMixin, APIView):
    """
    GET /api/v1/dashboard/stats/
    Full stats snapshot — same payload the WebSocket pushes on connect.
    React calls this on hard refresh or when WebSocket is not yet connected.
    """
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request):
        stats = get_full_dashboard_stats()
        return self.success_response(data=stats)


class AlertTimeseriesView(ResponseMixin, APIView):
    """
    GET /api/v1/dashboard/alerts/timeseries/?days=7
    Daily alert counts for the trend chart.
    """
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request):
        try:
            days = int(request.query_params.get("days", 7))
            days = max(1, min(days, 90))  # Clamp to 1–90 days
        except ValueError:
            days = 7

        data = get_alert_timeseries(days=days)
        return self.list_response(data=data, count=len(data))


class TopMitreTechniquesView(ResponseMixin, APIView):
    """
    GET /api/v1/dashboard/mitre/top/?limit=10
    Most frequently seen MITRE techniques for the heatmap widget.
    """
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request):
        try:
            limit = int(request.query_params.get("limit", 10))
            limit = max(1, min(limit, 50))
        except ValueError:
            limit = 10

        data = get_top_mitre_techniques(limit=limit)
        return self.list_response(data=data, count=len(data))


class AgentActivityView(ResponseMixin, APIView):
    """
    GET /api/v1/dashboard/agents/activity/
    Alert count per agent for the agent risk chart.
    """
    permission_classes = [IsAuthenticated, CanViewDashboard]

    def get(self, request):
        data = get_agent_alert_distribution()
        return self.list_response(data=data, count=len(data))