"""
apps/dashboard/urls.py
=======================
Mounted at /api/v1/dashboard/

GET /api/v1/dashboard/stats/
GET /api/v1/dashboard/alerts/timeseries/
GET /api/v1/dashboard/mitre/top/
GET /api/v1/dashboard/agents/activity/
"""

from django.urls import path
from .views import (
    DashboardStatsView,
    AlertTimeseriesView,
    TopMitreTechniquesView,
    AgentActivityView,
)

urlpatterns = [
    path("stats/", DashboardStatsView.as_view(), name="dashboard-stats"),
    path("alerts/timeseries/", AlertTimeseriesView.as_view(), name="dashboard-alert-timeseries"),
    path("mitre/top/", TopMitreTechniquesView.as_view(), name="dashboard-mitre-top"),
    path("agents/activity/", AgentActivityView.as_view(), name="dashboard-agent-activity"),
]