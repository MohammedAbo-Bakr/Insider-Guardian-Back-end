"""
apps/telemetry/urls.py
=======================
Mounted at /api/v1/telemetry/
"""

from django.urls import path
from .views import (
    TelemetryRequestListCreateView,
    TelemetryRequestDetailView,
    TelemetrySnapshotListView,
    TelemetrySnapshotDetailView,
    AgentLatestTelemetryView,
)

urlpatterns = [
    path("requests/", TelemetryRequestListCreateView.as_view(), name="telemetry-request-list-create"),
    path("requests/<uuid:id>/", TelemetryRequestDetailView.as_view(), name="telemetry-request-detail"),
    path("snapshots/", TelemetrySnapshotListView.as_view(), name="telemetry-snapshot-list"),
    path("snapshots/<uuid:id>/", TelemetrySnapshotDetailView.as_view(), name="telemetry-snapshot-detail"),
    path("agents/<uuid:agent_id>/latest/", AgentLatestTelemetryView.as_view(), name="telemetry-agent-latest"),
]