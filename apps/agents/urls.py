"""
apps/agents/urls.py
====================
All agent REST endpoints. Mounted at /api/v1/agents/

GET    /api/v1/agents/              → list agents
POST   /api/v1/agents/              → register agent (returns API key once)
GET    /api/v1/agents/stats/        → online/offline counts
GET    /api/v1/agents/tags/         → list tags
POST   /api/v1/agents/tags/         → create tag
GET    /api/v1/agents/<id>/         → agent detail
PATCH  /api/v1/agents/<id>/         → update agent
DELETE /api/v1/agents/<id>/         → deactivate agent
POST   /api/v1/agents/<id>/rotate-key/  → rotate API key
GET    /api/v1/agents/<id>/events/  → lifecycle events
"""

from django.urls import path
from .views import (
    AgentListCreateView,
    AgentDetailView,
    AgentRotateKeyView,
    AgentEventListView,
    AgentStatsView,
    AgentTagListCreateView,
)

urlpatterns = [
    # Collection-level (no ID) — must come before <uuid:id> patterns
    path("", AgentListCreateView.as_view(), name="agent-list-create"),
    path("stats/", AgentStatsView.as_view(), name="agent-stats"),
    path("tags/", AgentTagListCreateView.as_view(), name="agent-tag-list-create"),

    # Instance-level
    path("<uuid:id>/", AgentDetailView.as_view(), name="agent-detail"),
    path("<uuid:id>/rotate-key/", AgentRotateKeyView.as_view(), name="agent-rotate-key"),
    path("<uuid:id>/events/", AgentEventListView.as_view(), name="agent-events"),
]