"""
apps/incidents/urls.py
=======================
Mounted at /api/v1/incidents/

GET    /api/v1/incidents/
POST   /api/v1/incidents/
GET    /api/v1/incidents/stats/
GET    /api/v1/incidents/<id>/
PATCH  /api/v1/incidents/<id>/
PATCH  /api/v1/incidents/<id>/status/
POST   /api/v1/incidents/<id>/assign/
POST   /api/v1/incidents/<id>/alerts/
DELETE /api/v1/incidents/<id>/alerts/<alert_id>/
GET    /api/v1/incidents/<id>/comments/
POST   /api/v1/incidents/<id>/comments/
GET    /api/v1/incidents/<id>/history/
"""

from django.urls import path
from .views import (
    IncidentListCreateView,
    IncidentStatsView,
    IncidentDetailView,
    IncidentStatusUpdateView,
    IncidentAssignView,
    IncidentAlertView,
    IncidentCommentView,
    IncidentHistoryView,
)

urlpatterns = [
    path("", IncidentListCreateView.as_view(), name="incident-list-create"),
    path("stats/", IncidentStatsView.as_view(), name="incident-stats"),
    path("<uuid:id>/", IncidentDetailView.as_view(), name="incident-detail"),
    path("<uuid:id>/status/", IncidentStatusUpdateView.as_view(), name="incident-status"),
    path("<uuid:id>/assign/", IncidentAssignView.as_view(), name="incident-assign"),
    path("<uuid:id>/alerts/", IncidentAlertView.as_view(), name="incident-alerts"),
    path("<uuid:id>/alerts/<uuid:alert_id>/", IncidentAlertView.as_view(), name="incident-alert-remove"),
    path("<uuid:id>/comments/", IncidentCommentView.as_view(), name="incident-comments"),
    path("<uuid:id>/history/", IncidentHistoryView.as_view(), name="incident-history"),
]