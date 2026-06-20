"""
apps/alerts/urls.py
====================
Mounted at /api/v1/alerts/

GET    /api/v1/alerts/              → list alerts
GET    /api/v1/alerts/stats/        → counts by status/severity
GET    /api/v1/alerts/<id>/         → alert detail
PATCH  /api/v1/alerts/<id>/status/  → update status
"""

from django.urls import path
from .views import (
    AlertListView,
    AlertDetailView,
    AlertStatusUpdateView,
    AlertStatsView,
)

urlpatterns = [
    path("", AlertListView.as_view(), name="alert-list"),
    path("stats/", AlertStatsView.as_view(), name="alert-stats"),
    path("<uuid:id>/", AlertDetailView.as_view(), name="alert-detail"),
    path("<uuid:id>/status/", AlertStatusUpdateView.as_view(), name="alert-status-update"),
]