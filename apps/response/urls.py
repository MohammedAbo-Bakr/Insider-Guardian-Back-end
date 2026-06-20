"""
apps/response/urls.py
======================
Mounted at /api/v1/response/

GET    /api/v1/response/commands/
POST   /api/v1/response/commands/
GET    /api/v1/response/commands/stats/
GET    /api/v1/response/commands/<id>/
POST   /api/v1/response/commands/<id>/cancel/
"""

from django.urls import path
from .views import (
    CommandListCreateView,
    CommandStatsView,
    CommandDetailView,
    CommandCancelView,
)

urlpatterns = [
    path("commands/", CommandListCreateView.as_view(), name="command-list-create"),
    path("commands/stats/", CommandStatsView.as_view(), name="command-stats"),
    path("commands/<uuid:id>/", CommandDetailView.as_view(), name="command-detail"),
    path("commands/<uuid:id>/cancel/", CommandCancelView.as_view(), name="command-cancel"),
]