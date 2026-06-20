"""
apps/mitre/urls.py
===================
All MITRE ATT&CK reference endpoints — read-only.
Mounted at: /api/v1/mitre/

GET /api/v1/mitre/tactics/
GET /api/v1/mitre/techniques/
GET /api/v1/mitre/techniques/<technique_id>/
GET /api/v1/mitre/groups/
GET /api/v1/mitre/groups/<group_id>/
GET /api/v1/mitre/search/?q=<query>
"""

from django.urls import path
from .views import (
    MitreTacticListView,
    MitreTechniqueListView,
    MitreTechniqueDetailView,
    MitreGroupListView,
    MitreGroupDetailView,
    MitreSearchView,
)

urlpatterns = [
    path("tactics/", MitreTacticListView.as_view(), name="mitre-tactic-list"),
    path("techniques/", MitreTechniqueListView.as_view(), name="mitre-technique-list"),
    path("techniques/<str:technique_id>/", MitreTechniqueDetailView.as_view(), name="mitre-technique-detail"),
    path("groups/", MitreGroupListView.as_view(), name="mitre-group-list"),
    path("groups/<str:group_id>/", MitreGroupDetailView.as_view(), name="mitre-group-detail"),
    path("search/", MitreSearchView.as_view(), name="mitre-search"),
]