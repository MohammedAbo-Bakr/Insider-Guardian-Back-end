"""
apps/playbooks/urls.py
=======================
Mounted at /api/v1/playbooks/
"""

from django.urls import path
from .views import (
    PlaybookListCreateView,
    PlaybookDetailView,
    PlaybookTriggerView,
    PlaybookRunListView,
    PlaybookRunDetailView,
    PlaybookStepView,
)

urlpatterns = [
    path("", PlaybookListCreateView.as_view(), name="playbook-list-create"),
    path("runs/<uuid:run_id>/", PlaybookRunDetailView.as_view(), name="playbook-run-detail"),
    path("<uuid:id>/", PlaybookDetailView.as_view(), name="playbook-detail"),
    path("<uuid:id>/trigger/", PlaybookTriggerView.as_view(), name="playbook-trigger"),
    path("<uuid:id>/runs/", PlaybookRunListView.as_view(), name="playbook-runs"),
    path("<uuid:id>/steps/", PlaybookStepView.as_view(), name="playbook-step-create"),
    path("<uuid:id>/steps/<uuid:step_id>/", PlaybookStepView.as_view(), name="playbook-step-delete"),
]