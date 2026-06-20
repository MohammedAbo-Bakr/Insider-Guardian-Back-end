"""
apps/audit/urls.py
===================
Mounted at /api/v1/audit/

GET /api/v1/audit/       → full log (admin only)
GET /api/v1/audit/me/    → own actions (any analyst)
GET /api/v1/audit/<id>/  → single entry (admin only)
"""

from django.urls import path
from .views import AuditLogListView, AuditLogDetailView, MyAuditLogView

urlpatterns = [
    path("", AuditLogListView.as_view(), name="audit-list"),
    path("me/", MyAuditLogView.as_view(), name="audit-me"),
    path("<uuid:id>/", AuditLogDetailView.as_view(), name="audit-detail"),
]