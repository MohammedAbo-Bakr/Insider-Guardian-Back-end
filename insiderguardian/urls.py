"""
InsiderGuardian – Central URL Configuration
=============================================
All REST API endpoints are under /api/v1/
WebSocket endpoints are handled by asgi.py + routing.py

Full URL map:
  /api/v1/auth/          → accounts app   (login, logout, token refresh, profile)
  /api/v1/users/         → accounts app   (user & role management)
  /api/v1/agents/        → agents app     (agent registry & management)
  /api/v1/alerts/        → alerts app     (alert list, detail, review)
  /api/v1/incidents/     → incidents app  (incident lifecycle)
  /api/v1/response/      → response app   (command queue & dispatch)
  /api/v1/playbooks/     → playbooks app  (automated response workflows)
  /api/v1/telemetry/     → telemetry app  (on-demand telemetry)
  /api/v1/audit/         → audit app      (analyst action logs)
  /api/v1/mitre/         → mitre app      (MITRE ATT&CK reference, read-only)
  /api/v1/dashboard/     → dashboard app  (REST fallback stats for React)

  /admin/                → Django admin panel
"""

from django.contrib import admin
from django.urls import path, include

API_PREFIX = "api/v1/"

urlpatterns = [
    # Django admin
    path("admin/", admin.site.urls),

    # Accounts — auth + user management
    path(API_PREFIX, include("apps.accounts.urls")),

    # Agent registry & management (REST – not WebSocket)
    path(API_PREFIX + "agents/", include("apps.agents.urls")),

    # Alerts
    path(API_PREFIX + "alerts/", include("apps.alerts.urls")),

    # Incidents
    path(API_PREFIX + "incidents/", include("apps.incidents.urls")),

    # Response commands
    path(API_PREFIX + "response/", include("apps.response.urls")),

    # Playbooks
    path(API_PREFIX + "playbooks/", include("apps.playbooks.urls")),

    # Telemetry
    path(API_PREFIX + "telemetry/", include("apps.telemetry.urls")),

    # Audit logs
    path(API_PREFIX + "audit/", include("apps.audit.urls")),

    # MITRE ATT&CK reference (read-only)
    path(API_PREFIX + "mitre/", include("apps.mitre.urls")),

    # Dashboard REST fallback (for initial page load / historical data)
    path(API_PREFIX + "dashboard/", include("apps.dashboard.urls")),
]