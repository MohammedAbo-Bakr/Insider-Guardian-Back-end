"""
apps/accounts/permissions.py
=============================
DRF Permission classes for the InsiderGuardian RBAC system.

Usage in views:
    class CommandCreateView(CreateAPIView):
        permission_classes = [IsAuthenticated, CanIssueCommands]

All classes call user.has_analyst_permission() which resolves
from AnalystRole.PERMISSIONS in apps.common.constants.
"""

from rest_framework.permissions import BasePermission


# ---------------------------------------------------------------------------
# Base helper
# ---------------------------------------------------------------------------

class _HasPermission(BasePermission):
    """
    Generic base — subclasses just set `required_permission`.
    Keeps individual permission classes to one line each.
    """
    required_permission: str = ""

    def has_permission(self, request, view):
        return (
            request.user
            and request.user.is_authenticated
            and request.user.has_analyst_permission(self.required_permission)
        )


# ---------------------------------------------------------------------------
# Role-level shorthand permissions
# ---------------------------------------------------------------------------

class IsAdminUser(_HasPermission):
    """Only admins (full access)."""
    required_permission = "manage_users"
    message = "Only administrators can perform this action."


class IsSeniorAnalystOrAbove(BasePermission):
    """Senior analysts and admins."""
    message = "Senior Analyst role or above is required."

    def has_permission(self, request, view):
        from apps.common.constants import AnalystRole
        return (
            request.user
            and request.user.is_authenticated
            and request.user.role in (AnalystRole.ADMIN, AnalystRole.SENIOR_ANALYST)
        )


# ---------------------------------------------------------------------------
# Granular permission classes
# ---------------------------------------------------------------------------

class CanManageUsers(_HasPermission):
    required_permission = "manage_users"
    message = "You do not have permission to manage users."


class CanManageRoles(_HasPermission):
    required_permission = "manage_roles"
    message = "You do not have permission to manage roles."


class CanManageAgents(_HasPermission):
    required_permission = "manage_agents"
    message = "You do not have permission to manage agents."


class CanViewAlerts(_HasPermission):
    required_permission = "view_alerts"
    message = "You do not have permission to view alerts."


class CanReviewAlerts(_HasPermission):
    required_permission = "review_alerts"
    message = "You do not have permission to review or update alerts."


class CanManageIncidents(_HasPermission):
    required_permission = "manage_incidents"
    message = "You do not have permission to manage incidents."


class CanIssueCommands(_HasPermission):
    required_permission = "issue_commands"
    message = "You do not have permission to issue commands to agents."


class CanManagePlaybooks(_HasPermission):
    required_permission = "manage_playbooks"
    message = "You do not have permission to manage playbooks."


class CanViewAuditLogs(_HasPermission):
    required_permission = "view_audit"
    message = "You do not have permission to view audit logs."


class CanViewTelemetry(_HasPermission):
    required_permission = "view_telemetry"
    message = "You do not have permission to view telemetry data."


class CanViewDashboard(_HasPermission):
    required_permission = "view_dashboard"
    message = "You do not have permission to view the dashboard."


# ---------------------------------------------------------------------------
# Object-level permission
# ---------------------------------------------------------------------------

class IsSelfOrAdmin(BasePermission):
    """
    Allow users to view/edit their own profile.
    Admins can view/edit anyone's profile.
    """
    message = "You can only access your own profile."

    def has_object_permission(self, request, view, obj):
        return (
            request.user.is_authenticated
            and (
                obj == request.user
                or request.user.has_analyst_permission("manage_users")
            )
        )