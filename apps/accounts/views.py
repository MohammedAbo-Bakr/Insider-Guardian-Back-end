"""
apps/accounts/views.py
=======================
Views for authentication and user management.

Auth endpoints (auth_urls.py):
  POST   /api/v1/auth/login/              → obtain JWT pair
  POST   /api/v1/auth/logout/             → blacklist refresh token
  POST   /api/v1/auth/token/refresh/      → get new access token
  GET    /api/v1/auth/profile/            → current user profile
  PATCH  /api/v1/auth/profile/            → update own name
  POST   /api/v1/auth/change-password/    → change own password
  GET    /api/v1/auth/roles/              → list available roles
  GET    /api/v1/auth/sessions/           → list own active sessions
  DELETE /api/v1/auth/sessions/<id>/      → revoke a session

User management endpoints (user_urls.py — admin only):
  GET    /api/v1/users/                   → list all analysts
  POST   /api/v1/users/                   → create analyst
  GET    /api/v1/users/<id>/              → get analyst detail
  PATCH  /api/v1/users/<id>/             → update analyst profile/role
  DELETE /api/v1/users/<id>/             → deactivate analyst
"""

import logging
from django.utils import timezone
from rest_framework import status
from rest_framework.generics import (
    ListCreateAPIView,
    RetrieveUpdateDestroyAPIView,
    RetrieveUpdateAPIView,
)
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework_simplejwt.exceptions import TokenError

from apps.common.mixins import ResponseMixin, AuditableMixin
from apps.common.utils import get_client_ip
from .models import User, UserSession
from .permissions import CanManageUsers, IsSelfOrAdmin
from .serializers import (
    CustomTokenObtainPairSerializer,
    UserSerializer,
    UserCreateSerializer,
    UserUpdateSerializer,
    ProfileUpdateSerializer,
    ChangePasswordSerializer,
    RoleSerializer,
    UserSessionSerializer,
)

logger = logging.getLogger("apps.accounts")


# ===========================================================================
# AUTH VIEWS
# ===========================================================================

class LoginView(ResponseMixin, TokenObtainPairView):
    """
    POST /api/v1/auth/login/
    Authenticates analyst and returns JWT access + refresh tokens.
    Tracks failed login attempts.
    """
    permission_classes = [AllowAny]
    serializer_class = CustomTokenObtainPairSerializer

    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)

        try:
            serializer.is_valid(raise_exception=True)
        except Exception:
            # Track failed login
            email = request.data.get("email", "")
            User.objects.filter(email=email).update(
                failed_login_count=models_failed_count_increment(),
                last_failed_login_at=timezone.now(),
            )
            raise

        tokens = serializer.validated_data
        logger.info("Login success: %s from %s", request.data.get("email"), get_client_ip(request))

        return self.success_response(
            data={
                "access": tokens["access"],
                "refresh": tokens["refresh"],
            },
            message="Login successful.",
        )


def models_failed_count_increment():
    """Helper — can't do F() expression inline cleanly here."""
    from django.db.models import F
    return F("failed_login_count") + 1


class LogoutView(ResponseMixin, APIView):
    """
    POST /api/v1/auth/logout/
    Body: { "refresh": "<refresh_token>" }
    Blacklists the refresh token so it cannot be reused.
    """
    permission_classes = [IsAuthenticated]

    def post(self, request):
        refresh_token = request.data.get("refresh")
        if not refresh_token:
            return Response(
                {"success": False, "error": {"code": "missing_field", "message": "refresh token is required."}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            token = RefreshToken(refresh_token)
            token.blacklist()
            # Deactivate session record
            jti = token.get("jti")
            if jti:
                UserSession.objects.filter(refresh_token_jti=jti).update(is_active=False)
        except TokenError as e:
            logger.warning("Logout with invalid token: %s", e)

        logger.info("Logout: %s", request.user.email)
        return self.success_response(message="Logged out successfully.")


class ProfileView(ResponseMixin, RetrieveUpdateAPIView):
    """
    GET  /api/v1/auth/profile/  → current user's profile
    PATCH /api/v1/auth/profile/ → update own name only
    """
    permission_classes = [IsAuthenticated]

    def get_object(self):
        return self.request.user

    def get_serializer_class(self):
        if self.request.method in ("PATCH", "PUT"):
            return ProfileUpdateSerializer
        return UserSerializer

    def retrieve(self, request, *args, **kwargs):
        serializer = UserSerializer(request.user)
        return self.success_response(data=serializer.data)

    def update(self, request, *args, **kwargs):
        kwargs["partial"] = True
        serializer = ProfileUpdateSerializer(
            request.user, data=request.data, partial=True
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return self.success_response(
            data=UserSerializer(request.user).data,
            message="Profile updated.",
        )


class ChangePasswordView(ResponseMixin, APIView):
    """
    POST /api/v1/auth/change-password/
    Body: { old_password, new_password, new_password_confirm }
    """
    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = ChangePasswordSerializer(
            data=request.data, context={"request": request}
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        logger.info("Password changed: %s", request.user.email)
        return self.success_response(message="Password changed successfully.")


class RoleListView(ResponseMixin, APIView):
    """
    GET /api/v1/auth/roles/
    Returns all available roles with their permission sets.
    Used by React frontend to populate role selection UI.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return self.success_response(data=RoleSerializer.get_all_roles())


class SessionListView(ResponseMixin, APIView):
    """
    GET /api/v1/auth/sessions/
    Returns all active sessions for the current user.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        sessions = UserSession.objects.filter(user=request.user, is_active=True)
        serializer = UserSessionSerializer(sessions, many=True)
        return self.list_response(data=serializer.data)


class SessionRevokeView(ResponseMixin, APIView):
    """
    DELETE /api/v1/auth/sessions/<session_id>/
    Revokes a specific session (blacklists its refresh token).
    """
    permission_classes = [IsAuthenticated]

    def delete(self, request, session_id):
        try:
            session = UserSession.objects.get(
                id=session_id, user=request.user, is_active=True
            )
        except UserSession.DoesNotExist:
            return Response(
                {"success": False, "error": {"code": "not_found", "message": "Session not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        try:
            token = RefreshToken(session.refresh_token_jti)
            token.blacklist()
        except Exception:
            pass  # Already blacklisted or expired
        session.is_active = False
        session.save(update_fields=["is_active"])
        return self.success_response(message="Session revoked.")


# ===========================================================================
# USER MANAGEMENT VIEWS (admin only)
# ===========================================================================

class UserListCreateView(ResponseMixin, AuditableMixin, ListCreateAPIView):
    """
    GET  /api/v1/users/   → list all analysts (admin only)
    POST /api/v1/users/   → create new analyst (admin only)
    """
    permission_classes = [IsAuthenticated, CanManageUsers]
    queryset = User.objects.all().order_by("email")

    def get_serializer_class(self):
        if self.request.method == "POST":
            return UserCreateSerializer
        return UserSerializer

    def list(self, request, *args, **kwargs):
        qs = self.get_queryset()

        # Optional filters
        role = request.query_params.get("role")
        is_active = request.query_params.get("is_active")
        search = request.query_params.get("search")

        if role:
            qs = qs.filter(role=role)
        if is_active is not None:
            qs = qs.filter(is_active=is_active.lower() == "true")
        if search:
            qs = qs.filter(email__icontains=search) | qs.filter(first_name__icontains=search)

        serializer = UserSerializer(qs, many=True)
        return self.list_response(data=serializer.data, count=qs.count())

    def create(self, request, *args, **kwargs):
        serializer = UserCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        logger.info("User created: %s by %s", user.email, request.user.email)
        return self.created_response(
            data=UserSerializer(user).data,
            message=f"Analyst account created for {user.email}.",
        )


class UserDetailView(ResponseMixin, AuditableMixin, RetrieveUpdateDestroyAPIView):
    """
    GET    /api/v1/users/<id>/  → get analyst (admin or self)
    PATCH  /api/v1/users/<id>/  → update analyst (admin only)
    DELETE /api/v1/users/<id>/  → deactivate analyst (admin only)
    """
    queryset = User.objects.all()
    lookup_field = "id"

    def get_permissions(self):
        if self.request.method == "GET":
            return [IsAuthenticated(), IsSelfOrAdmin()]
        return [IsAuthenticated(), CanManageUsers()]

    def get_serializer_class(self):
        if self.request.method in ("PATCH", "PUT"):
            return UserUpdateSerializer
        return UserSerializer

    def retrieve(self, request, *args, **kwargs):
        user = self.get_object()
        return self.success_response(data=UserSerializer(user).data)

    def update(self, request, *args, **kwargs):
        user = self.get_object()
        serializer = UserUpdateSerializer(user, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        logger.info("User updated: %s by %s", user.email, request.user.email)
        return self.success_response(
            data=UserSerializer(user).data,
            message="User updated successfully.",
        )

    def destroy(self, request, *args, **kwargs):
        """Soft-delete: set is_active = False instead of deleting."""
        user = self.get_object()
        if user == request.user:
            return Response(
                {"success": False, "error": {"code": "cannot_self_deactivate", "message": "You cannot deactivate your own account."}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        user.is_active = False
        user.save(update_fields=["is_active", "updated_at"])
        logger.info("User deactivated: %s by %s", user.email, request.user.email)
        return self.success_response(message=f"{user.email} has been deactivated.")