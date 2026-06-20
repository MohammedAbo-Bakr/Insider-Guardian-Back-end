"""
apps/accounts/urls.py
======================
All accounts endpoints in one file.

Auth (no admin role required):
  POST   /api/v1/auth/login/
  POST   /api/v1/auth/logout/
  POST   /api/v1/auth/token/refresh/
  GET    /api/v1/auth/profile/
  PATCH  /api/v1/auth/profile/
  POST   /api/v1/auth/change-password/
  GET    /api/v1/auth/roles/
  GET    /api/v1/auth/sessions/
  DELETE /api/v1/auth/sessions/<id>/

User management (admin only):
  GET    /api/v1/users/
  POST   /api/v1/users/
  GET    /api/v1/users/<id>/
  PATCH  /api/v1/users/<id>/
  DELETE /api/v1/users/<id>/
"""

from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView

from .views import (
    LoginView,
    LogoutView,
    ProfileView,
    ChangePasswordView,
    RoleListView,
    SessionListView,
    SessionRevokeView,
    UserListCreateView,
    UserDetailView,
)

# Auth endpoints
auth_patterns = [
    path("auth/login/", LoginView.as_view(), name="auth-login"),
    path("auth/logout/", LogoutView.as_view(), name="auth-logout"),
    path("auth/token/refresh/", TokenRefreshView.as_view(), name="auth-token-refresh"),
    path("auth/profile/", ProfileView.as_view(), name="auth-profile"),
    path("auth/change-password/", ChangePasswordView.as_view(), name="auth-change-password"),
    path("auth/roles/", RoleListView.as_view(), name="auth-roles"),
    path("auth/sessions/", SessionListView.as_view(), name="auth-sessions"),
    path("auth/sessions/<uuid:session_id>/", SessionRevokeView.as_view(), name="auth-session-revoke"),
]

# User management endpoints
user_patterns = [
    path("users/", UserListCreateView.as_view(), name="user-list-create"),
    path("users/<uuid:id>/", UserDetailView.as_view(), name="user-detail"),
]

urlpatterns = auth_patterns + user_patterns