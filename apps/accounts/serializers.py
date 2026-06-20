"""
apps/accounts/serializers.py
=============================
Serializers for the accounts app.

CustomTokenObtainPairSerializer  → embeds role + permissions into JWT payload
UserSerializer                   → read representation of a user
UserCreateSerializer             → create a new analyst account
UserUpdateSerializer             → update profile / role
LoginSerializer                  → validates email/password for login view
ChangePasswordSerializer         → change own password
RoleSerializer                   → list available roles
UserSessionSerializer            → active session list
"""

from django.contrib.auth import authenticate
from django.contrib.auth.password_validation import validate_password
from django.utils import timezone
from rest_framework import serializers
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer

from apps.common.constants import AnalystRole
from .models import User, UserSession


# ---------------------------------------------------------------------------
# JWT – Custom claims
# ---------------------------------------------------------------------------

class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    """
    Extends the default JWT payload with:
      - user's full name
      - role
      - permissions list
    React frontend reads these from the token to build the UI.
    """

    # Tell simplejwt to use email instead of username
    username_field = "email"

    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)

        # Custom claims embedded in the JWT
        token["email"] = user.email
        token["full_name"] = user.full_name
        token["role"] = user.role
        token["permissions"] = user.permissions_list

        return token

    def validate(self, attrs):
        # Authenticate using our EmailBackend directly
        # simplejwt internal lookup does not reliably use custom backends
        from apps.accounts.backends import EmailBackend
        from rest_framework_simplejwt.exceptions import AuthenticationFailed
        from rest_framework_simplejwt.tokens import RefreshToken

        email = attrs.get("email", "")
        password = attrs.get("password", "")

        backend = EmailBackend()
        user = backend.authenticate(
            request=self.context.get("request"),
            email=email,
            password=password,
        )

        if not user:
            raise AuthenticationFailed(
                "No active account found with the given credentials"
            )

        self.user = user

        # Generate tokens
        refresh = self.get_token(user)
        data = {
            "refresh": str(refresh),
            "access": str(refresh.access_token),
        }

        # Track login IP
        request = self.context.get("request")
        if request:
            ip = self._get_ip(request)
            User.objects.filter(pk=user.pk).update(
                last_login_ip=ip,
                failed_login_count=0,
                last_failed_login_at=None,
            )

        return data

    @staticmethod
    def _get_ip(request) -> str:
        xff = request.META.get("HTTP_X_FORWARDED_FOR")
        if xff:
            return xff.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "")


# ---------------------------------------------------------------------------
# User Serializers
# ---------------------------------------------------------------------------

class UserSerializer(serializers.ModelSerializer):
    """Read-only representation of a user (used in list/detail views)."""

    full_name = serializers.CharField(read_only=True)
    permissions = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = [
            "id",
            "email",
            "first_name",
            "last_name",
            "full_name",
            "role",
            "permissions",
            "is_active",
            "last_login_ip",
            "last_login",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields

    def get_permissions(self, obj) -> list:
        return obj.permissions_list


class UserCreateSerializer(serializers.ModelSerializer):
    """
    Used by admins to create a new analyst account.
    Password is write-only and validated against Django's password validators.
    """

    password = serializers.CharField(
        write_only=True,
        required=True,
        validators=[validate_password],
        style={"input_type": "password"},
    )
    password_confirm = serializers.CharField(
        write_only=True,
        required=True,
        style={"input_type": "password"},
    )

    class Meta:
        model = User
        fields = [
            "email",
            "first_name",
            "last_name",
            "role",
            "password",
            "password_confirm",
        ]

    def validate_role(self, value):
        valid_roles = [r[0] for r in AnalystRole.CHOICES]
        if value not in valid_roles:
            raise serializers.ValidationError(f"Invalid role. Choose from: {valid_roles}")
        return value

    def validate(self, attrs):
        if attrs["password"] != attrs.pop("password_confirm"):
            raise serializers.ValidationError({"password_confirm": "Passwords do not match."})
        return attrs

    def create(self, validated_data):
        return User.objects.create_user(**validated_data)


class UserUpdateSerializer(serializers.ModelSerializer):
    """
    Used by admins to update an analyst's profile or role.
    Password is NOT changeable here — use ChangePasswordSerializer.
    """

    class Meta:
        model = User
        fields = [
            "first_name",
            "last_name",
            "role",
            "is_active",
        ]

    def validate_role(self, value):
        valid_roles = [r[0] for r in AnalystRole.CHOICES]
        if value not in valid_roles:
            raise serializers.ValidationError(f"Invalid role. Choose from: {valid_roles}")
        return value


class ProfileUpdateSerializer(serializers.ModelSerializer):
    """Used by analysts to update their own name only (not role)."""

    class Meta:
        model = User
        fields = ["first_name", "last_name"]


class ChangePasswordSerializer(serializers.Serializer):
    """Allows a logged-in user to change their own password."""

    old_password = serializers.CharField(
        write_only=True,
        required=True,
        style={"input_type": "password"},
    )
    new_password = serializers.CharField(
        write_only=True,
        required=True,
        validators=[validate_password],
        style={"input_type": "password"},
    )
    new_password_confirm = serializers.CharField(
        write_only=True,
        required=True,
        style={"input_type": "password"},
    )

    def validate_old_password(self, value):
        user = self.context["request"].user
        if not user.check_password(value):
            raise serializers.ValidationError("Current password is incorrect.")
        return value

    def validate(self, attrs):
        if attrs["new_password"] != attrs["new_password_confirm"]:
            raise serializers.ValidationError({"new_password_confirm": "Passwords do not match."})
        return attrs

    def save(self, **kwargs):
        user = self.context["request"].user
        user.set_password(self.validated_data["new_password"])
        user.save(update_fields=["password", "updated_at"])
        return user


# ---------------------------------------------------------------------------
# Role Serializer (read-only reference)
# ---------------------------------------------------------------------------

class RoleSerializer(serializers.Serializer):
    """
    Returns available roles and their permissions.
    React uses this to build role selection dropdowns.
    """
    role = serializers.CharField()
    label = serializers.CharField()
    permissions = serializers.ListField(child=serializers.CharField())

    @classmethod
    def get_all_roles(cls):
        return [
            {
                "role": role,
                "label": label,
                "permissions": AnalystRole.PERMISSIONS.get(role, []),
            }
            for role, label in AnalystRole.CHOICES
        ]


# ---------------------------------------------------------------------------
# Session Serializer
# ---------------------------------------------------------------------------

class UserSessionSerializer(serializers.ModelSerializer):
    class Meta:
        model = UserSession
        fields = [
            "id",
            "ip_address",
            "user_agent",
            "is_active",
            "last_used_at",
            "created_at",
        ]
        read_only_fields = fields