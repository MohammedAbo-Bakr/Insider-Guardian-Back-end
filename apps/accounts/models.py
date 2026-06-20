"""
apps/accounts/models.py
========================
Custom User model with role-based access control (RBAC).

Design decisions:
  - Extends AbstractBaseUser + PermissionsMixin for full Django auth integration
  - Role is a single CharField (not a separate FK) — simpler for a SOC tool
    where roles are fixed and few (admin / senior_analyst / analyst / viewer)
  - Permissions are derived from the role at runtime via AnalystRole.PERMISSIONS
    (no DB permission rows needed)
  - last_login_ip tracked for audit purposes
  - is_active = False soft-deletes users without breaking FK references
"""

import uuid
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.db import models

from apps.common.constants import AnalystRole
from apps.common.mixins import TimestampMixin


# ---------------------------------------------------------------------------
# Custom Manager
# ---------------------------------------------------------------------------

class UserManager(BaseUserManager):

    def create_user(self, email: str, password: str = None, **extra_fields):
        if not email:
            raise ValueError("Email is required.")
        email = self.normalize_email(email)
        extra_fields.setdefault("role", AnalystRole.ANALYST)
        extra_fields.setdefault("is_active", True)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email: str, password: str, **extra_fields):
        extra_fields["role"] = AnalystRole.ADMIN
        extra_fields["is_staff"] = True
        extra_fields["is_superuser"] = True
        return self.create_user(email, password, **extra_fields)


# ---------------------------------------------------------------------------
# User Model
# ---------------------------------------------------------------------------

class User(AbstractBaseUser, PermissionsMixin, TimestampMixin):
    """
    Central analyst/admin user for the InsiderGuardian SOC platform.

    Authentication: email + password → JWT access/refresh tokens
    Authorization:  role field → permissions checked via has_analyst_permission()
    """

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False,
    )

    # Override PermissionsMixin fields to avoid reverse accessor clash
    # with Django's built-in auth.User model
    groups = models.ManyToManyField(
        "auth.Group",
        verbose_name="groups",
        blank=True,
        related_name="insiderguardian_users",
        help_text="The groups this user belongs to.",
    )
    user_permissions = models.ManyToManyField(
        "auth.Permission",
        verbose_name="user permissions",
        blank=True,
        related_name="insiderguardian_users",
        help_text="Specific permissions for this user.",
    )

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------
    email = models.EmailField(
        unique=True,
        db_index=True,
        help_text="Used as the login username.",
    )
    first_name = models.CharField(max_length=100, blank=True)
    last_name = models.CharField(max_length=100, blank=True)

    # ------------------------------------------------------------------
    # Role & Access
    # ------------------------------------------------------------------
    role = models.CharField(
        max_length=20,
        choices=AnalystRole.CHOICES,
        default=AnalystRole.ANALYST,
        db_index=True,
        help_text="Determines what actions this analyst can perform.",
    )

    is_active = models.BooleanField(
        default=True,
        help_text="Soft-delete: set False instead of deleting the user.",
    )
    is_staff = models.BooleanField(
        default=False,
        help_text="Allows access to Django admin panel.",
    )

    # ------------------------------------------------------------------
    # Audit / Tracking
    # ------------------------------------------------------------------
    last_login_ip = models.GenericIPAddressField(
        null=True,
        blank=True,
        help_text="IP address of the most recent successful login.",
    )
    failed_login_count = models.PositiveSmallIntegerField(
        default=0,
        help_text="Consecutive failed login attempts. Reset on success.",
    )
    last_failed_login_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    # ------------------------------------------------------------------
    # Auth configuration
    # ------------------------------------------------------------------
    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["first_name", "last_name"]

    objects = UserManager()

    class Meta:
        db_table = "accounts_user"
        verbose_name = "User"
        verbose_name_plural = "Users"
        ordering = ["email"]

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def full_name(self) -> str:
        name = f"{self.first_name} {self.last_name}".strip()
        return name or self.email

    @property
    def is_admin(self) -> bool:
        return self.role == AnalystRole.ADMIN

    @property
    def permissions_list(self) -> list[str]:
        """Returns all permission strings granted by this user's role."""
        return AnalystRole.PERMISSIONS.get(self.role, [])

    # ------------------------------------------------------------------
    # Permission check
    # ------------------------------------------------------------------

    def has_analyst_permission(self, permission: str) -> bool:
        """
        Check if this user's role grants the given permission string.

        Usage:
            if request.user.has_analyst_permission("issue_commands"):
                ...
        """
        if not self.is_active:
            return False
        if self.is_admin or self.is_superuser:
            return True
        return permission in self.permissions_list

    def __str__(self):
        return f"{self.full_name} <{self.email}> [{self.role}]"


# ---------------------------------------------------------------------------
# User Activity Log (lightweight — full audit is in apps.audit)
# ---------------------------------------------------------------------------

class UserSession(TimestampMixin):
    """
    Tracks active JWT refresh tokens per user.
    Allows listing active sessions and revoking them individually.
    (Token blacklisting is handled by simplejwt; this adds session metadata.)
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="sessions",
    )
    refresh_token_jti = models.CharField(
        max_length=255,
        unique=True,
        db_index=True,
        help_text="JWT ID (jti) of the refresh token for this session.",
    )
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)
    last_used_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "accounts_user_session"
        verbose_name = "User Session"
        verbose_name_plural = "User Sessions"
        ordering = ["-created_at"]

    def __str__(self):
        return f"Session({self.user.email}, active={self.is_active})"