"""
apps/accounts/admin.py
=======================
Django admin registration for accounts models.
"""

from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from .models import User, UserSession


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display = ["email", "full_name", "role", "is_active", "last_login", "created_at"]
    list_filter = ["role", "is_active", "is_staff"]
    search_fields = ["email", "first_name", "last_name"]
    ordering = ["email"]

    fieldsets = (
        (None, {"fields": ("email", "password")}),
        ("Personal Info", {"fields": ("first_name", "last_name")}),
        ("Role & Access", {"fields": ("role", "is_active", "is_staff", "is_superuser")}),
        ("Audit", {"fields": ("last_login_ip", "failed_login_count", "last_failed_login_at")}),
        ("Timestamps", {"fields": ("last_login", "created_at", "updated_at")}),
    )

    readonly_fields = ["last_login_ip", "failed_login_count", "last_failed_login_at",
                       "last_login", "created_at", "updated_at"]

    add_fieldsets = (
        (None, {
            "classes": ("wide",),
            "fields": ("email", "first_name", "last_name", "role", "password1", "password2"),
        }),
    )


@admin.register(UserSession)
class UserSessionAdmin(admin.ModelAdmin):
    list_display = ["user", "ip_address", "is_active", "last_used_at", "created_at"]
    list_filter = ["is_active"]
    search_fields = ["user__email", "ip_address"]
    readonly_fields = ["refresh_token_jti", "created_at", "last_used_at"]