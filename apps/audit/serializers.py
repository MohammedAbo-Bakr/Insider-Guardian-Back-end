"""
apps/audit/serializers.py
==========================
Read-only serializer for audit log entries.
"""

from rest_framework import serializers
from .models import AuditLog


class AuditLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditLog
        fields = [
            "id",
            "user_id", "user_email", "user_role",
            "action", "model_name", "object_id",
            "description", "extra",
            "ip_address", "user_agent",
            "http_method", "http_path", "http_status_code",
            "created_at",
        ]
        read_only_fields = fields