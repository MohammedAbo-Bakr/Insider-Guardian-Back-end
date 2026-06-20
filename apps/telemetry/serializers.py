"""
apps/telemetry/serializers.py
==============================
Serializers for telemetry requests and snapshots.
"""

from rest_framework import serializers
from apps.common.constants import TelemetryType
from .models import TelemetryRequest, TelemetrySnapshot


class TelemetryRequestSerializer(serializers.ModelSerializer):
    agent_name = serializers.CharField(source="agent.name", read_only=True)
    requested_by_email = serializers.SerializerMethodField()

    class Meta:
        model = TelemetryRequest
        fields = [
            "id", "telemetry_type", "status",
            "agent_id", "agent_name",
            "requested_by_email",
            "incident_id", "command_id",
            "fulfilled_at", "created_at",
        ]
        read_only_fields = fields

    def get_requested_by_email(self, obj):
        return obj.requested_by.email if obj.requested_by else "system"


class TelemetryRequestCreateSerializer(serializers.Serializer):
    agent_id = serializers.UUIDField()
    telemetry_type = serializers.ChoiceField(choices=TelemetryType.CHOICES)
    incident_id = serializers.UUIDField(required=False, allow_null=True, default=None)


class TelemetrySnapshotListSerializer(serializers.ModelSerializer):
    """Lightweight list view — excludes the heavy data field."""
    agent_name = serializers.CharField(source="agent.name", read_only=True)

    class Meta:
        model = TelemetrySnapshot
        fields = [
            "id", "telemetry_type",
            "agent_id", "agent_name",
            "record_count", "is_expired",
            "collected_at", "expires_at", "created_at",
        ]
        read_only_fields = fields


class TelemetrySnapshotDetailSerializer(serializers.ModelSerializer):
    """Full detail including the data payload."""
    agent_name = serializers.CharField(source="agent.name", read_only=True)
    is_expired = serializers.BooleanField(read_only=True)

    class Meta:
        model = TelemetrySnapshot
        fields = [
            "id", "telemetry_type",
            "agent_id", "agent_name",
            "data", "record_count",
            "is_expired", "collected_at",
            "expires_at", "created_at",
        ]
        read_only_fields = fields