"""
apps/alerts/serializers.py
===========================
Serializers for alert list, detail, and status update.
"""

from rest_framework import serializers
from apps.common.constants import AlertStatus
from .models import Alert


class AlertListSerializer(serializers.ModelSerializer):
    """Lightweight serializer for paginated alert list."""
    agent_name = serializers.CharField(source="agent.name", read_only=True)
    agent_hostname = serializers.CharField(source="agent.hostname", read_only=True)
    reviewed_by_email = serializers.SerializerMethodField()

    class Meta:
        model = Alert
        fields = [
            "id", "alert_type", "severity", "status", "title",
            "agent_id", "agent_name", "agent_hostname",
            "mitre_technique_id", "mitre_technique_name", "mitre_tactic_names",
            "is_duplicate", "incident_id",
            "reviewed_by_email", "detected_at", "created_at",
        ]
        read_only_fields = fields

    def get_reviewed_by_email(self, obj):
        return obj.reviewed_by.email if obj.reviewed_by else None


class AlertDetailSerializer(serializers.ModelSerializer):
    """Full alert detail including all context fields."""
    agent_name = serializers.CharField(source="agent.name", read_only=True)
    agent_hostname = serializers.CharField(source="agent.hostname", read_only=True)
    reviewed_by_email = serializers.SerializerMethodField()
    duplicate_of_id = serializers.UUIDField(source="duplicate_of.id", read_only=True, default=None)
    mitre_context = serializers.SerializerMethodField()

    class Meta:
        model = Alert
        fields = [
            "id", "alert_type", "severity", "status", "title", "description",
            "agent_id", "agent_name", "agent_hostname",
            # Process
            "process_name", "process_id", "process_path",
            "parent_process_name", "parent_process_id",
            "command_line", "user_account",
            # File
            "file_path", "file_hash",
            # Network
            "source_ip", "source_port",
            "destination_ip", "destination_port", "protocol",
            # MITRE
            "mitre_technique_id", "mitre_technique_name",
            "mitre_tactic_names", "mitre_context",
            # Dedup
            "is_duplicate", "duplicate_of_id",
            # Incident
            "incident_id",
            # Review
            "reviewed_by_email", "reviewed_at", "analyst_notes",
            # Raw
            "raw_data",
            "detected_at", "created_at", "updated_at",
        ]
        read_only_fields = fields

    def get_reviewed_by_email(self, obj):
        return obj.reviewed_by.email if obj.reviewed_by else None

    def get_mitre_context(self, obj):
        """Inline MITRE technique detail for the detail view."""
        if not obj.mitre_technique_id:
            return None
        try:
            from apps.mitre.utils import get_technique
            technique = get_technique(obj.mitre_technique_id)
            if not technique:
                return None
            return {
                "technique_id": technique.technique_id,
                "technique_name": technique.name,
                "tactic_names": technique.tactic_names,
                "detection": technique.detection,
                "url": technique.url,
            }
        except Exception:
            return None


class AlertStatusUpdateSerializer(serializers.Serializer):
    """Used by analysts to update alert status and add notes."""
    status = serializers.ChoiceField(choices=AlertStatus.CHOICES)
    analyst_notes = serializers.CharField(required=False, allow_blank=True, default="")

    def validate_status(self, value):
        # NEW status cannot be set manually — only by the system
        if value == AlertStatus.NEW:
            raise serializers.ValidationError(
                "Cannot manually set status back to 'new'."
            )
        return value