"""
apps/incidents/serializers.py
==============================
Serializers for incident management.
"""

from rest_framework import serializers
from apps.common.constants import IncidentStatus, AlertSeverity
from apps.alerts.serializers import AlertListSerializer
from .models import Incident, IncidentComment, IncidentHistory
from .services import ALLOWED_TRANSITIONS


class IncidentListSerializer(serializers.ModelSerializer):
    """Lightweight serializer for paginated incident list."""
    assigned_to_email = serializers.SerializerMethodField()
    created_by_email = serializers.SerializerMethodField()
    alert_count = serializers.IntegerField(read_only=True)

    class Meta:
        model = Incident
        fields = [
            "id", "incident_id", "title", "status", "severity",
            "assigned_to_email", "created_by_email",
            "mitre_technique_ids", "mitre_tactic_names",
            "alert_count", "first_seen", "last_seen",
            "created_at", "updated_at",
        ]
        read_only_fields = fields

    def get_assigned_to_email(self, obj):
        return obj.assigned_to.email if obj.assigned_to else None

    def get_created_by_email(self, obj):
        return obj.created_by.email if obj.created_by else None


class IncidentDetailSerializer(serializers.ModelSerializer):
    """Full incident detail with nested alerts, comments, history."""
    assigned_to_email = serializers.SerializerMethodField()
    created_by_email = serializers.SerializerMethodField()
    alert_count = serializers.IntegerField(read_only=True)
    alerts = AlertListSerializer(many=True, read_only=True)
    comments = serializers.SerializerMethodField()
    allowed_transitions = serializers.SerializerMethodField()
    affected_agent_names = serializers.SerializerMethodField()

    class Meta:
        model = Incident
        fields = [
            "id", "incident_id", "title", "description",
            "status", "severity", "severity_overridden",
            "assigned_to_email", "created_by_email",
            "mitre_technique_ids", "mitre_tactic_names",
            "alert_count", "alerts",
            "first_seen", "last_seen", "resolved_at",
            "resolution_summary",
            "affected_agent_names",
            "comments",
            "allowed_transitions",
            "created_at", "updated_at",
        ]
        read_only_fields = fields

    def get_assigned_to_email(self, obj):
        return obj.assigned_to.email if obj.assigned_to else None

    def get_created_by_email(self, obj):
        return obj.created_by.email if obj.created_by else None

    def get_comments(self, obj):
        user = self.context.get("request").user if self.context.get("request") else None
        qs = obj.comments.select_related("author")
        # Non-senior analysts can't see internal notes
        if user and not user.has_analyst_permission("manage_incidents"):
            qs = qs.filter(is_internal=False)
        return IncidentCommentSerializer(qs, many=True).data

    def get_allowed_transitions(self, obj):
        return ALLOWED_TRANSITIONS.get(obj.status, [])

    def get_affected_agent_names(self, obj):
        return list(obj.affected_agents.values_list("name", flat=True))


class IncidentCreateSerializer(serializers.Serializer):
    """Create a new incident manually."""
    title = serializers.CharField(max_length=500)
    description = serializers.CharField(required=False, allow_blank=True, default="")
    severity = serializers.ChoiceField(
        choices=AlertSeverity.CHOICES, required=False, default=AlertSeverity.MEDIUM
    )
    alert_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, default=list
    )
    assigned_to_id = serializers.UUIDField(required=False, allow_null=True, default=None)


class IncidentUpdateSerializer(serializers.ModelSerializer):
    """Update title, description, or manually override severity."""
    class Meta:
        model = Incident
        fields = ["title", "description", "severity"]

    def update(self, instance, validated_data):
        if "severity" in validated_data and validated_data["severity"] != instance.severity:
            instance.severity_overridden = True
        for attr, value in validated_data.items():
            setattr(instance, attr, value)
        instance.save()
        return instance


class IncidentStatusUpdateSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=IncidentStatus.CHOICES)
    resolution_summary = serializers.CharField(required=False, allow_blank=True, default="")


class IncidentAssignSerializer(serializers.Serializer):
    analyst_id = serializers.UUIDField(allow_null=True)


class IncidentAddAlertsSerializer(serializers.Serializer):
    alert_ids = serializers.ListField(
        child=serializers.UUIDField(), min_length=1
    )


class IncidentCommentSerializer(serializers.ModelSerializer):
    author_email = serializers.CharField(source="author.email", read_only=True, default="")
    author_name = serializers.CharField(source="author.full_name", read_only=True, default="")

    class Meta:
        model = IncidentComment
        fields = [
            "id", "content", "is_internal",
            "author_email", "author_name", "created_at",
        ]
        read_only_fields = ["id", "author_email", "author_name", "created_at"]


class IncidentCommentCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = IncidentComment
        fields = ["content", "is_internal"]


class IncidentHistorySerializer(serializers.ModelSerializer):
    changed_by_email = serializers.SerializerMethodField()

    class Meta:
        model = IncidentHistory
        fields = [
            "id", "field_name", "old_value", "new_value",
            "changed_by_email", "created_at",
        ]
        read_only_fields = fields

    def get_changed_by_email(self, obj):
        return obj.changed_by.email if obj.changed_by else "system"