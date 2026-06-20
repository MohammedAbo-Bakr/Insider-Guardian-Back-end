"""
apps/playbooks/serializers.py
==============================
Serializers for playbook management.
"""

from rest_framework import serializers
from apps.common.constants import PlaybookTrigger, CommandType
from .models import Playbook, PlaybookStep, PlaybookRun, PlaybookStepResult


class PlaybookStepSerializer(serializers.ModelSerializer):
    class Meta:
        model = PlaybookStep
        fields = [
            "id", "order", "name", "command_type",
            "parameters", "timeout_seconds", "allow_failure",
        ]


class PlaybookStepCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = PlaybookStep
        fields = [
            "order", "name", "command_type",
            "parameters", "timeout_seconds", "allow_failure",
        ]

    def validate_command_type(self, value):
        valid = [c[0] for c in CommandType.CHOICES]
        if value not in valid:
            raise serializers.ValidationError(f"Invalid command_type. Valid: {valid}")
        return value


class PlaybookListSerializer(serializers.ModelSerializer):
    step_count = serializers.IntegerField(read_only=True)
    created_by_email = serializers.SerializerMethodField()

    class Meta:
        model = Playbook
        fields = [
            "id", "name", "description", "trigger",
            "is_active", "stop_on_failure",
            "step_count", "created_by_email",
            "created_at", "updated_at",
        ]
        read_only_fields = fields

    def get_created_by_email(self, obj):
        return obj.created_by.email if obj.created_by else None


class PlaybookDetailSerializer(serializers.ModelSerializer):
    steps = PlaybookStepSerializer(many=True, read_only=True)
    step_count = serializers.IntegerField(read_only=True)
    created_by_email = serializers.SerializerMethodField()

    class Meta:
        model = Playbook
        fields = [
            "id", "name", "description", "trigger", "conditions",
            "is_active", "stop_on_failure",
            "steps", "step_count", "created_by_email",
            "created_at", "updated_at",
        ]
        read_only_fields = fields

    def get_created_by_email(self, obj):
        return obj.created_by.email if obj.created_by else None


class PlaybookCreateSerializer(serializers.Serializer):
    """Create a playbook with its steps in one request."""
    name = serializers.CharField(max_length=200)
    description = serializers.CharField(required=False, allow_blank=True, default="")
    trigger = serializers.ChoiceField(choices=PlaybookTrigger.CHOICES)
    conditions = serializers.DictField(required=False, default=dict)
    is_active = serializers.BooleanField(default=True)
    stop_on_failure = serializers.BooleanField(default=True)
    steps = PlaybookStepCreateSerializer(many=True, required=False, default=list)

    def validate_steps(self, steps):
        orders = [s["order"] for s in steps]
        if len(orders) != len(set(orders)):
            raise serializers.ValidationError("Step order values must be unique.")
        return steps

    def create(self, validated_data):
        steps_data = validated_data.pop("steps", [])
        playbook = Playbook.objects.create(**validated_data)
        for step_data in sorted(steps_data, key=lambda s: s["order"]):
            PlaybookStep.objects.create(playbook=playbook, **step_data)
        return playbook


class PlaybookUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = Playbook
        fields = [
            "name", "description", "trigger",
            "conditions", "is_active", "stop_on_failure",
        ]


class PlaybookTriggerSerializer(serializers.Serializer):
    """Used to manually trigger a playbook via REST."""
    agent_id = serializers.UUIDField()


class PlaybookStepResultSerializer(serializers.ModelSerializer):
    step_name = serializers.CharField(source="step.name", read_only=True, default="")
    step_order = serializers.IntegerField(source="step.order", read_only=True, default=0)

    class Meta:
        model = PlaybookStepResult
        fields = [
            "id", "step_name", "step_order", "status",
            "output", "error_message",
            "command_id", "started_at", "completed_at",
        ]
        read_only_fields = fields


class PlaybookRunSerializer(serializers.ModelSerializer):
    playbook_name = serializers.CharField(source="playbook.name", read_only=True)
    target_agent_name = serializers.CharField(source="target_agent.name", read_only=True, default="")
    triggered_by_email = serializers.SerializerMethodField()
    step_results = PlaybookStepResultSerializer(many=True, read_only=True)
    duration_seconds = serializers.FloatField(read_only=True)

    class Meta:
        model = PlaybookRun
        fields = [
            "id", "playbook_name", "status", "trigger_type",
            "target_agent_name",
            "triggered_by_alert_id",
            "triggered_by_incident_id",
            "triggered_by_email",
            "step_results", "duration_seconds",
            "started_at", "completed_at", "error_message",
        ]
        read_only_fields = fields

    def get_triggered_by_email(self, obj):
        return obj.triggered_by_user.email if obj.triggered_by_user else "auto"