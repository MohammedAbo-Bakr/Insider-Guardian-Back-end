"""
apps/response/serializers.py
=============================
Serializers for command queue management.
"""

from rest_framework import serializers
from apps.common.constants import CommandType, CommandStatus
from .models import Command


class CommandListSerializer(serializers.ModelSerializer):
    agent_name       = serializers.CharField(source="agent.name", read_only=True)
    issued_by_email  = serializers.SerializerMethodField()
    duration_seconds = serializers.FloatField(read_only=True)

    class Meta:
        model  = Command
        fields = [
            "id", "command_type", "status",
            "agent_id", "agent_name",
            "issued_by_email", "reason",
            "incident_id", "alert_id",
            "dispatched_at", "completed_at", "duration_seconds",
            "created_at",
        ]
        read_only_fields = fields

    def get_issued_by_email(self, obj):
        return obj.issued_by.email if obj.issued_by else None


class CommandDetailSerializer(serializers.ModelSerializer):
    agent_name       = serializers.CharField(source="agent.name", read_only=True)
    issued_by_email  = serializers.SerializerMethodField()
    duration_seconds = serializers.FloatField(read_only=True)
    is_terminal      = serializers.BooleanField(read_only=True)

    class Meta:
        model  = Command
        fields = [
            "id", "command_type", "parameters", "status",
            "agent_id", "agent_name",
            "issued_by_email", "reason",
            "incident_id", "alert_id",
            "output", "error_message", "exit_code",
            "is_terminal", "duration_seconds",
            "dispatched_at", "acknowledged_at",
            "completed_at", "timeout_at",
            "created_at", "updated_at",
        ]
        read_only_fields = fields

    def get_issued_by_email(self, obj):
        return obj.issued_by.email if obj.issued_by else None


class CommandCreateSerializer(serializers.Serializer):
    agent_id     = serializers.UUIDField()
    command_type = serializers.ChoiceField(choices=CommandType.CHOICES)
    parameters   = serializers.DictField(required=False, default=dict)
    reason       = serializers.CharField(required=False, allow_blank=True, default="")
    incident_id  = serializers.UUIDField(required=False, allow_null=True, default=None)
    alert_id     = serializers.UUIDField(required=False, allow_null=True, default=None)

    def validate(self, attrs):
        command_type = attrs["command_type"]
        parameters   = attrs.get("parameters", {})
        required     = COMMAND_REQUIRED_PARAMS.get(command_type, [])
        missing      = [p for p in required if p not in parameters]
        if missing:
            raise serializers.ValidationError(
                {"parameters": f"Missing required parameters for {command_type}: {missing}"}
            )
        return attrs


# Required parameters per command type
# Commands supported by the agent are marked with (agent)
# Commands backend-only are marked with (backend only)
COMMAND_REQUIRED_PARAMS = {
    # Agent supported
    "kill_process":            ["pid"],            # (agent)
    "delete_file":             ["path"],           # (agent) — note: agent uses "path" not "file_path"
    "quarantine_file":         ["path"],           # (agent) — note: agent uses "path" not "file_path"
    "block_ip":                ["ip"],             # (agent)
    "unblock_ip":              ["ip"],             # (agent)
    "block_domain":            ["domain"],         # (agent)
    "kill_connections_by_ip":  ["ip"],             # (agent)
    "isolate_host":            [],                 # (agent) no required params
    "unisolate_host":          [],                 # (agent) no required params
    "reboot_machine":          [],                 # (agent) delay_seconds is optional
    "logoff_user":             [],                 # (agent) session_id is optional

    # Backend only — agent may add later
    "suspend_process":         ["pid"],
    "get_file_hash":           ["file_path"],
    "disable_user":            ["username"],
    "enable_user":             ["username"],
    "collect_telemetry":       ["telemetry_type"],
    "restart_agent":           [],
    "update_agent":            [],
}