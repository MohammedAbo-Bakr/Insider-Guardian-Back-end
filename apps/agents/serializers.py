"""
apps/agents/serializers.py
===========================
Serializers for agent registration and management.
"""

from rest_framework import serializers
from apps.common.utils import generate_agent_api_key, hash_api_key
from apps.common.constants import AgentStatus
from .models import Agent, AgentTag, AgentEvent


class AgentTagSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentTag
        fields = ["id", "name", "description", "color"]


class AgentListSerializer(serializers.ModelSerializer):
    """Lightweight serializer for the agents list view."""
    tag_names = serializers.ListField(child=serializers.CharField(), read_only=True)

    class Meta:
        model = Agent
        fields = [
            "id", "name", "hostname", "ip_address",
            "os_type", "os_version", "status",
            "last_seen", "is_active", "tag_names", "created_at",
        ]
        read_only_fields = fields


class AgentDetailSerializer(serializers.ModelSerializer):
    """Full agent detail including tags and registered_by."""
    tags = AgentTagSerializer(many=True, read_only=True)
    registered_by = serializers.SerializerMethodField()

    class Meta:
        model = Agent
        fields = [
            "id", "name", "description",
            "hostname", "ip_address", "os_type", "os_version",
            "agent_version", "architecture",
            "status", "last_seen", "connected_at",
            "is_active", "tags", "registered_by",
            "created_at", "updated_at",
        ]
        read_only_fields = fields

    def get_registered_by(self, obj):
        if obj.registered_by:
            return {"id": str(obj.registered_by.id), "email": obj.registered_by.email}
        return None


class AgentRegisterSerializer(serializers.ModelSerializer):
    """
    Used to register a new agent.
    Generates an API key, stores only the hash.
    The raw key is returned ONCE in the response — never stored.
    """
    tag_ids = serializers.ListField(
        child=serializers.UUIDField(),
        required=False,
        write_only=True,
    )

    class Meta:
        model = Agent
        fields = ["name", "description", "tag_ids"]

    def create(self, validated_data):
        tag_ids = validated_data.pop("tag_ids", [])
        raw_key = generate_agent_api_key()
        agent = Agent.objects.create(
            api_key_hash=hash_api_key(raw_key),
            registered_by=self.context["request"].user,
            **validated_data,
        )
        if tag_ids:
            agent.tags.set(AgentTag.objects.filter(id__in=tag_ids))

        # Attach raw key to instance so the view can return it
        agent._raw_api_key = raw_key
        return agent


class AgentUpdateSerializer(serializers.ModelSerializer):
    """Update agent name, description, tags, or active status."""
    tag_ids = serializers.ListField(
        child=serializers.UUIDField(),
        required=False,
        write_only=True,
    )

    class Meta:
        model = Agent
        fields = ["name", "description", "is_active", "tag_ids"]

    def update(self, instance, validated_data):
        tag_ids = validated_data.pop("tag_ids", None)
        for attr, value in validated_data.items():
            setattr(instance, attr, value)
        instance.save()
        if tag_ids is not None:
            instance.tags.set(AgentTag.objects.filter(id__in=tag_ids))
        return instance


class AgentHandshakeSerializer(serializers.Serializer):
    """
    Validates the handshake payload sent by the C++ agent on first connect.
    Used internally by the consumer — not a REST endpoint.
    Fields match what the C++ agent sends after authentication.
    """
    hostname = serializers.CharField(max_length=255, required=False, allow_blank=True)
    ip_address = serializers.IPAddressField(required=False, allow_blank=True)
    os_type = serializers.CharField(max_length=50, required=False, allow_blank=True)
    os_version = serializers.CharField(max_length=100, required=False, allow_blank=True)
    agent_version = serializers.CharField(max_length=50, required=False, allow_blank=True)
    architecture = serializers.CharField(max_length=20, required=False, allow_blank=True)


class AgentEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentEvent
        fields = ["id", "event_type", "detail", "ip_address", "created_at"]
        read_only_fields = fields


class AgentRotateKeyResponseSerializer(serializers.Serializer):
    """Shape of the response when an API key is rotated."""
    agent_id = serializers.UUIDField()
    api_key = serializers.CharField(help_text="New raw API key — store it securely, shown once.")
    message = serializers.CharField()