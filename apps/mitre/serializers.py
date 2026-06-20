"""
apps/mitre/serializers.py
==========================
Read-only serializers for MITRE ATT&CK reference data.
All endpoints are GET only — no write serializers needed.
"""

from rest_framework import serializers
from .models import MitreTactic, MitreTechnique, MitreGroup


class MitreTacticSerializer(serializers.ModelSerializer):
    class Meta:
        model = MitreTactic
        fields = [
            "id",
            "tactic_id",
            "name",
            "short_name",
            "description",
            "url",
        ]


class MitreTechniqueListSerializer(serializers.ModelSerializer):
    """Lightweight serializer for list views — no sub-techniques nested."""

    is_sub_technique = serializers.BooleanField(read_only=True)
    tactic_names = serializers.ListField(child=serializers.CharField(), read_only=True)
    parent_id = serializers.CharField(source="parent.technique_id", read_only=True, default=None)

    class Meta:
        model = MitreTechnique
        fields = [
            "id",
            "technique_id",
            "name",
            "is_sub_technique",
            "parent_id",
            "tactic_names",
            "platforms",
            "url",
        ]


class MitreTechniqueDetailSerializer(serializers.ModelSerializer):
    """Full detail serializer — includes description, detection, sub-techniques."""

    is_sub_technique = serializers.BooleanField(read_only=True)
    tactic_names = serializers.ListField(child=serializers.CharField(), read_only=True)
    parent = MitreTechniqueListSerializer(read_only=True)
    sub_techniques = MitreTechniqueListSerializer(many=True, read_only=True)
    tactics = MitreTacticSerializer(many=True, read_only=True)

    class Meta:
        model = MitreTechnique
        fields = [
            "id",
            "technique_id",
            "name",
            "description",
            "detection",
            "platforms",
            "url",
            "is_sub_technique",
            "parent",
            "sub_techniques",
            "tactics",
            "tactic_names",
        ]


class MitreGroupSerializer(serializers.ModelSerializer):
    techniques = MitreTechniqueListSerializer(many=True, read_only=True)

    class Meta:
        model = MitreGroup
        fields = [
            "id",
            "group_id",
            "name",
            "aliases",
            "description",
            "url",
            "techniques",
        ]


class MitreTechniqueInlineSerializer(serializers.ModelSerializer):
    """
    Minimal serializer used when embedding a technique reference
    inside an alert or incident serializer.
    """
    class Meta:
        model = MitreTechnique
        fields = ["technique_id", "name", "url"]