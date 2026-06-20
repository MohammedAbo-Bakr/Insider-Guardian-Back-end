"""
apps/mitre/models.py
=====================
MITRE ATT&CK framework reference data.

Three models:
  MitreTactic     → The 14 tactics (e.g. TA0001 - Initial Access)
  MitreTechnique  → Techniques + sub-techniques (e.g. T1059, T1059.001)
  MitreGroup      → Threat actor groups that use techniques (e.g. APT29)

This data is READ-ONLY at runtime — loaded once via:
  python manage.py load_mitre_data

Alerts reference MitreTechnique via the mitre_technique_id field.
"""

import uuid
from django.db import models
from apps.common.mixins import TimestampMixin


class MitreTactic(TimestampMixin):
    """
    The 14 MITRE ATT&CK tactics — the "why" of an attack.
    Example: TA0001 - Initial Access, TA0002 - Execution
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    tactic_id = models.CharField(
        max_length=10,
        unique=True,
        db_index=True,
        help_text="MITRE tactic ID, e.g. TA0001",
    )
    name = models.CharField(
        max_length=100,
        help_text="e.g. Initial Access",
    )
    short_name = models.CharField(
        max_length=50,
        help_text="Snake_case name used in ATT&CK Navigator, e.g. initial-access",
    )
    description = models.TextField(blank=True)
    url = models.URLField(
        blank=True,
        help_text="Link to MITRE ATT&CK page for this tactic.",
    )

    class Meta:
        db_table = "mitre_tactic"
        verbose_name = "MITRE Tactic"
        verbose_name_plural = "MITRE Tactics"
        ordering = ["tactic_id"]

    def __str__(self):
        return f"{self.tactic_id} - {self.name}"


class MitreTechnique(TimestampMixin):
    """
    MITRE ATT&CK techniques and sub-techniques.

    Examples:
      T1059        → Command and Scripting Interpreter  (technique)
      T1059.001    → PowerShell                         (sub-technique)

    Sub-techniques have a non-null parent field pointing to the
    parent technique.

    Alerts store mitre_technique_id as a CharField (e.g. "T1059.001").
    Use MitreTechnique.objects.get(technique_id="T1059.001") to enrich.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    technique_id = models.CharField(
        max_length=15,
        unique=True,
        db_index=True,
        help_text="e.g. T1059 or T1059.001",
    )
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    url = models.URLField(blank=True)

    # Sub-technique relationship
    parent = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="sub_techniques",
        help_text="Parent technique for sub-techniques. Null for top-level techniques.",
    )

    # Tactic(s) this technique belongs to (many-to-many — one technique can span tactics)
    tactics = models.ManyToManyField(
        MitreTactic,
        related_name="techniques",
        blank=True,
    )

    # Detection and mitigation hints (useful for analyst context)
    detection = models.TextField(
        blank=True,
        help_text="MITRE detection guidance for this technique.",
    )
    platforms = models.JSONField(
        default=list,
        blank=True,
        help_text="List of platforms this technique targets, e.g. ['Windows', 'Linux']",
    )

    class Meta:
        db_table = "mitre_technique"
        verbose_name = "MITRE Technique"
        verbose_name_plural = "MITRE Techniques"
        ordering = ["technique_id"]

    @property
    def is_sub_technique(self) -> bool:
        return self.parent is not None

    @property
    def tactic_names(self) -> list:
        return list(self.tactics.values_list("name", flat=True))

    def __str__(self):
        return f"{self.technique_id} - {self.name}"


class MitreGroup(TimestampMixin):
    """
    MITRE ATT&CK threat actor groups.
    Example: G0016 - APT29 (Cozy Bear)

    Links to the techniques they are known to use.
    Useful for enriching alerts with threat actor context.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    group_id = models.CharField(
        max_length=10,
        unique=True,
        db_index=True,
        help_text="MITRE group ID, e.g. G0016",
    )
    name = models.CharField(max_length=200)
    aliases = models.JSONField(
        default=list,
        blank=True,
        help_text="List of known aliases, e.g. ['Cozy Bear', 'The Dukes']",
    )
    description = models.TextField(blank=True)
    url = models.URLField(blank=True)

    techniques = models.ManyToManyField(
        MitreTechnique,
        related_name="groups",
        blank=True,
        help_text="Techniques this group is known to use.",
    )

    class Meta:
        db_table = "mitre_group"
        verbose_name = "MITRE Group"
        verbose_name_plural = "MITRE Groups"
        ordering = ["group_id"]

    def __str__(self):
        return f"{self.group_id} - {self.name}"