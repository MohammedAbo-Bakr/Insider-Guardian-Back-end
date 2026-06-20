"""
apps/mitre/management/commands/load_mitre_data.py
===================================================
Management command to load MITRE ATT&CK data into the database.

Downloads the official MITRE ATT&CK Enterprise STIX JSON from GitHub
and populates MitreTactic, MitreTechnique, and MitreGroup tables.

Usage:
  python manage.py load_mitre_data
  python manage.py load_mitre_data --clear   ← wipe and reload
  python manage.py load_mitre_data --file /path/to/enterprise-attack.json

Source:
  https://github.com/mitre/cti/raw/master/enterprise-attack/enterprise-attack.json
"""

import json
import logging
import urllib.request
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

logger = logging.getLogger("apps.mitre")

MITRE_JSON_URL = (
    "https://github.com/mitre/cti/raw/master/enterprise-attack/enterprise-attack.json"
)


class Command(BaseCommand):
    help = "Load MITRE ATT&CK Enterprise data into the database."

    def add_arguments(self, parser):
        parser.add_argument(
            "--clear",
            action="store_true",
            help="Clear existing MITRE data before loading.",
        )
        parser.add_argument(
            "--file",
            type=str,
            help="Path to a local STIX JSON file (skips download).",
        )

    def handle(self, *args, **options):
        from apps.mitre.models import MitreTactic, MitreTechnique, MitreGroup

        if options["clear"]:
            self.stdout.write("Clearing existing MITRE data...")
            MitreGroup.objects.all().delete()
            MitreTechnique.objects.all().delete()
            MitreTactic.objects.all().delete()
            self.stdout.write(self.style.WARNING("Cleared."))

        # Load JSON
        if options["file"]:
            self.stdout.write(f"Loading from file: {options['file']}")
            try:
                with open(options["file"], "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception as e:
                raise CommandError(f"Failed to read file: {e}")
        else:
            self.stdout.write(f"Downloading MITRE ATT&CK data from GitHub...")
            try:
                with urllib.request.urlopen(MITRE_JSON_URL, timeout=60) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
            except Exception as e:
                raise CommandError(
                    f"Download failed: {e}\n"
                    "Tip: download manually and use --file /path/to/enterprise-attack.json"
                )

        objects = data.get("objects", [])
        self.stdout.write(f"Loaded {len(objects)} STIX objects.")

        with transaction.atomic():
            tactic_map = self._load_tactics(objects)
            technique_map = self._load_techniques(objects, tactic_map)
            self._load_groups(objects, technique_map)

        self.stdout.write(self.style.SUCCESS("MITRE ATT&CK data loaded successfully."))

    # ------------------------------------------------------------------
    # Tactics
    # ------------------------------------------------------------------

    def _load_tactics(self, objects: list) -> dict:
        """Load x-mitre-tactic objects → returns {short_name: MitreTactic}"""
        from apps.mitre.models import MitreTactic

        tactic_objects = [o for o in objects if o.get("type") == "x-mitre-tactic"]
        tactic_map = {}
        created_count = 0

        for obj in tactic_objects:
            ext = obj.get("x_mitre_shortname", "")
            tactic_id = self._extract_external_id(obj, "mitre-attack")
            if not tactic_id:
                continue

            tactic, created = MitreTactic.objects.update_or_create(
                tactic_id=tactic_id,
                defaults={
                    "name": obj.get("name", ""),
                    "short_name": ext,
                    "description": obj.get("description", ""),
                    "url": self._extract_url(obj),
                },
            )
            tactic_map[ext] = tactic
            if created:
                created_count += 1

        self.stdout.write(f"  Tactics: {created_count} created / {len(tactic_objects) - created_count} updated")
        return tactic_map

    # ------------------------------------------------------------------
    # Techniques
    # ------------------------------------------------------------------

    def _load_techniques(self, objects: list, tactic_map: dict) -> dict:
        """Load attack-pattern objects → returns {technique_id: MitreTechnique}"""
        from apps.mitre.models import MitreTechnique

        technique_objects = [
            o for o in objects
            if o.get("type") == "attack-pattern"
            and not o.get("x_mitre_deprecated", False)
            and not o.get("revoked", False)
        ]

        technique_map = {}
        created_count = 0

        # First pass — create all techniques (without parent links)
        for obj in technique_objects:
            technique_id = self._extract_external_id(obj, "mitre-attack")
            if not technique_id:
                continue

            tactic_phases = obj.get("kill_chain_phases", [])
            platforms = obj.get("x_mitre_platforms", [])

            technique, created = MitreTechnique.objects.update_or_create(
                technique_id=technique_id,
                defaults={
                    "name": obj.get("name", ""),
                    "description": obj.get("description", ""),
                    "url": self._extract_url(obj),
                    "detection": obj.get("x_mitre_detection", ""),
                    "platforms": platforms,
                },
            )

            # Link to tactics
            technique.tactics.clear()
            for phase in tactic_phases:
                short_name = phase.get("phase_name", "")
                tactic = tactic_map.get(short_name)
                if tactic:
                    technique.tactics.add(tactic)

            technique_map[technique_id] = technique
            if created:
                created_count += 1

        # Second pass — link sub-techniques to parents
        sub_count = 0
        for obj in technique_objects:
            technique_id = self._extract_external_id(obj, "mitre-attack")
            if not technique_id or "." not in technique_id:
                continue
            parent_id = technique_id.split(".")[0]
            parent = technique_map.get(parent_id)
            technique = technique_map.get(technique_id)
            if parent and technique and technique.parent is None:
                technique.parent = parent
                technique.save(update_fields=["parent"])
                sub_count += 1

        self.stdout.write(
            f"  Techniques: {created_count} created / {len(technique_objects) - created_count} updated "
            f"({sub_count} sub-techniques linked)"
        )
        return technique_map

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------

    def _load_groups(self, objects: list, technique_map: dict):
        """Load intrusion-set objects and their technique relationships."""
        from apps.mitre.models import MitreGroup

        group_objects = [
            o for o in objects
            if o.get("type") == "intrusion-set"
            and not o.get("x_mitre_deprecated", False)
        ]

        # Build relationship map: group_stix_id → [technique_stix_ids]
        relationships = {}
        for obj in objects:
            if obj.get("type") != "relationship":
                continue
            if obj.get("relationship_type") != "uses":
                continue
            src = obj.get("source_ref", "")
            tgt = obj.get("target_ref", "")
            if "intrusion-set" in src and "attack-pattern" in tgt:
                relationships.setdefault(src, []).append(tgt)

        # Build stix_id → technique map
        stix_to_technique = {}
        for obj in objects:
            if obj.get("type") == "attack-pattern":
                tid = self._extract_external_id(obj, "mitre-attack")
                if tid and tid in technique_map:
                    stix_to_technique[obj["id"]] = technique_map[tid]

        created_count = 0
        for obj in group_objects:
            group_id = self._extract_external_id(obj, "mitre-attack")
            if not group_id:
                continue

            group, created = MitreGroup.objects.update_or_create(
                group_id=group_id,
                defaults={
                    "name": obj.get("name", ""),
                    "aliases": obj.get("aliases", []),
                    "description": obj.get("description", ""),
                    "url": self._extract_url(obj),
                },
            )

            # Link techniques
            group.techniques.clear()
            for stix_id in relationships.get(obj["id"], []):
                technique = stix_to_technique.get(stix_id)
                if technique:
                    group.techniques.add(technique)

            if created:
                created_count += 1

        self.stdout.write(
            f"  Groups: {created_count} created / {len(group_objects) - created_count} updated"
        )

    # ------------------------------------------------------------------
    # STIX helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_external_id(obj: dict, source_name: str) -> str | None:
        """Extract ID from external_references (e.g. 'T1059.001' or 'TA0002')."""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == source_name:
                return ref.get("external_id")
        return None

    @staticmethod
    def _extract_url(obj: dict) -> str:
        """Extract the ATT&CK URL from external_references."""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                return ref.get("url", "")
        return ""