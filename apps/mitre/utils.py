"""
apps/mitre/utils.py
====================
Lookup helpers used by other apps (alerts, incidents) to
enrich data with MITRE context without importing models directly.

Usage in alerts/services.py:
    from apps.mitre.utils import get_technique, get_technique_tactic_names
"""

import logging
from functools import lru_cache
from typing import Optional

logger = logging.getLogger("apps.mitre")


def get_technique(technique_id: str):
    """
    Fetch a MitreTechnique by ID string (e.g. 'T1059.001').
    Returns None if not found — never raises.
    """
    if not technique_id:
        return None
    try:
        from .models import MitreTechnique
        return MitreTechnique.objects.select_related("parent").prefetch_related("tactics").get(
            technique_id=technique_id
        )
    except Exception:
        logger.debug("MITRE technique not found: %s", technique_id)
        return None


def get_technique_tactic_names(technique_id: str) -> list[str]:
    """
    Returns list of tactic names for a given technique ID.
    Returns empty list if technique not found.
    """
    technique = get_technique(technique_id)
    if not technique:
        return []
    return technique.tactic_names


def get_technique_name(technique_id: str) -> Optional[str]:
    """Returns just the technique name string, or None."""
    technique = get_technique(technique_id)
    return technique.name if technique else None


def enrich_alert_with_mitre(alert_data: dict) -> dict:
    """
    Adds MITRE context to an alert data dict.
    Called by alerts/services.py during alert enrichment.

    Input:  alert_data dict with 'mitre_technique_id' key
    Output: same dict with 'mitre_context' added

    mitre_context shape:
    {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic_names": ["Execution"],
        "url": "https://attack.mitre.org/techniques/T1059/001/"
    }
    """
    technique_id = alert_data.get("mitre_technique_id")
    if not technique_id:
        alert_data["mitre_context"] = None
        return alert_data

    technique = get_technique(technique_id)
    if not technique:
        alert_data["mitre_context"] = None
        return alert_data

    alert_data["mitre_context"] = {
        "technique_id": technique.technique_id,
        "technique_name": technique.name,
        "tactic_names": technique.tactic_names,
        "url": technique.url,
    }
    return alert_data