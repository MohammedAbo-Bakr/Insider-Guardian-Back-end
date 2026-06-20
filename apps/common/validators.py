"""
apps/common/validators.py
==========================
Shared validators used across multiple apps.
Import these in serializers and model fields to avoid duplication.
"""

import re
import ipaddress
from django.core.exceptions import ValidationError


# ---------------------------------------------------------------------------
# IP Address
# ---------------------------------------------------------------------------

def validate_ip_address(value: str):
    """Accepts both IPv4 and IPv6 addresses."""
    if not value:
        return
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ValidationError(f"'{value}' is not a valid IP address.")


# ---------------------------------------------------------------------------
# File Hash (MD5 / SHA1 / SHA256)
# ---------------------------------------------------------------------------

HASH_PATTERNS = {
    32: re.compile(r"^[a-fA-F0-9]{32}$"),    # MD5
    40: re.compile(r"^[a-fA-F0-9]{40}$"),    # SHA1
    64: re.compile(r"^[a-fA-F0-9]{64}$"),    # SHA256
}


def validate_file_hash(value: str):
    """Validates MD5, SHA1, or SHA256 hex digest."""
    if not value:
        return
    pattern = HASH_PATTERNS.get(len(value))
    if not pattern or not pattern.match(value):
        raise ValidationError(
            f"'{value}' is not a valid file hash (expected MD5, SHA1, or SHA256)."
        )


# ---------------------------------------------------------------------------
# MITRE Technique ID
# ---------------------------------------------------------------------------

# Matches: T1234 or T1234.001
MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def validate_mitre_technique_id(value: str):
    if not value:
        return
    if not MITRE_TECHNIQUE_RE.match(value):
        raise ValidationError(
            f"'{value}' is not a valid MITRE technique ID (e.g. T1059 or T1059.001)."
        )


# ---------------------------------------------------------------------------
# Port Number
# ---------------------------------------------------------------------------

def validate_port(value: int):
    if value is not None and not (0 <= value <= 65535):
        raise ValidationError(f"'{value}' is not a valid port number (0–65535).")


# ---------------------------------------------------------------------------
# Process ID (PID)
# ---------------------------------------------------------------------------

def validate_pid(value: int):
    if value is not None and value < 0:
        raise ValidationError(f"PID must be a non-negative integer, got {value}.")


# ---------------------------------------------------------------------------
# Agent API Key format
# ---------------------------------------------------------------------------

# API keys are 64-character hex strings generated on agent registration
AGENT_API_KEY_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def validate_agent_api_key(value: str):
    if not AGENT_API_KEY_RE.match(value):
        raise ValidationError(
            "Agent API key must be a 64-character hexadecimal string."
        )