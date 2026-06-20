"""
apps/common/utils.py
=====================
Shared utility functions used across all apps.
"""

import hashlib
import hmac
import os
import uuid
import logging
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("apps.common")


# ---------------------------------------------------------------------------
# ID Generation
# ---------------------------------------------------------------------------

def generate_uuid() -> str:
    """Generate a new UUID4 string."""
    return str(uuid.uuid4())


def generate_agent_api_key() -> str:
    """
    Generate a cryptographically secure 64-character hex API key for agents.
    Called once when an agent is registered.
    """
    return os.urandom(32).hex()  # 32 bytes → 64 hex chars


def generate_incident_id(prefix: str = "INC") -> str:
    """
    Generate a human-readable incident ID.
    Format: INC-20240115-A3F2
    """
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    random_part = os.urandom(2).hex().upper()
    return f"{prefix}-{date_part}-{random_part}"


# ---------------------------------------------------------------------------
# Security
# ---------------------------------------------------------------------------

def hash_api_key(api_key: str) -> str:
    """
    SHA-256 hash an API key before storing in DB.
    Never store raw API keys.
    """
    return hashlib.sha256(api_key.encode()).hexdigest()


def safe_compare(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing attacks."""
    return hmac.compare_digest(a.encode(), b.encode())


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------

def now_utc() -> datetime:
    """Return current UTC datetime (timezone-aware)."""
    return datetime.now(timezone.utc)


def iso_now() -> str:
    """Return current UTC time as ISO 8601 string."""
    return now_utc().isoformat()


# ---------------------------------------------------------------------------
# Severity Calculation
# ---------------------------------------------------------------------------

from apps.common.constants import AlertSeverity


def calculate_max_severity(severities: list[str]) -> str:
    """
    Given a list of severity strings, return the highest one.
    Used by incident grouping to calculate incident severity.
    """
    if not severities:
        return AlertSeverity.INFO

    weights = AlertSeverity.WEIGHTS
    return max(severities, key=lambda s: weights.get(s, 0))


# ---------------------------------------------------------------------------
# IP Utilities
# ---------------------------------------------------------------------------

def get_client_ip(request) -> str:
    """Extract real client IP, accounting for reverse proxies."""
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "unknown")


# ---------------------------------------------------------------------------
# Pagination helpers
# ---------------------------------------------------------------------------

def paginate_queryset(queryset, page: int, page_size: int):
    """
    Simple manual pagination — returns (items, total_count, total_pages).
    Used when not going through DRF's pagination class.
    """
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    items = queryset[start:end]
    total_pages = (total + page_size - 1) // page_size
    return items, total, total_pages


# ---------------------------------------------------------------------------
# Safe JSON
# ---------------------------------------------------------------------------

import json


def safe_json_loads(value, default=None):
    """Parse JSON string without raising on invalid input."""
    if not value:
        return default
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        logger.warning("safe_json_loads: failed to parse JSON: %r", value)
        return default


def safe_json_dumps(value, default="{}") -> str:
    """Serialize to JSON string without raising."""
    try:
        return json.dumps(value)
    except (TypeError, ValueError):
        return default