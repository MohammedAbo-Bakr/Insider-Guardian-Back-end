"""
apps/agents/services.py
========================
Business logic for agent management.
Called by views and the WebSocket consumer.
All functions are synchronous — wrapped in database_sync_to_async when called from consumers.
"""

import logging
from django.utils import timezone
from django.conf import settings

from apps.common.constants import AgentStatus
from apps.common.utils import generate_agent_api_key, hash_api_key
from apps.common.exceptions import AgentNotFound, AgentOffline

logger = logging.getLogger("apps.agents")


def get_agent_by_id(agent_id: str):
    """Fetch agent by UUID. Raises AgentNotFound if missing."""
    from .models import Agent
    try:
        return Agent.objects.get(id=agent_id, is_active=True)
    except Agent.DoesNotExist:
        raise AgentNotFound()


def get_agent_by_api_key_hash(api_key: str):
    """
    Look up agent by raw API key.
    Hashes the key first, then queries — raw key is never stored.
    Returns None if not found.
    """
    from .models import Agent
    try:
        return Agent.objects.get(api_key_hash=hash_api_key(api_key), is_active=True)
    except Agent.DoesNotExist:
        return None


def rotate_agent_api_key(agent) -> str:
    """
    Generate a new API key for an agent.
    Invalidates the old key immediately.
    Returns the raw new key (caller must return it to the admin — shown once).
    """
    from .models import AgentEvent
    raw_key = generate_agent_api_key()
    agent.api_key_hash = hash_api_key(raw_key)
    agent.save(update_fields=["api_key_hash", "updated_at"])

    AgentEvent.objects.create(
        agent=agent,
        event_type=AgentEvent.EventType.API_KEY_ROTATED,
        detail="API key rotated by admin.",
    )
    logger.info("API key rotated for agent: %s", agent.name)
    return raw_key


def update_agent_handshake_info(agent, payload: dict):
    """
    Called by the consumer after authentication to update
    the agent's system info from the handshake payload.
    """
    update_fields = []
    for field in ["hostname", "ip_address", "os_type", "os_version", "agent_version", "architecture"]:
        value = payload.get(field)
        if value:
            setattr(agent, field, value)
            update_fields.append(field)

    if update_fields:
        update_fields.append("updated_at")
        agent.save(update_fields=update_fields)


def mark_agent_offline_if_stale():
    """
    Scans all online agents and marks offline those that haven't
    sent a heartbeat within AGENT_OFFLINE_THRESHOLD seconds.

    Called periodically — hook this into a scheduled task or
    run it from a management command.
    """
    from .models import Agent, AgentEvent
    threshold_seconds = getattr(settings, "AGENT_OFFLINE_THRESHOLD", 90)
    cutoff = timezone.now() - timezone.timedelta(seconds=threshold_seconds)

    stale_agents = Agent.objects.filter(
        status=AgentStatus.ONLINE,
        last_seen__lt=cutoff,
        is_active=True,
    )

    count = 0
    for agent in stale_agents:
        agent.status = AgentStatus.OFFLINE
        agent.save(update_fields=["status", "updated_at"])
        AgentEvent.objects.create(
            agent=agent,
            event_type=AgentEvent.EventType.MARKED_OFFLINE,
            detail=f"No heartbeat received within {threshold_seconds}s threshold.",
        )
        count += 1
        logger.warning("Agent marked offline (stale heartbeat): %s", agent.name)

    return count


def get_online_agent_ids() -> list:
    """Returns list of UUIDs of all currently online agents."""
    from .models import Agent
    return list(
        Agent.objects.filter(status=AgentStatus.ONLINE, is_active=True)
        .values_list("id", flat=True)
    )


def get_agent_stats() -> dict:
    """
    Returns a summary dict used by the dashboard.
    """
    from .models import Agent
    total = Agent.objects.filter(is_active=True).count()
    online = Agent.objects.filter(status=AgentStatus.ONLINE, is_active=True).count()
    offline = Agent.objects.filter(status=AgentStatus.OFFLINE, is_active=True).count()
    return {
        "total": total,
        "online": online,
        "offline": offline,
        "reconnecting": total - online - offline,
    }