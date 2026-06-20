"""
apps/playbooks/services.py
===========================
Playbook evaluation and execution engine.

Key functions:
  evaluate_playbooks_for_alert()  → called by alerts/services.py after every alert
  run_playbook()                  → execute a playbook against an agent
  _resolve_parameters()           → substitute {{alert.*}} template variables
  _match_conditions()             → check if alert meets playbook trigger conditions
"""

import logging
import re
from django.utils import timezone

from apps.common.constants import PlaybookTrigger, CommandStatus
from apps.common.exceptions import PlaybookExecutionError

logger = logging.getLogger("apps.playbooks")

# Template variable pattern: {{alert.field_name}}
TEMPLATE_VAR_RE = re.compile(r"\{\{alert\.(\w+)\}\}")


# ---------------------------------------------------------------------------
# Auto-trigger evaluation (called by alerts/services.py)
# ---------------------------------------------------------------------------

def evaluate_playbooks_for_alert(alert):
    """
    Check all active ON_ALERT playbooks and run any whose conditions match.
    Called synchronously from the alert processing pipeline.
    Errors here must NEVER propagate to the caller.
    """
    from .models import Playbook

    try:
        playbooks = Playbook.objects.filter(
            trigger=PlaybookTrigger.ON_ALERT,
            is_active=True,
        ).prefetch_related("steps")

        for playbook in playbooks:
            if _match_conditions(playbook.conditions, alert):
                logger.info(
                    "Playbook '%s' matched alert %s — triggering",
                    playbook.name, alert.id,
                )
                try:
                    run_playbook(
                        playbook=playbook,
                        agent=alert.agent,
                        trigger_type=PlaybookTrigger.ON_ALERT,
                        triggered_by_alert=alert,
                    )
                except Exception as e:
                    logger.error(
                        "Playbook '%s' failed for alert %s: %s",
                        playbook.name, alert.id, e,
                    )
    except Exception as e:
        logger.error("evaluate_playbooks_for_alert failed: %s", e)


def evaluate_playbooks_for_incident(incident, trigger_type: str):
    """
    Check playbooks triggered by incident events.
    Called by incidents/services.py on create or severity change.
    """
    from .models import Playbook

    try:
        playbooks = Playbook.objects.filter(
            trigger=trigger_type,
            is_active=True,
        ).prefetch_related("steps")

        for playbook in playbooks:
            agents = list(incident.affected_agents.filter(
                status="online"
            ))
            for agent in agents:
                try:
                    run_playbook(
                        playbook=playbook,
                        agent=agent,
                        trigger_type=trigger_type,
                        triggered_by_incident=incident,
                    )
                except Exception as e:
                    logger.error(
                        "Playbook '%s' failed for incident %s agent %s: %s",
                        playbook.name, incident.incident_id, agent.name, e,
                    )
    except Exception as e:
        logger.error("evaluate_playbooks_for_incident failed: %s", e)


# ---------------------------------------------------------------------------
# Run a playbook
# ---------------------------------------------------------------------------

def run_playbook(playbook, agent, trigger_type: str,
                 triggered_by_alert=None,
                 triggered_by_incident=None,
                 triggered_by_user=None) -> "PlaybookRun":
    """
    Execute all steps of a playbook against a target agent.
    Creates a PlaybookRun and one PlaybookStepResult per step.
    Steps run sequentially — stop_on_failure controls abort behavior.
    """
    from .models import PlaybookRun, PlaybookStepResult

    run = PlaybookRun.objects.create(
        playbook=playbook,
        trigger_type=trigger_type,
        triggered_by_alert=triggered_by_alert,
        triggered_by_incident=triggered_by_incident,
        triggered_by_user=triggered_by_user,
        target_agent=agent,
        status=PlaybookRun.RunStatus.RUNNING,
    )

    steps = list(playbook.steps.order_by("order"))
    overall_status = PlaybookRun.RunStatus.COMPLETED

    for step in steps:
        step_result = _execute_step(run, step, agent, triggered_by_alert)

        if step_result.status == CommandStatus.FAILED and not step.allow_failure:
            if playbook.stop_on_failure:
                overall_status = PlaybookRun.RunStatus.FAILED
                logger.warning(
                    "Playbook '%s' aborted at step %d (%s) — stop_on_failure=True",
                    playbook.name, step.order, step.name,
                )
                break

    run.status = overall_status
    run.completed_at = timezone.now()
    run.save(update_fields=["status", "completed_at"])

    logger.info(
        "Playbook '%s' run completed: %s (%d steps)",
        playbook.name, overall_status, len(steps),
    )
    return run


def _execute_step(run, step, agent, alert=None) -> "PlaybookStepResult":
    """
    Execute a single playbook step by issuing a command to the agent.
    Returns the PlaybookStepResult.
    """
    from .models import PlaybookStepResult
    from apps.response.services import issue_command
    from apps.common.constants import AgentStatus
    from apps.common.exceptions import AgentOffline, AgentQueueFull

    step_result = PlaybookStepResult.objects.create(
        run=run,
        step=step,
        status=CommandStatus.PENDING,
    )

    # Resolve template variables in parameters
    resolved_params = _resolve_parameters(step.parameters, alert)

    try:
        command = issue_command(
            agent=agent,
            command_type=step.command_type,
            parameters=resolved_params,
            issued_by=run.triggered_by_user,
            reason=f"Playbook: {run.playbook.name} — Step {step.order}: {step.name}",
            incident=run.triggered_by_incident,
            alert=run.triggered_by_alert,
        )
        step_result.command = command
        step_result.status = command.status
        step_result.save(update_fields=["command", "status"])

    except (AgentOffline, AgentQueueFull) as e:
        step_result.status = CommandStatus.FAILED
        step_result.error_message = str(e)
        step_result.completed_at = timezone.now()
        step_result.save(update_fields=["status", "error_message", "completed_at"])
        logger.warning(
            "Playbook step '%s' failed: %s", step.name, e
        )

    except Exception as e:
        step_result.status = CommandStatus.FAILED
        step_result.error_message = f"Unexpected error: {str(e)}"
        step_result.completed_at = timezone.now()
        step_result.save(update_fields=["status", "error_message", "completed_at"])
        logger.error(
            "Playbook step '%s' unexpected error: %s", step.name, e
        )

    return step_result


# ---------------------------------------------------------------------------
# Condition matching
# ---------------------------------------------------------------------------

def _match_conditions(conditions: dict, alert) -> bool:
    """
    Check whether an alert satisfies all playbook trigger conditions.

    Supported condition keys:
      severity          → list of severity values
      alert_type        → list of alert types
      mitre_technique_id → list of technique IDs
      agent_id          → list of agent UUIDs (as strings)

    All specified conditions must match (AND logic).
    An empty conditions dict matches everything.
    """
    if not conditions:
        return True

    checks = {
        "severity": lambda a: a.severity,
        "alert_type": lambda a: a.alert_type,
        "mitre_technique_id": lambda a: a.mitre_technique_id,
        "agent_id": lambda a: str(a.agent_id),
    }

    for key, getter in checks.items():
        allowed = conditions.get(key)
        if allowed:
            if getter(alert) not in allowed:
                return False

    return True


# ---------------------------------------------------------------------------
# Template variable resolution
# ---------------------------------------------------------------------------

def _resolve_parameters(parameters: dict, alert=None) -> dict:
    """
    Resolve {{alert.field_name}} template variables in step parameters.

    Example:
      parameters = { "pid": "{{alert.process_id}}", "ip": "{{alert.source_ip}}" }
      alert.process_id = 1234, alert.source_ip = "10.0.0.1"
      → { "pid": 1234, "ip": "10.0.0.1" }

    If alert is None or the field doesn't exist, the placeholder is left as-is.
    """
    if not parameters or not alert:
        return parameters

    def resolve_value(value):
        if not isinstance(value, str):
            return value
        match = TEMPLATE_VAR_RE.fullmatch(value)
        if match:
            field = match.group(1)
            resolved = getattr(alert, field, None)
            return resolved if resolved is not None else value
        # Partial substitution inside a string
        def replacer(m):
            field = m.group(1)
            return str(getattr(alert, field, m.group(0)))
        return TEMPLATE_VAR_RE.sub(replacer, value)

    return {k: resolve_value(v) for k, v in parameters.items()}


# ---------------------------------------------------------------------------
# Manual trigger (called by views)
# ---------------------------------------------------------------------------

def trigger_playbook_manually(playbook, agent, user) -> "PlaybookRun":
    """
    Manually trigger a playbook from the REST API.
    """
    from apps.common.constants import AgentStatus
    if agent.status != AgentStatus.ONLINE:
        from apps.common.exceptions import AgentOffline
        raise AgentOffline()

    return run_playbook(
        playbook=playbook,
        agent=agent,
        trigger_type=PlaybookTrigger.MANUAL,
        triggered_by_user=user,
    )