"""
apps/common/constants.py
=========================
Shared constants used across all apps.
Import from here — never hardcode these values in individual apps.
"""


# ---------------------------------------------------------------------------
# Agent Status
# ---------------------------------------------------------------------------
class AgentStatus:
    ONLINE = "online"
    OFFLINE = "offline"
    RECONNECTING = "reconnecting"

    CHOICES = [
        (ONLINE, "Online"),
        (OFFLINE, "Offline"),
        (RECONNECTING, "Reconnecting"),
    ]


# ---------------------------------------------------------------------------
# Alert Severity
# ---------------------------------------------------------------------------
class AlertSeverity:
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    CHOICES = [
        (CRITICAL, "Critical"),
        (HIGH, "High"),
        (MEDIUM, "Medium"),
        (LOW, "Low"),
        (INFO, "Info"),
    ]

    WEIGHTS = {
        CRITICAL: 5,
        HIGH: 4,
        MEDIUM: 3,
        LOW: 2,
        INFO: 1,
    }

    # Map agent verdict → our severity
    VERDICT_MAP = {
        "malicious": HIGH,
        "suspicious": MEDIUM,
        "clean": INFO,
        "unknown": LOW,
    }


# ---------------------------------------------------------------------------
# Alert Status
# ---------------------------------------------------------------------------
class AlertStatus:
    NEW = "new"
    UNDER_REVIEW = "under_review"
    ESCALATED = "escalated"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"

    CHOICES = [
        (NEW, "New"),
        (UNDER_REVIEW, "Under Review"),
        (ESCALATED, "Escalated"),
        (FALSE_POSITIVE, "False Positive"),
        (RESOLVED, "Resolved"),
    ]


# ---------------------------------------------------------------------------
# Alert Types
# ---------------------------------------------------------------------------
class AlertType:
    PROCESS_CREATION = "process_creation"
    FILE_MODIFICATION = "file_modification"
    NETWORK_CONNECTION = "network_connection"
    REGISTRY_MODIFICATION = "registry_modification"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    DATA_EXFILTRATION = "data_exfiltration"
    MALWARE_DETECTED = "malware_detected"
    ANOMALOUS_BEHAVIOR = "anomalous_behavior"
    AUTHENTICATION_FAILURE = "authentication_failure"
    SUSPICIOUS_SCRIPT = "suspicious_script"

    CHOICES = [
        (PROCESS_CREATION, "Process Creation"),
        (FILE_MODIFICATION, "File Modification"),
        (NETWORK_CONNECTION, "Network Connection"),
        (REGISTRY_MODIFICATION, "Registry Modification"),
        (PRIVILEGE_ESCALATION, "Privilege Escalation"),
        (LATERAL_MOVEMENT, "Lateral Movement"),
        (DATA_EXFILTRATION, "Data Exfiltration"),
        (MALWARE_DETECTED, "Malware Detected"),
        (ANOMALOUS_BEHAVIOR, "Anomalous Behavior"),
        (AUTHENTICATION_FAILURE, "Authentication Failure"),
        (SUSPICIOUS_SCRIPT, "Suspicious Script"),
    ]

    # Auto-detect alert_type from agent behavior signals
    BEHAVIOR_MAP = {
        "process_from_downloads": MALWARE_DETECTED,
        "created_executable": FILE_MODIFICATION,
        "registry_persistence": REGISTRY_MODIFICATION,
        "external_connection": NETWORK_CONNECTION,
        "privilege_escalation": PRIVILEGE_ESCALATION,
        "lateral_movement": LATERAL_MOVEMENT,
        "data_exfiltration": DATA_EXFILTRATION,
        "suspicious_script": SUSPICIOUS_SCRIPT,
        "authentication_failure": AUTHENTICATION_FAILURE,
    }


# ---------------------------------------------------------------------------
# Incident Status
# ---------------------------------------------------------------------------
class IncidentStatus:
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING_REVIEW = "pending_review"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"

    CHOICES = [
        (OPEN, "Open"),
        (IN_PROGRESS, "In Progress"),
        (PENDING_REVIEW, "Pending Review"),
        (RESOLVED, "Resolved"),
        (FALSE_POSITIVE, "False Positive"),
        (CLOSED, "Closed"),
    ]


# ---------------------------------------------------------------------------
# Command Types
# Names match exactly what the C++ agent uses in the "action" field.
# ---------------------------------------------------------------------------
class CommandType:
    # Process control
    KILL_PROCESS = "kill_process"               # agent supports
    SUSPEND_PROCESS = "suspend_process"         # backend only — agent may add later

    # Network control
    ISOLATE_HOST = "isolate_host"               # agent supports
    UNISOLATE_HOST = "unisolate_host"           # agent supports
    BLOCK_IP = "block_ip"                       # agent supports
    UNBLOCK_IP = "unblock_ip"                   # agent supports
    BLOCK_DOMAIN = "block_domain"               # agent supports
    KILL_CONNECTIONS_BY_IP = "kill_connections_by_ip"  # agent supports

    # File operations
    DELETE_FILE = "delete_file"                 # agent supports
    QUARANTINE_FILE = "quarantine_file"         # agent supports
    GET_FILE_HASH = "get_file_hash"             # backend only — agent may add later

    # User/session control
    LOGOFF_USER = "logoff_user"                 # agent supports
    DISABLE_USER = "disable_user"               # backend only — agent may add later
    ENABLE_USER = "enable_user"                 # backend only — agent may add later

    # Machine control
    REBOOT_MACHINE = "reboot_machine"           # agent supports

    # Telemetry
    COLLECT_TELEMETRY = "collect_telemetry"     # backend only — agent may add later

    # Agent control
    RESTART_AGENT = "restart_agent"             # backend only — agent may add later
    UPDATE_AGENT = "update_agent"               # backend only — agent may add later

    CHOICES = [
        (KILL_PROCESS, "Kill Process"),
        (SUSPEND_PROCESS, "Suspend Process"),
        (ISOLATE_HOST, "Isolate Host"),
        (UNISOLATE_HOST, "Unisolate Host"),
        (BLOCK_IP, "Block IP"),
        (UNBLOCK_IP, "Unblock IP"),
        (BLOCK_DOMAIN, "Block Domain"),
        (KILL_CONNECTIONS_BY_IP, "Kill Connections by IP"),
        (DELETE_FILE, "Delete File"),
        (QUARANTINE_FILE, "Quarantine File"),
        (GET_FILE_HASH, "Get File Hash"),
        (LOGOFF_USER, "Logoff User"),
        (DISABLE_USER, "Disable User"),
        (ENABLE_USER, "Enable User"),
        (REBOOT_MACHINE, "Reboot Machine"),
        (COLLECT_TELEMETRY, "Collect Telemetry"),
        (RESTART_AGENT, "Restart Agent"),
        (UPDATE_AGENT, "Update Agent"),
    ]


# ---------------------------------------------------------------------------
# Command Status
# ---------------------------------------------------------------------------
class CommandStatus:
    PENDING = "pending"
    DISPATCHED = "dispatched"
    ACKNOWLEDGED = "acknowledged"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"

    CHOICES = [
        (PENDING, "Pending"),
        (DISPATCHED, "Dispatched"),
        (ACKNOWLEDGED, "Acknowledged"),
        (COMPLETED, "Completed"),
        (FAILED, "Failed"),
        (TIMED_OUT, "Timed Out"),
        (CANCELLED, "Cancelled"),
    ]


# ---------------------------------------------------------------------------
# WebSocket Message Types
# ---------------------------------------------------------------------------
class WSMessageType:
    # Agent → Backend
    HEARTBEAT = "heartbeat"
    ALERT = "alert"
    REGISTER = "register"
    COMMAND_RESULT = "command_result"
    TELEMETRY_DATA = "telemetry_data"

    # Backend → Agent
    COMMAND = "command"
    COMMAND_CANCEL = "command_cancel"
    ACK = "ack"
    ERROR = "error"

    # Backend → React Dashboard
    DASHBOARD_ALERT = "dashboard.alert"
    DASHBOARD_INCIDENT_UPDATE = "dashboard.incident_update"
    DASHBOARD_AGENT_STATUS = "dashboard.agent_status"
    DASHBOARD_COMMAND_UPDATE = "dashboard.command_update"
    DASHBOARD_STATS = "dashboard.stats"


# ---------------------------------------------------------------------------
# Analyst Roles
# ---------------------------------------------------------------------------
class AnalystRole:
    ADMIN = "admin"
    SENIOR_ANALYST = "senior_analyst"
    ANALYST = "analyst"
    VIEWER = "viewer"

    CHOICES = [
        (ADMIN, "Admin"),
        (SENIOR_ANALYST, "Senior Analyst"),
        (ANALYST, "Analyst"),
        (VIEWER, "Viewer"),
    ]

    PERMISSIONS = {
        ADMIN: [
            "manage_users", "manage_roles", "manage_agents",
            "view_alerts", "review_alerts", "manage_incidents",
            "issue_commands", "manage_playbooks", "view_audit",
            "view_telemetry", "view_dashboard",
        ],
        SENIOR_ANALYST: [
            "manage_agents", "view_alerts", "review_alerts",
            "manage_incidents", "issue_commands", "manage_playbooks",
            "view_telemetry", "view_dashboard",
        ],
        ANALYST: [
            "view_alerts", "review_alerts", "manage_incidents",
            "issue_commands", "view_telemetry", "view_dashboard",
        ],
        VIEWER: [
            "view_alerts", "view_dashboard",
        ],
    }


# ---------------------------------------------------------------------------
# Playbook Trigger Types
# ---------------------------------------------------------------------------
class PlaybookTrigger:
    ON_ALERT = "on_alert"
    ON_INCIDENT_CREATED = "on_incident_created"
    ON_SEVERITY_CHANGE = "on_severity_change"
    MANUAL = "manual"
    SCHEDULED = "scheduled"

    CHOICES = [
        (ON_ALERT, "On Alert"),
        (ON_INCIDENT_CREATED, "On Incident Created"),
        (ON_SEVERITY_CHANGE, "On Severity Change"),
        (MANUAL, "Manual"),
        (SCHEDULED, "Scheduled"),
    ]


# ---------------------------------------------------------------------------
# Telemetry Types
# ---------------------------------------------------------------------------
class TelemetryType:
    PROCESS_LIST = "process_list"
    NETWORK_CONNECTIONS = "network_connections"
    OPEN_FILES = "open_files"
    LOGGED_IN_USERS = "logged_in_users"
    SYSTEM_INFO = "system_info"
    RUNNING_SERVICES = "running_services"

    CHOICES = [
        (PROCESS_LIST, "Process List"),
        (NETWORK_CONNECTIONS, "Network Connections"),
        (OPEN_FILES, "Open Files"),
        (LOGGED_IN_USERS, "Logged In Users"),
        (SYSTEM_INFO, "System Info"),
        (RUNNING_SERVICES, "Running Services"),
    ]