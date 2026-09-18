"""Enterprise Role-Based Access Control (RBAC).

Phase 11 (C-6): Formal RBAC taxonomy for human operators and systems.
Defines 5 core roles:
  - SuperAdmin: Full access to all resources.
  - SecurityOperator: Can manage agents, policies, and kill-switches.
  - Auditor: Read-only access to audit trails and configurations.
  - Developer: Can register agents and view battles.
  - Viewer: Read-only dashboard access.
"""

from enum import Enum
from typing import Set

class Role(str, Enum):
    SUPER_ADMIN = "SuperAdmin"
    SECURITY_OPERATOR = "SecurityOperator"
    AUDITOR = "Auditor"
    DEVELOPER = "Developer"
    VIEWER = "Viewer"

class Action(str, Enum):
    READ_AUDIT = "read:audit"
    MANAGE_AGENT = "manage:agent"
    READ_AGENT = "read:agent"
    MANAGE_POLICY = "manage:policy"
    TRIGGER_KILLSWITCH = "trigger:killswitch"
    PROXY_CHAT = "proxy:chat"
    READ_DASHBOARD = "read:dashboard"
    MANAGE_BATTLES = "manage:battles"
    ALL = "*"

_ROLE_PERMISSIONS: dict[Role, set[Action]] = {
    Role.SUPER_ADMIN: {Action.ALL},
    Role.SECURITY_OPERATOR: {
        Action.MANAGE_AGENT, Action.READ_AGENT, Action.MANAGE_POLICY,
        Action.TRIGGER_KILLSWITCH, Action.READ_AUDIT, Action.READ_DASHBOARD,
        Action.MANAGE_BATTLES
    },
    Role.AUDITOR: {
        Action.READ_AUDIT, Action.READ_AGENT, Action.READ_DASHBOARD
    },
    Role.DEVELOPER: {
        Action.MANAGE_AGENT, Action.READ_AGENT, Action.PROXY_CHAT,
        Action.READ_DASHBOARD, Action.MANAGE_BATTLES
    },
    Role.VIEWER: {
        Action.READ_DASHBOARD, Action.READ_AGENT
    }
}

def has_permission(role: Role | str | None, action: Action | str) -> bool:
    if not role:
        return False
    try:
        r = Role(role)
    except ValueError:
        return False
        
    perms = _ROLE_PERMISSIONS.get(r, set())
    if Action.ALL in perms:
        return True
    
    try:
        a = Action(action)
        return a in perms
    except ValueError:
        return False

def assert_authorized(role: Role | str | None, action: Action | str) -> None:
    """Raises PermissionError if the role does not have the required action."""
    if not has_permission(role, action):
        raise PermissionError(f"Role {role!r} is not authorized for action {action!r}")
