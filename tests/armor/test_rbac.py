import pytest
from archon_core.security.rbac import Role, Action, has_permission, assert_authorized

def test_has_permission():
    assert has_permission(Role.SUPER_ADMIN, Action.READ_AUDIT)
    assert has_permission(Role.SUPER_ADMIN, Action.PROXY_CHAT)
    assert has_permission("SuperAdmin", "read:audit")
    
    assert has_permission(Role.SECURITY_OPERATOR, Action.TRIGGER_KILLSWITCH)
    assert not has_permission(Role.SECURITY_OPERATOR, Action.PROXY_CHAT)
    
    assert has_permission(Role.DEVELOPER, Action.PROXY_CHAT)
    assert not has_permission(Role.DEVELOPER, Action.TRIGGER_KILLSWITCH)

def test_assert_authorized():
    assert_authorized(Role.SUPER_ADMIN, Action.READ_AUDIT)
    with pytest.raises(PermissionError):
        assert_authorized(Role.VIEWER, Action.TRIGGER_KILLSWITCH)

def test_invalid_role():
    assert not has_permission("Hacker", Action.READ_AUDIT)
    with pytest.raises(PermissionError):
        assert_authorized("Hacker", Action.READ_AUDIT)
