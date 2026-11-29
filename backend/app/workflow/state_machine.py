"""Strict remediation task state machine."""

VALID_TRANSITIONS = {
    'OPEN': {'ASSIGNED'},
    'ASSIGNED': {'IN_PROGRESS'},
    'IN_PROGRESS': {'REMEDIATED', 'ASSIGNED'},
    'REMEDIATED': {'VERIFIED', 'IN_PROGRESS', 'ASSIGNED'},
    'VERIFIED': {'CLOSED', 'ASSIGNED', 'IN_PROGRESS'},
    'CLOSED': {'ASSIGNED', 'IN_PROGRESS'},
}


def validate_transition(old_status: str, new_status: str, actor_role: str | None = None) -> tuple[bool, str | None]:
    old_s = (old_status or 'ASSIGNED').upper()
    new_s = (new_status or '').upper()
    if old_s == new_s:
        return True, None
    allowed = VALID_TRANSITIONS.get(old_s, set())
    if new_s not in allowed:
        return False, f"Invalid transition {old_s} -> {new_s}; allowed: {sorted(allowed)}"
    if new_s == 'VERIFIED' and actor_role == 'owner':
        return False, 'Fix-team owner cannot manually verify their own remediation; verifier/analyst/manager/admin required'
    return True, None
