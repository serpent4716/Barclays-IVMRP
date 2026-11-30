"""Authentication API routes."""
from flask import Blueprint, jsonify
from ..auth.rbac import current_user, need
from ..auth.tokens import create_token
from ..auth.users import authenticate_user, get_user_by_username, create_user
from ..core.config import allow_public_signup, get_login_lockout_seconds, get_login_max_attempts
from ..core.logging import audit_event
from ..core.security import rjson, validate_password
from ..db.session import get_session
from ..db.repository import (
    check_login_lockout, record_login_failure, reset_login_failures, revoke_token
)

bp = Blueprint('auth_api', __name__)


@bp.post('/api/login')
def login():
    b = rjson()
    u_name = (b.get('username') or '').strip().lower()
    pwd = b.get('password') or ''
    if not u_name or not pwd:
        return jsonify(error='username and password required'), 400

    session = get_session()
    try:
        lock_secs = check_login_lockout(session, u_name)
        if lock_secs > 0:
            return jsonify(error=f'account temporarily locked; try again in {lock_secs}s'), 429

        user = authenticate_user(session, u_name, pwd)
        if not user:
            record_login_failure(session, u_name, get_login_max_attempts(), get_login_lockout_seconds())
            return jsonify(error='invalid credentials'), 401

        reset_login_failures(session, u_name)
    finally:
        session.close()

    requested_role = (b.get('role') or '').strip().lower()
    requested_team = (b.get('team') or '').strip()
    if requested_role and user['role'] != requested_role:
        return jsonify(error=f"User '{u_name}' does not have role '{requested_role}'"), 403
    if requested_team and user['role'] == 'owner' and user.get('team') != requested_team:
        return jsonify(error=f"User '{u_name}' belongs to '{user.get('team')}', not '{requested_team}'"), 403

    token = create_token(user)
    audit_event('login', user['username'])
    return jsonify(
        token=token,
        role=user['role'],
        username=user['username'],
        user_id=user['user_id'],
        team=user['team'],
        full_name=user['full_name']
    )


@bp.post('/api/logout')
@need()
def logout():
    u = current_user()
    jti = u.get('jti')
    if jti:
        session = get_session()
        try:
            revoke_token(session, jti, u.get('exp'))
        finally:
            session.close()
    audit_event('logout', u['username'])
    return jsonify(status='ok', message='logged out')


@bp.post('/api/signup')
def signup():
    caller = current_user()
    is_admin_caller = bool(caller and caller.get('role') == 'admin')

    if not is_admin_caller and not allow_public_signup():
        return jsonify(error='public signup is disabled'), 403

    b = rjson()
    u_name = (b.get('username') or '').strip().lower()
    pwd = b.get('password') or ''
    full_name = (b.get('full_name') or u_name).strip()
    requested_role = (b.get('role') or 'analyst').strip().lower()
    team = (b.get('team') or '').strip() or None
    email = (b.get('email') or f"{u_name}@barclays.com").strip().lower()

    if not u_name or len(u_name) < 3:
        return jsonify(error='username must be at least 3 characters'), 400

    ok_pwd, pwd_err = validate_password(pwd)
    if not ok_pwd:
        return jsonify(error=pwd_err), 400

    if not is_admin_caller:
        if requested_role == 'admin':
            return jsonify(error='cannot self-register as admin'), 403
        role = requested_role if requested_role in ('analyst', 'owner', 'executive', 'manager', 'auditor', 'verifier') else 'analyst'
    else:
        if requested_role not in ['analyst', 'manager', 'owner', 'executive', 'auditor', 'admin']:
            return jsonify(error='invalid role selected'), 400
        role = requested_role

    session = get_session()
    try:
        if get_user_by_username(session, u_name):
            return jsonify(error='username already registered'), 409

        new_user = create_user(session, {
            'username': u_name,
            'password': pwd,
            'full_name': full_name,
            'role': role,
            'team': team,
            'email': email
        })
    finally:
        session.close()

    token = create_token(new_user)
    audit_event('signup', new_user['username'])

    return jsonify(
        token=token,
        role=new_user['role'],
        username=new_user['username'],
        user_id=new_user['user_id'],
        team=new_user['team'],
        full_name=new_user['full_name'],
        message='Account created successfully'
    ), 201


@bp.get('/api/me')
@need()
def me():
    return jsonify(current_user())
