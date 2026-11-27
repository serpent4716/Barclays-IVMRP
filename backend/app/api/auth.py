"""Authentication API routes."""
from flask import Blueprint, jsonify
from ..auth.rbac import current_user, need
from ..auth.tokens import create_token
from ..auth.users import authenticate_user, get_user_by_username, create_user
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.session import get_connection

bp = Blueprint('auth_api', __name__)


@bp.post('/api/login')
def login():
    b = rjson()
    u_name = (b.get('username') or '').strip().lower()
    pwd = b.get('password') or ''
    if not u_name or not pwd:
        return jsonify(error='username and password required'), 400

    conn = get_connection()
    try:
        user = authenticate_user(conn, u_name, pwd)
    finally:
        conn.close()

    if not user:
        return jsonify(error='invalid credentials'), 401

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


@bp.post('/api/signup')
def signup():
    b = rjson()
    u_name = (b.get('username') or '').strip().lower()
    pwd = b.get('password') or ''
    full_name = (b.get('full_name') or u_name).strip()
    role = (b.get('role') or 'analyst').strip().lower()
    team = (b.get('team') or '').strip() or None
    email = (b.get('email') or f"{u_name}@barclays.com").strip().lower()

    if not u_name or len(u_name) < 3:
        return jsonify(error='username must be at least 3 characters'), 400
    if not pwd or len(pwd) < 6:
        return jsonify(error='password must be at least 6 characters'), 400
    if role not in ['analyst', 'manager', 'owner', 'executive', 'auditor', 'admin']:
        return jsonify(error='invalid role selected'), 400

    conn = get_connection()
    try:
        if get_user_by_username(conn, u_name):
            return jsonify(error='username already registered'), 409

        new_user = create_user(conn, {
            'username': u_name,
            'password': pwd,
            'full_name': full_name,
            'role': role,
            'team': team,
            'email': email
        })
    finally:
        conn.close()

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
