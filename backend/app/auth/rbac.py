"""Role-based access control (RBAC) decorators and request user resolution."""
from functools import wraps
from flask import jsonify, request, has_request_context
from .tokens import verify_token


def current_user():
    if not has_request_context():
        return None
    if hasattr(request, '_cached_user'):
        return request._cached_user
    h = request.headers.get('Authorization', '')
    if not h.startswith('Bearer '):
        request._cached_user = None
        return None
    tok = h[7:].strip()
    user_info = verify_token(tok)
    request._cached_user = user_info
    return user_info


def current_role():
    u = current_user()
    return u['role'] if u else None


def need(*rs):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            u = current_user()
            if not u:
                return jsonify(error='unauthenticated'), 401
            r = u.get('role')
            if rs and r not in rs:
                return jsonify(error=f'role {r} not allowed; need {rs}'), 403
            return f(*a, **k)
        return w
    return deco
