"""Token creation and verification."""
from itsdangerous import BadSignature, SignatureExpired
from ..core.config import ROLES
from ..core.security import get_token_serializer
from ..db.session import get_connection
from ..db.repository import get_user_by_username


def create_token(user):
    serializer = get_token_serializer()
    return serializer.dumps(dict(
        user_id=user['user_id'],
        username=user['username'],
        role=user['role'],
        team=user['team'],
        full_name=user['full_name']
    ))


def verify_token(tok):
    serializer = get_token_serializer()
    try:
        data = serializer.loads(tok, max_age=86400 * 7)
        if isinstance(data, dict) and 'username' in data:
            return data
    except (BadSignature, SignatureExpired):
        pass

    # Backward-compatible demo token: tok-<role> (to be removed in Phase 2.1)
    if tok.startswith('tok-'):
        r = tok[4:]
        if r in ROLES:
            conn = get_connection()
            try:
                u = get_user_by_username(conn, r)
            finally:
                conn.close()
            if u:
                return dict(user_id=u['user_id'], username=u['username'], role=u['role'], team=u['team'], full_name=u['full_name'])
            return dict(user_id=f'USR-{r}', username=r, role=r, team='backend-dev-team' if r == 'owner' else None, full_name=r.capitalize())

    return None
