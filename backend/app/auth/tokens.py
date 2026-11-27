"""Token creation, expiry, and revocation verification."""
import datetime as dt
import uuid
from itsdangerous import BadSignature, SignatureExpired
from ..core.config import get_token_ttl
from ..core.security import get_token_serializer
from ..db.session import get_session
from ..db.repository import is_token_revoked


def create_token(user):
    serializer = get_token_serializer()
    jti = uuid.uuid4().hex
    ttl = get_token_ttl()
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=ttl)).isoformat()
    return serializer.dumps(dict(
        jti=jti,
        exp=exp,
        user_id=user['user_id'],
        username=user['username'],
        role=user['role'],
        team=user['team'],
        full_name=user['full_name']
    ))


def verify_token(tok):
    serializer = get_token_serializer()
    try:
        data = serializer.loads(tok, max_age=get_token_ttl())
        if not isinstance(data, dict) or 'username' not in data:
            return None
    except (BadSignature, SignatureExpired):
        return None

    jti = data.get('jti')
    if jti:
        session = get_session()
        try:
            if is_token_revoked(session, jti):
                return None
        finally:
            session.close()

    return data
