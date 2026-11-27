"""User management helpers."""
from werkzeug.security import check_password_hash
from ..db.repository import get_user_by_username, list_users, create_user


def authenticate_user(conn, username, password):
    user = get_user_by_username(conn, username)
    if not user or not check_password_hash(user['password_hash'], password):
        return None
    return user


__all__ = ['authenticate_user', 'get_user_by_username', 'list_users', 'create_user']
