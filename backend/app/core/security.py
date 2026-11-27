"""Security and request parsing helpers."""
import re
from flask import request
from itsdangerous import URLSafeTimedSerializer
from .config import get_secret_key


def get_token_serializer():
    return URLSafeTimedSerializer(get_secret_key(), salt='ivmrp-auth')


def rjson():
    return request.get_json(silent=True) or {}


def validate_password(password):
    """Enforces password policy: >= 8 chars, at least 1 letter and 1 digit."""
    if not password or len(password) < 8:
        return False, 'password must be at least 8 characters'
    if not re.search(r'[A-Za-z]', password) or not re.search(r'\d', password):
        return False, 'password must contain at least one letter and one digit'
    return True, None
