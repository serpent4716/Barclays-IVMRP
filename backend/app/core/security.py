"""Security and request parsing helpers."""
from flask import request
from itsdangerous import URLSafeTimedSerializer
from .config import get_secret_key


def get_token_serializer():
    return URLSafeTimedSerializer(get_secret_key(), salt='ivmrp-auth')


def rjson():
    return request.get_json(silent=True) or {}
