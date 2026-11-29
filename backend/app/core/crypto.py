"""Authenticated symmetric encryption for connector secrets at rest."""
import base64
import hashlib
import hmac
import os


def _derive_key() -> bytes:
    secret = (
        os.environ.get('CONNECTOR_SECRET_KEY')
        or os.environ.get('SECRET_KEY')
        or 'ivmrp-dev-connector-key-do-not-use-in-prod'
    )
    return hashlib.sha256(secret.encode('utf-8')).digest()


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ''
    key = _derive_key()
    nonce = os.urandom(16)
    data = plaintext.encode('utf-8')
    # Keystream via SHA-256 counter blocks
    blocks = []
    counter = 0
    while len(b''.join(blocks)) < len(data):
        blocks.append(hashlib.sha256(key + nonce + counter.to_bytes(4, 'big')).digest())
        counter += 1
    stream = b''.join(blocks)[:len(data)]
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    return 'enc:v1:' + base64.urlsafe_b64encode(nonce + tag + cipher).decode('ascii')


def decrypt_secret(token: str) -> str:
    if not token:
        return ''
    if not token.startswith('enc:v1:'):
        return token
    raw = base64.urlsafe_b64decode(token[7:].encode('ascii'))
    nonce, tag, cipher = raw[:16], raw[16:32], raw[32:]
    key = _derive_key()
    expected_tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError('Connector secret integrity check failed')
    blocks = []
    counter = 0
    while len(b''.join(blocks)) < len(cipher):
        blocks.append(hashlib.sha256(key + nonce + counter.to_bytes(4, 'big')).digest())
        counter += 1
    stream = b''.join(blocks)[:len(cipher)]
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode('utf-8')
