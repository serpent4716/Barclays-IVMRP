"""Secret masking and fingerprinting at the ingestion boundary."""
import hashlib
import os
from ..ai.redaction import redact_secrets


def _mask_salt() -> str:
    return os.environ.get('SECRET_MASK_SALT') or os.environ.get('SECRET_KEY') or 'ivmrp-fingerprint-salt-2026'


def fingerprint_secret(raw_secret: str, secret_type: str = '', location_key: str = '') -> str:
    """Computes a salted SHA-256 fingerprint without storing the raw secret."""
    payload = f"{_mask_salt()}|{secret_type}|{location_key}|{raw_secret}".encode('utf-8')
    return 'sha256:' + hashlib.sha256(payload).hexdigest()[:24]


def classify_secret_type(rule_id: str) -> str:
    r = (rule_id or '').lower()
    if 'private' in r or 'rsa' in r or 'pem' in r or 'ssh' in r:
        return 'private key'
    if 'token' in r or 'jwt' in r or 'pat' in r or 'oauth' in r:
        return 'token'
    if 'pass' in r or 'pwd' in r:
        return 'password'
    return 'API key'


def mask_secret(value: str) -> str:
    return '****' if value else ''


def sanitize_secret_record(rec: dict, detector: str = 'gitleaks') -> dict:
    """Strips any raw secret from rec at the ingestion boundary and attaches masked metadata."""
    cleaned = dict(rec)
    raw_secret = ''
    for key in ('secret_value', 'Secret', 'Raw', 'password', 'token', 'api_key'):
        if key in cleaned and cleaned[key]:
            raw_secret = str(cleaned[key])
            cleaned[key] = '****'

    rule_id = cleaned.get('secret_type') or cleaned.get('RuleID') or cleaned.get('cve_id') or 'secret-leak'
    secret_type = classify_secret_type(rule_id)
    repo = cleaned.get('repo') or cleaned.get('host') or ''
    file_path = cleaned.get('file') or ''
    line = int(cleaned.get('line') or 0)
    commit = cleaned.get('commit') or ''
    loc_key = f"{repo}:{file_path}:{line}:{commit}"

    fp = (
        cleaned.get('secret_fingerprint')
        or cleaned.get('fingerprint')
        or fingerprint_secret(raw_secret or loc_key, secret_type, loc_key)
    )
    validity = cleaned.get('validity') or 'unknown'
    if validity not in ('unknown', 'active', 'revoked'):
        validity = 'unknown'
    exposure = cleaned.get('exposure') or 'private repo'
    if exposure not in ('private repo', 'public repo', 'artifact'):
        exposure = 'private repo'

    cleaned['finding_type'] = 'secret_exposure'
    cleaned['category'] = 'secret_exposure'
    cleaned['secret_fingerprint'] = fp
    cleaned['secret_metadata'] = {
        'secret_type': secret_type,
        'location': {
            'repo': repo,
            'file': file_path,
            'line': line,
            'commit': commit,
        },
        'detector': cleaned.get('detector') or detector,
        'fingerprint': fp,
        'validity': validity,
        'exposure': exposure,
        'masked_value': '****',
        'policy_label': 'value hidden by policy',
    }
    return cleaned


def mask_raw_text_for_storage(raw_text: str) -> str:
    """Redacts any raw secret patterns before persisting raw import content."""
    return redact_secrets(raw_text)
