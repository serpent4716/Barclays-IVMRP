"""Prompt and log redaction filter as a last line of defence against secret leakage."""
import re

SECRET_PATTERNS = [
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----'),
    re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
    re.compile(r'\bASIA[0-9A-Z]{16}\b'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9_]{20,}\b'),
    re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b'),
    re.compile(r'\bxox[baprs]-[0-9A-Za-z-]{10,}\b'),
    re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),
    re.compile(r'(["\']?(?:Secret|secret|secret_value|Raw|raw|api_key|apikey|password|private_key)["\']?\s*[:=]\s*["\'])([^"\'\n]{6,})(["\'])'),
]


def redact_secrets(text: str) -> str:
    if not text or not isinstance(text, str):
        return text
    out = text
    for i, pat in enumerate(SECRET_PATTERNS):
        if i == len(SECRET_PATTERNS) - 1:
            out = pat.sub(r'\1[REDACTED_SECRET]\3', out)
        else:
            out = pat.sub('[REDACTED_SECRET]', out)
    return out
