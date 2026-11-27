"""Audit logging helper backed by persistent database with secret redaction."""
from ..ai.redaction import redact_secrets
from ..auth.rbac import current_user
from ..db.repository import log_audit
from ..db.session import get_connection


def audit_event(action, detail):
    """Records an audit event with the current authenticated username and redacted detail."""
    conn = get_connection()
    try:
        u = current_user()
        uname = u['username'] if u else 'system'
        log_audit(conn, uname, action, redact_secrets(str(detail)))
    finally:
        conn.close()
