"""Audit logging helper backed by persistent database."""
from ..auth.rbac import current_user
from ..db.session import get_connection
from ..db.repository import log_audit


def audit_event(action, detail):
    """Records an audit event with the current authenticated username."""
    conn = get_connection()
    try:
        u = current_user()
        uname = u['username'] if u else 'system'
        log_audit(conn, uname, action, detail)
    finally:
        conn.close()
