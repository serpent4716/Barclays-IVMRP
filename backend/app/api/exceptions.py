"""Risk exceptions API routes."""
import datetime as dt
from flask import Blueprint, jsonify
from ..auth.rbac import current_user, need
from ..core.config import get_today
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.session import get_connection
from ..db.repository import (
    get_findings, get_exceptions, insert_exception, decide_exception
)

bp = Blueprint('exceptions_api', __name__)


@bp.get('/api/exceptions')
@need()
def excs():
    conn = get_connection()
    try:
        all_excs = list(get_exceptions(conn).values())
        u = current_user()
        if u and u.get('role') == 'owner':
            findings = get_findings(conn)
            all_excs = [
                e for e in all_excs
                if findings.get(e['finding_id'], {}).get('fix_team') == u.get('team')
            ]
        return jsonify(all_excs)
    finally:
        conn.close()


@bp.post('/api/exceptions')
@need('admin', 'analyst', 'owner')
def exc():
    b = rjson()
    fid = b.get('finding_id')
    u = current_user()
    conn = get_connection()
    try:
        findings = get_findings(conn)
        if fid not in findings:
            return jsonify(error='unknown finding_id'), 400
        if u and u.get('role') == 'owner' and findings[fid]['fix_team'] != u.get('team'):
            return jsonify(error='forbidden: finding belongs to another team'), 403
        existing = get_exceptions(conn)
        e = f'EXC-{len(existing) + 1:03d}'
        exc_obj = dict(
            exception_id=e,
            finding_id=fid,
            reason=b.get('reason', ''),
            requested_by=u['username'] if u else 'system',
            status='PENDING',
            days=int(b.get('days', 30)),
            expires_at=None,
            decided_by=None,
            created_at=str(dt.datetime.now())[:19]
        )
        insert_exception(conn, exc_obj)
    finally:
        conn.close()

    audit_event('exception_requested', e)
    return jsonify(exc_obj), 201


@bp.post('/api/exceptions/<eid>/decision')
@need('admin', 'manager')
def decide(eid):
    d = rjson().get('decision')
    if d not in ('APPROVED', 'REJECTED'):
        return jsonify(error='bad request'), 400

    u = current_user()
    decided_by = u['username'] if u else 'system'
    conn = get_connection()
    try:
        e = get_exceptions(conn).get(eid)
        if not e:
            return jsonify(error='bad request'), 400
        exp = str(get_today() + dt.timedelta(days=e['days'])) if d == 'APPROVED' else None
        decide_exception(conn, eid, d, decided_by, exp)
        e = get_exceptions(conn).get(eid)
    finally:
        conn.close()

    audit_event('exception_' + d.lower(), eid)
    return jsonify(e)
