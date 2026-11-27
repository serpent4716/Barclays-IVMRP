"""Risk exceptions API routes."""
import datetime as dt
from flask import Blueprint, jsonify
from ..auth.rbac import current_role, need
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
        return jsonify(list(get_exceptions(conn).values()))
    finally:
        conn.close()


@bp.post('/api/exceptions')
@need('admin', 'analyst', 'owner')
def exc():
    b = rjson()
    fid = b.get('finding_id')
    conn = get_connection()
    try:
        findings = get_findings(conn)
        if fid not in findings:
            return jsonify(error='unknown finding_id'), 400
        existing = get_exceptions(conn)
        e = f'EXC-{len(existing) + 1:03d}'
        exc_obj = dict(
            exception_id=e,
            finding_id=fid,
            reason=b.get('reason', ''),
            requested_by=current_role(),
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

    conn = get_connection()
    try:
        e = get_exceptions(conn).get(eid)
        if not e:
            return jsonify(error='bad request'), 400
        exp = str(get_today() + dt.timedelta(days=e['days'])) if d == 'APPROVED' else None
        decide_exception(conn, eid, d, current_role(), exp)
        e = get_exceptions(conn).get(eid)
    finally:
        conn.close()

    audit_event('exception_' + d.lower(), eid)
    return jsonify(e)
