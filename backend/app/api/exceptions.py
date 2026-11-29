"""Risk exceptions API routes with Phase 6 types, required fields, multi-step approval, and review pack export."""
import datetime as dt
import html
from flask import Blueprint, Response, jsonify, request
from ..auth.rbac import current_user, need
from ..core.config import get_today
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.session import get_connection
from ..db.repository import (
    decide_exception, get_exceptions, get_finding_timeline, get_findings,
    insert_exception, log_audit, update_exception_approvals,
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


def _create_exception(strict=False):
    b = rjson()
    fid = b.get('finding_id')
    exc_type = (b.get('exception_type') or 'temporary').lower()
    if exc_type not in ('temporary', 'long_term'):
        return jsonify(error='exception_type must be temporary or long_term'), 400

    if strict:
        for req_f in ('justification', 'compensating_controls', 'residual_risk'):
            if not (b.get(req_f) or '').strip():
                return jsonify(error=f'{req_f} is required'), 400

    u = current_user()
    actor = u['username'] if u else 'system'
    conn = get_connection()
    try:
        findings = get_findings(conn)
        if fid not in findings:
            return jsonify(error='unknown finding_id'), 400
        f = findings[fid]
        if u and u.get('role') == 'owner' and f['fix_team'] != u.get('team'):
            return jsonify(error='forbidden: finding belongs to another team'), 403
        existing = get_exceptions(conn)
        e = f'EXC-{len(existing) + 1:03d}'
        req_approvers = ['security_architect', 'manager'] if f.get('urgency') == 'EMERGENCY' else ['manager']
        exc_obj = dict(
            exception_id=e,
            finding_id=fid,
            reason=b.get('reason') or b.get('justification', ''),
            requested_by=actor,
            status='PENDING',
            days=int(b.get('days', 30)),
            expires_at=None,
            decided_by=None,
            exception_type=exc_type,
            justification=b.get('justification') or b.get('reason', ''),
            compensating_controls=b.get('compensating_controls') or 'Pending control documentation',
            residual_risk=b.get('residual_risk') or f.get('risk_level', 'MEDIUM'),
            required_approvers=req_approvers,
            approvals=[],
            reviewer_comment=None,
            reminder_stage=0,
            created_at=str(dt.datetime.now())[:19],
        )
        insert_exception(conn, exc_obj)
        log_audit(conn, actor, 'exception_requested', f'{e} for {fid} ({exc_type})', object_type='exception', object_id=e)
    finally:
        conn.close()

    audit_event('exception_requested', e)
    return jsonify(exc_obj), 201


@bp.post('/api/exceptions')
@need('admin', 'analyst', 'owner')
def exc():
    return _create_exception(strict=False)


@bp.post('/api/v1/exceptions')
@need('admin', 'analyst', 'owner')
def exc_v1():
    return _create_exception(strict=True)


def _decide_exception(eid, enforce_multi_approval=False):
    b = rjson()
    d = b.get('decision')
    if d not in ('APPROVED', 'REJECTED'):
        return jsonify(error='bad request'), 400

    u = current_user()
    decided_by = u['username'] if u else 'system'
    approver_role = b.get('approver_role') or (u.get('role') if u else 'manager')
    comment = b.get('reviewer_comment') or b.get('comment') or ''

    conn = get_connection()
    try:
        e = get_exceptions(conn).get(eid)
        if not e:
            return jsonify(error='bad request'), 400

        approvals = list(e.get('approvals') or [])
        approvals.append({
            'actor': decided_by,
            'role': approver_role,
            'decision': d,
            'comment': comment,
            'ts': str(dt.datetime.now())[:19],
        })

        if enforce_multi_approval and d == 'APPROVED':
            req = set(e.get('required_approvers') or ['manager'])
            done_roles = {a['role'] for a in approvals if a['decision'] == 'APPROVED'}
            if not req.issubset(done_roles):
                update_exception_approvals(conn, eid, approvals, reviewer_comment=comment)
                log_audit(conn, decided_by, 'exception_partial_approval', f'{eid} approved by {approver_role}; awaiting {sorted(req - done_roles)}', object_type='exception', object_id=eid)
                updated = get_exceptions(conn).get(eid)
                updated['pending_approvers'] = sorted(req - done_roles)
                return jsonify(updated)

        exp = str(get_today() + dt.timedelta(days=e['days'])) if d == 'APPROVED' else None
        decide_exception(conn, eid, d, decided_by, exp, reviewer_comment=comment, approvals=approvals)
        log_audit(conn, decided_by, 'exception_' + d.lower(), f'{eid}: {comment}', object_type='exception', object_id=eid)
        e = get_exceptions(conn).get(eid)
    finally:
        conn.close()

    audit_event('exception_' + d.lower(), eid)
    return jsonify(e)


@bp.post('/api/exceptions/<eid>/decision')
@need('admin', 'manager')
def decide(eid):
    return _decide_exception(eid, enforce_multi_approval=False)


@bp.post('/api/v1/exceptions/<eid>/decision')
@need('admin', 'manager', 'analyst')
def decide_v1(eid):
    return _decide_exception(eid, enforce_multi_approval=True)


@bp.get('/api/v1/exceptions/<eid>/review-pack')
@need()
def exception_review_pack(eid):
    fmt = (request.args.get('format') or 'html').lower()
    conn = get_connection()
    try:
        e = get_exceptions(conn).get(eid)
        if not e:
            return jsonify(error='exception not found'), 404
        f = get_findings(conn).get(e['finding_id'], {})
        timeline = get_finding_timeline(conn, e['finding_id'])
    finally:
        conn.close()

    if fmt == 'json':
        return jsonify(exception=e, finding=f, timeline=timeline)

    factors_html = ''.join(
        f"<li>{html.escape(str(x.get('factor')))}: {html.escape(str(x.get('value')))} (+{x.get('points')})</li>"
        for x in (f.get('risk_factors') or [])
    )
    hist_html = ''.join(
        f"<li>[{html.escape(h['ts'])}] <b>{html.escape(h['event_type'])}</b> by {html.escape(h['actor'])}: {html.escape(h.get('reason') or '')}</li>"
        for h in timeline
    )
    doc = (
        f"<!doctype html><html><head><meta charset=utf-8><title>Exception Review Pack {html.escape(eid)}</title></head>"
        f"<body><h1>Exception Review Pack: {html.escape(eid)}</h1>"
        f"<p><b>Status:</b> {html.escape(e['status'])} · <b>Type:</b> {html.escape(e.get('exception_type', 'temporary'))} · "
        f"<b>Duration:</b> {e['days']} days · <b>Residual Risk:</b> {html.escape(str(e.get('residual_risk') or 'N/A'))}</p>"
        f"<p><b>Justification:</b> {html.escape(str(e.get('justification') or e.get('reason') or ''))}</p>"
        f"<p><b>Compensating Controls:</b> {html.escape(str(e.get('compensating_controls') or ''))}</p>"
        f"<p><b>Reviewer Comment:</b> {html.escape(str(e.get('reviewer_comment') or ''))}</p>"
        f"<h2>Finding: {html.escape(f.get('finding_id', ''))} ({html.escape(f.get('cve_id', ''))})</h2>"
        f"<p>Asset: {html.escape(f.get('asset_name', ''))} · Score: {f.get('risk_score', 0)}/100 ({html.escape(f.get('urgency', ''))})</p>"
        f"<h3>Risk Factors</h3><ul>{factors_html}</ul>"
        f"<h3>Chronological Timeline</h3><ul>{hist_html}</ul>"
        f"</body></html>"
    )
    return Response(doc, mimetype='text/html')
