"""Remediation tasks and SLA governance API routes."""
from flask import Blueprint, jsonify, request
from ..auth.rbac import current_user, need
from ..core.config import get_today
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.session import get_connection
from ..db.repository import (
    get_findings, get_tasks, get_teams, update_task_status, reassign_task
)
from ..workflow.sla import is_overdue, run_sla_and_expiry_scan

bp = Blueprint('tasks_api', __name__)


@bp.get('/api/tasks')
@need()
def tasks():
    conn = get_connection()
    try:
        all_tasks = get_tasks(conn)
        findings = get_findings(conn)
    finally:
        conn.close()

    r = list(all_tasks.values())
    u = current_user()
    req_team = request.args.get('team')

    if u and u.get('role') == 'owner':
        r = [t for t in r if t['fix_team'] == u.get('team')]
    elif req_team and req_team != 'all':
        r = [t for t in r if t['fix_team'] == req_team]

    for k in ('urgency', 'status'):
        if request.args.get(k):
            r = [t for t in r if t[k] == request.args.get(k)]
    return jsonify(sorted(
        [dict(t, overdue=is_overdue(t, findings)) for t in r],
        key=lambda t: -findings[t['finding_id']]['risk_score']
    ))


@bp.patch('/api/tasks/<tid>')
@need('admin', 'analyst', 'manager', 'owner')
def upd(tid):
    st = rjson().get('status')
    if st not in ['OPEN', 'ASSIGNED', 'IN_PROGRESS', 'REMEDIATED', 'VERIFIED', 'CLOSED']:
        return jsonify(error='bad status'), 400

    cl = str(get_today()) if st == 'CLOSED' else None
    u = current_user()
    conn = get_connection()
    try:
        t = get_tasks(conn).get(tid)
        if not t:
            return jsonify(error='not found'), 404
        if u and u.get('role') == 'owner' and t['fix_team'] != u.get('team'):
            return jsonify(error='forbidden: task belongs to another team'), 403
        update_task_status(conn, tid, st, cl)
        t = get_tasks(conn).get(tid)
    finally:
        conn.close()

    audit_event('task_status', f'{tid} -> {st}')
    return jsonify(t)


@bp.patch('/api/tasks/<tid>/reassign')
@need('admin', 'analyst', 'manager')
def reassign(tid):
    tm = rjson().get('team')
    conn = get_connection()
    try:
        t = get_tasks(conn).get(tid)
        t_data = get_teams(conn)
        if not t or tm not in t_data['description']:
            return jsonify(error='unknown task or team', teams=list(t_data['description'])), 400
        old_team = t['fix_team']
        reassign_task(conn, tid, tm)
        t = get_tasks(conn).get(tid)
    finally:
        conn.close()

    audit_event('task_reassigned', f"{tid}: {old_team} -> {tm}")
    return jsonify(t)


@bp.get('/api/sla/overdue')
@need()
def od():
    conn = get_connection()
    try:
        all_tasks = get_tasks(conn)
        findings = get_findings(conn)
    finally:
        conn.close()
    u = current_user()
    tasks_list = all_tasks.values()
    if u and u.get('role') == 'owner':
        tasks_list = [t for t in tasks_list if t['fix_team'] == u.get('team')]
    return jsonify([
        dict(t, escalated=True, escalate_to='vulnerability-manager')
        for t in tasks_list
        if is_overdue(t, findings)
    ])


@bp.post('/api/jobs/check-sla-and-expiry')
@need('admin', 'manager', 'analyst')
def check_sla_and_expiry():
    today = get_today()
    conn = get_connection()
    try:
        all_tasks = get_tasks(conn)
        findings = get_findings(conn)
        expired, overdue_tasks = run_sla_and_expiry_scan(conn, all_tasks, findings, today)
    finally:
        conn.close()

    if expired:
        audit_event('job_expiry', f'Auto-expired {len(expired)} exception(s): {[x["exception_id"] for x in expired]}')
    if overdue_tasks:
        audit_event('job_sla_scan', f'Identified {len(overdue_tasks)} overdue remediation task(s)')

    return jsonify(
        expired_count=len(expired),
        expired_exceptions=expired,
        overdue_count=len(overdue_tasks),
        overdue_tasks=overdue_tasks,
        scanned_at=str(today)
    )
