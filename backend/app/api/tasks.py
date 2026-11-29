"""Remediation tasks, ownership rules, unowned queue, notes/evidence, verification, and SLA API routes."""
import datetime as dt
from flask import Blueprint, jsonify, request
from ..auth.rbac import current_user, need
from ..core.config import get_today
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.models import Finding, Task
from ..db.session import get_connection, get_session
from ..db.repository import (
    add_task_note, delete_ownership_rule, get_assets, get_findings,
    get_ownership_rules, get_reassignment_history, get_sla_breach_events,
    get_sla_escalation_rules, get_task_notes, get_tasks, get_teams, log_audit,
    reassign_task, record_finding_timeline, update_task_status,
    upsert_ownership_rule, upsert_sla_escalation_rule,
)
from ..workflow.sla import compute_aging_report, compute_sla_breach_forecast, is_overdue, run_sla_and_expiry_scan
from ..workflow.state_machine import validate_transition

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


def _perform_task_status_update(tid, body):
    st = (body.get('status') or '').upper()
    if st not in ['OPEN', 'ASSIGNED', 'IN_PROGRESS', 'REMEDIATED', 'VERIFIED', 'CLOSED']:
        return jsonify(error='bad status'), 400

    cl = str(get_today()) if st == 'CLOSED' else None
    u = current_user()
    actor = u['username'] if u else 'system'
    actor_role = u.get('role') if u else None
    note = (body.get('note') or '').strip()
    evidence_link = body.get('evidence_link')
    attachment_ref = body.get('attachment_ref')

    conn = get_connection()
    try:
        t = get_tasks(conn).get(tid)
        if not t:
            return jsonify(error='not found'), 404
        if u and actor_role == 'owner' and t['fix_team'] != u.get('team'):
            return jsonify(error='forbidden: task belongs to another team'), 403

        ok, err = validate_transition(t['status'], st, actor_role=actor_role)
        if not ok:
            return jsonify(error=err), 400

        old_status = t['status']
        update_task_status(conn, tid, st, cl)
        if note or evidence_link or attachment_ref:
            add_task_note(
                conn, tid, t['finding_id'], actor,
                note or f'Status updated {old_status} -> {st}',
                old_status=old_status, new_status=st,
                evidence_link=evidence_link, attachment_ref=attachment_ref,
            )
        record_finding_timeline(
            conn, t['finding_id'], 'status_change', actor,
            note or f'Status {old_status} -> {st}',
            {'old_status': old_status, 'new_status': st, 'evidence_link': evidence_link},
        )
        log_audit(conn, actor, 'task_status', f'{tid}: {old_status} -> {st}', object_type='task', object_id=tid)
        t = get_tasks(conn).get(tid)
    finally:
        conn.close()

    audit_event('task_status', f'{tid} -> {st}')
    return jsonify(t)


@bp.patch('/api/tasks/<tid>')
@need('admin', 'analyst', 'manager', 'owner', 'verifier')
def upd(tid):
    return _perform_task_status_update(tid, rjson())


@bp.patch('/api/v1/tasks/<tid>')
@need('admin', 'analyst', 'manager', 'owner', 'verifier')
def upd_v1(tid):
    return _perform_task_status_update(tid, rjson())


@bp.post('/api/v1/tasks/<tid>/verify')
@need('admin', 'analyst', 'manager', 'verifier')
def verify_task_manual(tid):
    b = rjson()
    b['status'] = 'VERIFIED'
    b.setdefault('note', 'Verified manually by verifier')
    return _perform_task_status_update(tid, b)


@bp.get('/api/v1/tasks/<tid>/notes')
@need()
def list_task_notes_api(tid):
    conn = get_connection()
    try:
        t = get_tasks(conn).get(tid)
        if not t:
            return jsonify(error='not found'), 404
        return jsonify(notes=get_task_notes(conn, tid))
    finally:
        conn.close()


@bp.post('/api/v1/tasks/<tid>/notes')
@need('admin', 'analyst', 'manager', 'owner', 'verifier')
def add_task_note_api(tid):
    b = rjson()
    note = (b.get('note') or '').strip()
    if not note:
        return jsonify(error='note is required'), 400
    u = current_user()
    actor = u['username'] if u else 'system'
    conn = get_connection()
    try:
        t = get_tasks(conn).get(tid)
        if not t:
            return jsonify(error='not found'), 404
        if u and u.get('role') == 'owner' and t['fix_team'] != u.get('team'):
            return jsonify(error='forbidden: task belongs to another team'), 403
        row = add_task_note(
            conn, tid, t['finding_id'], actor, note,
            evidence_link=b.get('evidence_link'), attachment_ref=b.get('attachment_ref'),
        )
        return jsonify(row), 201
    finally:
        conn.close()


def _perform_reassign(tid, body, require_reason=False):
    tm = body.get('team')
    reason = (body.get('reason') or '').strip()
    new_owner = body.get('owner') or body.get('individual')
    if require_reason and not reason:
        return jsonify(error='reason is required for reassignment'), 400

    u = current_user()
    actor = u['username'] if u else 'system'
    conn = get_connection()
    try:
        t = get_tasks(conn).get(tid)
        t_data = get_teams(conn)
        if not t or tm not in t_data['description']:
            return jsonify(error='unknown task or team', teams=list(t_data['description'])), 400
        old_team = t['fix_team']
        reassign_task(conn, tid, tm, reason=reason, actor=actor, new_owner=new_owner)
        log_audit(conn, actor, 'task_reassigned', f"{tid}: {old_team} -> {tm} ({reason or 'reassigned'})", object_type='task', object_id=tid)
        t = get_tasks(conn).get(tid)
    finally:
        conn.close()

    audit_event('task_reassigned', f"{tid}: {old_team} -> {tm}")
    return jsonify(t)


@bp.patch('/api/tasks/<tid>/reassign')
@need('admin', 'analyst', 'manager')
def reassign(tid):
    return _perform_reassign(tid, rjson(), require_reason=False)


@bp.patch('/api/v1/tasks/<tid>/reassign')
@need('admin', 'analyst', 'manager')
def reassign_v1(tid):
    return _perform_reassign(tid, rjson(), require_reason=True)


@bp.get('/api/v1/tasks/<tid>/reassignments')
@need()
def task_reassignments_api(tid):
    conn = get_connection()
    try:
        return jsonify(history=get_reassignment_history(conn, tid))
    finally:
        conn.close()


@bp.get('/api/v1/ownership/rules')
@need()
def list_ownership_rules_api():
    conn = get_connection()
    try:
        return jsonify(rules=get_ownership_rules(conn))
    finally:
        conn.close()


@bp.post('/api/v1/ownership/rules')
@need('admin', 'manager')
def upsert_ownership_rule_api():
    b = rjson()
    rid = (b.get('rule_id') or '').strip()
    team = (b.get('team') or '').strip()
    if not rid or not team:
        return jsonify(error='rule_id and team are required'), 400
    u = current_user()
    actor = u['username'] if u else 'system'
    rule = {
        'rule_id': rid,
        'priority': int(b.get('priority', 100)),
        'asset_tag': b.get('asset_tag'),
        'business_unit': b.get('business_unit'),
        'asset_type': b.get('asset_type'),
        'category': b.get('category'),
        'environment': b.get('environment'),
        'team': team,
        'individual': b.get('individual'),
        'enabled': bool(b.get('enabled', True)),
    }
    conn = get_connection()
    try:
        upsert_ownership_rule(conn, rule)
        log_audit(conn, actor, 'ownership_rule_upsert', f"{rid}: team={team} priority={rule['priority']}", object_type='ownership_rule', object_id=rid)
        return jsonify(status='ok', rule=rule), 201
    finally:
        conn.close()


@bp.delete('/api/v1/ownership/rules/<rule_id>')
@need('admin', 'manager')
def delete_ownership_rule_api(rule_id):
    u = current_user()
    actor = u['username'] if u else 'system'
    conn = get_connection()
    try:
        ok = delete_ownership_rule(conn, rule_id)
        if not ok:
            return jsonify(error='rule not found'), 404
        log_audit(conn, actor, 'ownership_rule_delete', rule_id, object_type='ownership_rule', object_id=rule_id)
        return jsonify(status='ok')
    finally:
        conn.close()


@bp.get('/api/v1/findings/unowned')
@need()
def unowned_findings_api():
    conn = get_connection()
    try:
        findings = get_findings(conn)
        unowned = [f for f in findings.values() if f.get('unowned') or f.get('fix_team') == 'unassigned']
        return jsonify(findings=unowned, count=len(unowned))
    finally:
        conn.close()


@bp.post('/api/v1/findings/<fid>/assign')
@need('admin', 'manager')
def assign_unowned_finding_api(fid):
    b = rjson()
    team = (b.get('team') or '').strip()
    individual = b.get('individual')
    reason = (b.get('reason') or 'Manual manager assignment').strip()
    if not team:
        return jsonify(error='team is required'), 400
    u = current_user()
    actor = u['username'] if u else 'system'

    session = get_session()
    try:
        f = session.get(Finding, fid)
        if not f:
            return jsonify(error='finding not found'), 404
        f.fix_team = team
        f.assigned_user = individual
        f.unowned = False
        f.fix_reason = f'Manually assigned by {actor}: {reason}'
        f.updated_at = str(dt.datetime.now())[:19]
        t = session.query(Task).filter(Task.finding_id == fid).first()
        if t:
            t.fix_team = team
            if individual:
                t.business_owner = individual
            t.updated_at = f.updated_at
        session.commit()

        saved_rule = None
        if b.get('save_as_rule'):
            rule_id = b.get('rule_id') or f'OWN-AUTO-{fid}'
            saved_rule = {
                'rule_id': rule_id,
                'priority': int(b.get('priority', 50)),
                'business_unit': b.get('business_unit') or f.business_unit,
                'category': b.get('category') or f.category,
                'team': team,
                'individual': individual,
                'enabled': True,
            }
            upsert_ownership_rule(session, saved_rule)
            f.matched_rule_id = rule_id
            session.commit()
            log_audit(session, actor, 'ownership_rule_upsert', f'Saved from {fid} -> {team}', object_type='ownership_rule', object_id=rule_id)

        record_finding_timeline(session, fid, 'owner_change', actor, reason, {'team': team, 'individual': individual, 'saved_rule': saved_rule['rule_id'] if saved_rule else None})
        log_audit(session, actor, 'finding_assigned', f'{fid} -> {team}', object_type='finding', object_id=fid)
        return jsonify(status='ok', finding_id=fid, team=team, individual=individual, saved_rule=saved_rule)
    finally:
        session.close()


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


@bp.get('/api/v1/sla/breaches')
@need()
def sla_breaches_api():
    conn = get_connection()
    try:
        return jsonify(breaches=get_sla_breach_events(conn))
    finally:
        conn.close()


@bp.get('/api/v1/sla/escalations')
@need()
def get_sla_escalations_api():
    conn = get_connection()
    try:
        return jsonify(rules=get_sla_escalation_rules(conn))
    finally:
        conn.close()


@bp.put('/api/v1/sla/escalations')
@need('admin', 'manager')
def update_sla_escalations_api():
    b = rjson()
    rules = b.get('rules') or []
    if not rules:
        return jsonify(error='rules list required'), 400
    conn = get_connection()
    try:
        for r in rules:
            upsert_sla_escalation_rule(conn, r['level'], int(r['delay_days']), r['target_role'])
        return jsonify(rules=get_sla_escalation_rules(conn))
    finally:
        conn.close()


@bp.get('/api/v1/sla/aging')
@need()
def sla_aging_report_api():
    conn = get_connection()
    try:
        tasks = get_tasks(conn)
        findings = get_findings(conn)
        assets = get_assets(conn)
        return jsonify(compute_aging_report(tasks, findings, assets))
    finally:
        conn.close()


@bp.get('/api/v1/sla/forecast')
@need()
def sla_forecast_api():
    conn = get_connection()
    try:
        tasks = get_tasks(conn)
        findings = get_findings(conn)
        return jsonify(forecast=compute_sla_breach_forecast(tasks, findings))
    finally:
        conn.close()
