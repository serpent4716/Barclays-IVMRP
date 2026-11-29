"""SLA overdue checks, escalation rules, pause/resume on exception, expiry reminders, and aging reports."""
import datetime as dt
from ..core.config import get_today
from ..db.repository import (
    get_exceptions, get_sla_escalation_rules, log_audit,
    process_expired_exceptions, record_finding_timeline,
    record_sla_breach_event, resume_paused_sla_task, update_exception_reminder_stage,
)


def compute_sla_category(urgency: str, criticality: str) -> str:
    return f"{(urgency or 'MEDIUM').upper()}-{(criticality or 'medium').upper()}"


def is_overdue(task, findings, today=None):
    today = today or get_today()
    finding = findings.get(task['finding_id'], {})
    if task.get('sla_paused_at') or finding.get('status') == 'EXCEPTION_APPROVED':
        return False
    return (
        task['status'] != 'CLOSED'
        and dt.date.fromisoformat(task['due_date']) < today
    )


def _pick_escalation_level(days_overdue: int, rules: list[dict]) -> tuple[str, str]:
    ordered = sorted(rules, key=lambda r: int(r['delay_days']))
    chosen = ('due_date_passed', 'team-lead')
    for r in ordered:
        if days_overdue >= int(r['delay_days']):
            chosen = (r['level'], r['target_role'])
    return chosen


def run_sla_and_expiry_scan(conn, tasks, findings, today=None):
    today = today or get_today()
    expired = process_expired_exceptions(conn, str(today))

    # Resume paused SLA clocks for expired exceptions
    expired_fids = {e['finding_id'] for e in expired}
    for t in tasks.values():
        if t['finding_id'] in expired_fids and t.get('sla_paused_at'):
            paused_dt = dt.date.fromisoformat(t['sla_paused_at'])
            paused_days = max(0, (today - paused_dt).days)
            resume_paused_sla_task(conn, t['task_id'], paused_days, str(today))
            record_finding_timeline(
                conn, t['finding_id'], 'sla_resumed', 'system',
                f"Exception expired; SLA clock resumed (+{paused_days} paused days)",
                {'paused_days': paused_days},
            )

    # Expiry reminders at 14, 7, 1 day before expiry
    reminders = []
    for exc in get_exceptions(conn).values():
        if exc['status'] != 'APPROVED' or not exc.get('expires_at'):
            continue
        days_left = (dt.date.fromisoformat(exc['expires_at']) - today).days
        stage = int(exc.get('reminder_stage') or 0)
        new_stage = None
        if 0 <= days_left <= 1 and stage < 1:
            new_stage = 1
        elif 1 < days_left <= 7 and stage < 7:
            new_stage = 7
        elif 7 < days_left <= 14 and stage < 14:
            new_stage = 14
        if new_stage is not None:
            update_exception_reminder_stage(conn, exc['exception_id'], new_stage)
            msg = f"Exception {exc['exception_id']} expires in {days_left} day(s) (threshold {new_stage}d)"
            log_audit(conn, 'system', 'exception_expiry_reminder', msg, object_type='exception', object_id=exc['exception_id'])
            record_finding_timeline(conn, exc['finding_id'], 'exception_reminder', 'system', msg, {'days_left': days_left})
            reminders.append({'exception_id': exc['exception_id'], 'finding_id': exc['finding_id'], 'days_left': days_left, 'threshold': new_stage})

    rules = get_sla_escalation_rules(conn)
    overdue_tasks = []
    for t in tasks.values():
        if t['status'] not in ['REMEDIATED', 'VERIFIED', 'CLOSED'] and is_overdue(t, findings, today):
            days_od = max(1, (today - dt.date.fromisoformat(t['due_date'])).days)
            level, target_role = _pick_escalation_level(days_od, rules)
            record_sla_breach_event(conn, t['task_id'], t['finding_id'], t['fix_team'], t['urgency'], level, target_role, days_od)
            overdue_tasks.append({
                'task_id': t['task_id'],
                'finding_id': t['finding_id'],
                'cve_id': t['cve_id'],
                'asset_name': t['asset_name'],
                'fix_team': t['fix_team'],
                'urgency': t['urgency'],
                'due_date': t['due_date'],
                'days_overdue': days_od,
                'escalation_level': level,
                'status': t['status'],
                'escalated_to': target_role,
            })
    return expired, overdue_tasks


def compute_aging_report(tasks: dict, findings: dict, assets: dict, today=None) -> dict:
    today = today or get_today()
    buckets = {'0-7d': 0, '8-30d': 0, '31-60d': 0, '60d+': 0}
    by_team, by_owner, by_urgency, by_bu = {}, {}, {}, {}

    def _bump(grp, key, bkt, overdue_flag):
        d = grp.setdefault(key, {'0-7d': 0, '8-30d': 0, '31-60d': 0, '60d+': 0, 'total': 0, 'overdue': 0})
        d[bkt] += 1
        d['total'] += 1
        if overdue_flag:
            d['overdue'] += 1

    for t in tasks.values():
        if t['status'] == 'CLOSED':
            continue
        f = findings.get(t['finding_id'], {})
        a = assets.get(f.get('asset_id', ''), {})
        created_str = (t.get('created_at') or str(today))[:10]
        age = max(0, (today - dt.date.fromisoformat(created_str)).days)
        bkt = '0-7d' if age <= 7 else ('8-30d' if age <= 30 else ('31-60d' if age <= 60 else '60d+'))
        od = is_overdue(t, findings, today)
        buckets[bkt] += 1
        _bump(by_team, t['fix_team'], bkt, od)
        _bump(by_owner, f.get('assigned_user') or t.get('business_owner') or 'unassigned', bkt, od)
        _bump(by_urgency, t['urgency'], bkt, od)
        _bump(by_bu, a.get('business_unit') or f.get('business_unit') or 'Unknown', bkt, od)

    return {
        'buckets': buckets,
        'by_team': by_team,
        'by_owner': by_owner,
        'by_urgency': by_urgency,
        'by_business_unit': by_bu,
    }


def compute_sla_breach_forecast(tasks: dict, findings: dict, today=None) -> list[dict]:
    """Predicts SLA breach likelihood (0.0-1.0) for open tasks from remaining time and status."""
    today = today or get_today()
    out = []
    for t in tasks.values():
        if t['status'] in ('REMEDIATED', 'VERIFIED', 'CLOSED') or t.get('sla_paused_at'):
            continue
        f = findings.get(t['finding_id'], {})
        if f.get('status') == 'EXCEPTION_APPROVED':
            continue
        days_left = (dt.date.fromisoformat(t['due_date']) - today).days
        if days_left < 0:
            prob = 1.0
        elif days_left == 0:
            prob = 0.9
        elif days_left <= 2:
            prob = 0.75 if t['status'] == 'ASSIGNED' else 0.55
        elif days_left <= 7:
            prob = 0.45 if t['status'] == 'ASSIGNED' else 0.25
        else:
            prob = 0.1
        tier = 'CRITICAL' if prob >= 0.8 else ('HIGH' if prob >= 0.5 else ('MODERATE' if prob >= 0.25 else 'LOW'))
        out.append({
            'task_id': t['task_id'],
            'finding_id': t['finding_id'],
            'cve_id': t['cve_id'],
            'asset_name': t['asset_name'],
            'fix_team': t['fix_team'],
            'urgency': t['urgency'],
            'due_date': t['due_date'],
            'days_remaining': days_left,
            'breach_probability': prob,
            'forecast_tier': tier,
        })
    out.sort(key=lambda x: (-x['breach_probability'], x['days_remaining']))
    return out
