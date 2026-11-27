"""SLA overdue checks and exception expiry scan."""
import datetime as dt
from ..core.config import get_today
from ..db.repository import process_expired_exceptions


def is_overdue(task, findings, today=None):
    today = today or get_today()
    finding = findings.get(task['finding_id'], {})
    return (
        task['status'] != 'CLOSED'
        and dt.date.fromisoformat(task['due_date']) < today
        and finding.get('status') != 'EXCEPTION_APPROVED'
    )


def run_sla_and_expiry_scan(conn, tasks, findings, today=None):
    today = today or get_today()
    expired = process_expired_exceptions(conn, str(today))

    overdue_tasks = []
    for t in tasks.values():
        if t['status'] not in ['REMEDIATED', 'VERIFIED', 'CLOSED'] and is_overdue(t, findings, today):
            overdue_tasks.append({
                'task_id': t['task_id'],
                'finding_id': t['finding_id'],
                'cve_id': t['cve_id'],
                'asset_name': t['asset_name'],
                'fix_team': t['fix_team'],
                'urgency': t['urgency'],
                'due_date': t['due_date'],
                'status': t['status'],
                'escalated_to': 'vulnerability-manager',
            })
    return expired, overdue_tasks
