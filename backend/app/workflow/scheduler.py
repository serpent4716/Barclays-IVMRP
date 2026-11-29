"""Scheduled background job runner for SLA scans, expiry, connectors, KEV sync, and snapshots."""
import datetime as dt
import threading
import time
from ..db.repository import get_findings, get_tasks, list_connectors, upsert_feed_metadata
from ..db.session import get_session
from ..ingest.pipeline import run_pipeline
from .sla import run_sla_and_expiry_scan

_LAST_SCHEDULE_RUN = {
    'last_run_at': None,
    'status': 'idle',
    'summary': None,
}
_SCHEDULER_STARTED = False


def get_schedule_status() -> dict:
    return dict(_LAST_SCHEDULE_RUN)


def run_scheduled_cycle(database_url=None) -> dict:
    """Executes one full scheduled cycle: SLA/expiry scan, pipeline & risk snapshot, and feed check."""
    session = get_session(database_url)
    try:
        tasks = get_tasks(session)
        findings = get_findings(session)
        expired, overdue = run_sla_and_expiry_scan(session, tasks, findings)
        conns = [c for c in list_connectors(session) if c.get('enabled')]
        upsert_feed_metadata(session, 'scheduler', 'internal-worker', len(overdue), status='ok')
    finally:
        session.close()

    pipe_res = run_pipeline(database_url=database_url, actor='scheduler')
    summary = {
        'ran_at': str(dt.datetime.now())[:19],
        'expired_exceptions': len(expired),
        'overdue_tasks': len(overdue),
        'enabled_connectors': len(conns),
        'canonical_findings': pipe_res['canonical_findings'],
    }
    _LAST_SCHEDULE_RUN.update({'last_run_at': summary['ran_at'], 'status': 'ok', 'summary': summary})
    return summary


def start_background_scheduler(interval_seconds: int = 3600):
    global _SCHEDULER_STARTED
    if _SCHEDULER_STARTED:
        return
    _SCHEDULER_STARTED = True

    def _loop():
        while True:
            time.sleep(interval_seconds)
            try:
                run_scheduled_cycle()
            except Exception as e:
                _LAST_SCHEDULE_RUN.update({'status': 'error', 'summary': {'error': str(e)}})

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
