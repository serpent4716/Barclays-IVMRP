"""Platform analytics & KPI metrics computed directly from database state."""
import datetime as dt
from ..core.config import get_today
from ..db.repository import get_assets, get_sources, get_findings, get_tasks, get_exceptions
from .sla import is_overdue


def compute_stats(conn, today=None):
    today = today or get_today()
    assets = get_assets(conn)
    sources = get_sources(conn)
    findings = get_findings(conn)
    tasks = get_tasks(conn)
    exceptions = get_exceptions(conn)

    F = list(findings.values())
    T = list(tasks.values())
    od_ = [t for t in T if is_overdue(t, findings, today)]
    cl = [t for t in T if t.get('closed_at')]

    bu, tm, ur = {}, {}, {}
    for f in F:
        b = bu.setdefault(f['business_unit'], dict(findings=0, emergency=0, avg_risk=0))
        b['findings'] += 1
        b['emergency'] += f['urgency'] == 'EMERGENCY'
        b['avg_risk'] += f['risk_score']
        ur[f['urgency']] = ur.get(f['urgency'], 0) + 1
    for b in bu.values():
        b['avg_risk'] = round(b['avg_risk'] / b['findings'], 1)

    for t in T:
        w = tm.setdefault(t['fix_team'], dict(open=0, emergency=0, overdue=0))
        if t['status'] != 'CLOSED':
            w['open'] += 1
            w['emergency'] += t['urgency'] == 'EMERGENCY'
        w['overdue'] += is_overdue(t, findings, today)

    open_emerg = sum(t['urgency'] == 'EMERGENCY' and t['status'] != 'CLOSED' for t in T)
    return dict(
        total_findings=len(F),
        emergency_findings=ur.get('EMERGENCY', 0),
        open_emergency_tasks=open_emerg,
        critical_findings=sum(f['risk_level'] == 'CRITICAL' for f in F),
        overdue_findings=len(od_),
        sla_compliance=round(100 * (1 - len(od_) / max(len(T), 1)), 1),
        average_mttr_days=round(
            sum(
                (dt.date.fromisoformat(t['closed_at']) - dt.date.fromisoformat(findings[t['finding_id']]['first_seen'])).days
                for t in cl
            ) / len(cl),
            1,
        ) if cl else 0,
        average_risk_score=round(sum(f['risk_score'] for f in F) / max(len(F), 1), 1),
        assets=len(assets),
        sources=len(sources),
        open_exceptions=sum(e['status'] == 'PENDING' for e in exceptions.values()),
        by_urgency=ur,
        by_business_unit=bu,
        by_team=tm,
    )
