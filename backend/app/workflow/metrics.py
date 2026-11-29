"""Operational queues, connector/import health, team throughput, executive metrics, and deterministic recommendations."""
import datetime as dt
from sqlalchemy import select
from ..core.config import get_today
from ..db.models import FindingTimeline, TaskNote
from ..db.repository import (
    get_assets, get_exceptions, get_findings, get_intel, get_sources, get_tasks,
    list_connectors, list_import_jobs, list_risk_snapshots,
)
from ..graph.path_engine import compute_choke_points, compute_detailed_paths
from .sla import compute_aging_report, is_overdue

EFFORT_DAYS_BY_CATEGORY = {
    'secret_exposure': 0.5,
    'frontend-lib': 1.0,
    'java-library': 1.0,
    'web-app': 1.5,
    'web-server': 1.5,
    'container': 1.5,
    'cloud': 1.5,
    'identity': 2.0,
    'file-transfer': 2.0,
    'os': 2.0,
    'network': 2.5,
    'database': 3.0,
}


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


def build_risk_snapshot_payload(assets: dict, findings: dict, attack_paths_count: int, today=None) -> dict:
    today = today or get_today()
    total_risk = 0.0
    exposed_risk = 0.0
    per_bu, per_service, urgency_mix = {}, {}, {}

    for f in findings.values():
        if f.get('status') in ('VERIFIED', 'CLOSED'):
            continue
        sc = float(f.get('risk_score') or 0)
        a = assets.get(f['asset_id'], {})
        total_risk += sc
        if a.get('internet_exposed'):
            exposed_risk += sc
        bu = f.get('business_unit') or 'Unknown'
        per_bu[bu] = round(per_bu.get(bu, 0.0) + sc, 1)
        svc = a.get('business_service') or 'Unknown'
        per_service[svc] = round(per_service.get(svc, 0.0) + sc, 1)
        u = f.get('urgency') or 'MEDIUM'
        urgency_mix[u] = urgency_mix.get(u, 0) + 1

    return {
        'snapshot_date': str(today),
        'total_risk': round(total_risk, 1),
        'exposed_risk': round(exposed_risk, 1),
        'per_bu': per_bu,
        'per_service': per_service,
        'urgency_mix': urgency_mix,
        'attack_paths_count': attack_paths_count,
        'is_synthetic': False,
    }


def compute_operational_queues(session, today=None) -> dict:
    today = today or get_today()
    findings = get_findings(session)
    tasks = get_tasks(session)

    noted_tids = {r for r in session.scalars(select(TaskNote.task_id)).all()}
    reopened_fids = {
        r for r in session.scalars(
            select(FindingTimeline.finding_id).where(FindingTimeline.event_type.in_(['reopened_on_rescan', 'reopen']))
        ).all()
    }

    awaiting_triage = [
        t for t in tasks.values()
        if t['status'] in ('OPEN', 'ASSIGNED') and t['task_id'] not in noted_tids
    ]
    unowned = [f for f in findings.values() if f.get('unowned') or f.get('fix_team') == 'unassigned']
    pending_verification = [t for t in tasks.values() if t['status'] == 'REMEDIATED']
    reopened = [t for t in tasks.values() if t['finding_id'] in reopened_fids]
    due_in_48h = [
        t for t in tasks.values()
        if t['status'] not in ('REMEDIATED', 'VERIFIED', 'CLOSED')
        and 0 <= (dt.date.fromisoformat(t['due_date']) - today).days <= 2
    ]

    overdue_by_owner_and_sla = {}
    for t in tasks.values():
        if t['status'] not in ('REMEDIATED', 'VERIFIED', 'CLOSED') and is_overdue(t, findings, today):
            f = findings.get(t['finding_id'], {})
            owner = f.get('assigned_user') or t.get('business_owner') or 'unassigned'
            sla_cat = t.get('sla_category') or t['urgency']
            key = f"{owner}|{sla_cat}"
            grp = overdue_by_owner_and_sla.setdefault(key, {'owner': owner, 'sla_category': sla_cat, 'count': 0, 'task_ids': []})
            grp['count'] += 1
            grp['task_ids'].append(t['task_id'])

    return {
        'awaiting_triage': awaiting_triage,
        'unowned': unowned,
        'overdue_by_owner_and_sla': list(overdue_by_owner_and_sla.values()),
        'due_in_48h': due_in_48h,
        'reopened': reopened,
        'pending_verification': pending_verification,
        'counts': {
            'awaiting_triage': len(awaiting_triage),
            'unowned': len(unowned),
            'overdue_groups': len(overdue_by_owner_and_sla),
            'due_in_48h': len(due_in_48h),
            'reopened': len(reopened),
            'pending_verification': len(pending_verification),
        },
    }


def compute_import_and_connector_health(session, today=None) -> dict:
    today = today or get_today()
    jobs = list_import_jobs(session)[:50]
    connectors = list_connectors(session)
    sources = get_sources(session)

    last_by_source = {}
    for j in jobs:
        sid = j['source_id']
        if sid not in last_by_source:
            last_by_source[sid] = j['created_at']

    stale_sources = []
    for sid, cfg in sources.items():
        latest_date = None
        for r in cfg.get('records', []):
            fs = r.get('first_seen')
            if fs and (not latest_date or fs > latest_date):
                latest_date = fs
        if sid in last_by_source:
            jdate = last_by_source[sid][:10]
            if not latest_date or jdate > latest_date:
                latest_date = jdate
        if latest_date:
            age = (today - dt.date.fromisoformat(latest_date[:10])).days
            if age > 7:
                stale_sources.append({'source_id': sid, 'name': cfg['name'], 'last_activity': latest_date, 'days_stale': age})

    failed_jobs = [j for j in jobs if j['status'] == 'FAILED']
    return {
        'imports': {
            'last_run': jobs[0] if jobs else None,
            'total_jobs': len(jobs),
            'failed_jobs': len(failed_jobs),
            'recent_failures': failed_jobs[:10],
        },
        'connectors': connectors,
        'stale_sources': stale_sources,
    }


def compute_team_metrics(session, today=None) -> dict:
    today = today or get_today()
    tasks = get_tasks(session)
    findings = get_findings(session)
    assets = get_assets(session)

    workload = {}
    closed_per_week = {}
    for t in tasks.values():
        tm = t['fix_team']
        w = workload.setdefault(tm, {'team': tm, 'open': 0, 'emergency': 0, 'overdue': 0, 'closed': 0})
        if t['status'] == 'CLOSED':
            w['closed'] += 1
            if t.get('closed_at'):
                yr, wk, _ = dt.date.fromisoformat(t['closed_at'][:10]).isocalendar()
                wk_key = f"{yr}-W{wk:02d}"
                cw = closed_per_week.setdefault(tm, {})
                cw[wk_key] = cw.get(wk_key, 0) + 1
        else:
            w['open'] += 1
            if t['urgency'] == 'EMERGENCY':
                w['emergency'] += 1
            if is_overdue(t, findings, today):
                w['overdue'] += 1

    aging = compute_aging_report(tasks, findings, assets, today=today)
    return {
        'workload': list(workload.values()),
        'aging': aging,
        'throughput_closed_per_week': closed_per_week,
    }


def compute_executive_metrics(session, today=None) -> dict:
    today = today or get_today()
    assets = get_assets(session)
    findings = get_findings(session)
    tasks = get_tasks(session)
    exceptions = get_exceptions(session)
    intel = get_intel(session)
    snapshots = list_risk_snapshots(session)

    # Current risk + exposures
    open_f = [f for f in findings.values() if f.get('status') not in ('VERIFIED', 'CLOSED')]
    current_risk = round(sum(float(f['risk_score']) for f in open_f), 1)
    baseline_risk = snapshots[0]['total_risk'] if snapshots else current_risk
    risk_reduction_pct = round(((baseline_risk - current_risk) / baseline_risk) * 100, 1) if baseline_risk > 0 else 0.0

    # MTTR by urgency
    mttr_by_urgency = {}
    for urg in ('EMERGENCY', 'HIGH', 'MEDIUM', 'LOW'):
        cl = [
            t for t in tasks.values()
            if t.get('closed_at') and t.get('urgency') == urg and t['finding_id'] in findings
        ]
        if cl:
            mttr_by_urgency[urg] = round(
                sum((dt.date.fromisoformat(t['closed_at'][:10]) - dt.date.fromisoformat(findings[t['finding_id']]['first_seen'])).days for t in cl) / len(cl),
                1,
            )
        else:
            mttr_by_urgency[urg] = 0.0

    T = list(tasks.values())
    od = [t for t in T if is_overdue(t, findings, today)]
    sla_compliance_pct = round(100 * (1 - len(od) / max(len(T), 1)), 1)

    # Exceptions accepted & expiring
    approved_exc = [e for e in exceptions.values() if e['status'] == 'APPROVED']
    by_res = {}
    expiring_exc = []
    for e in approved_exc:
        rr = e.get('residual_risk') or 'MEDIUM'
        by_res[rr] = by_res.get(rr, 0) + 1
        if e.get('expires_at'):
            dleft = (dt.date.fromisoformat(e['expires_at']) - today).days
            if dleft <= 14:
                expiring_exc.append({'exception_id': e['exception_id'], 'finding_id': e['finding_id'], 'expires_at': e['expires_at'], 'days_left': dleft})

    # Business service heatmap & top risky services
    svc_map = {}
    asset_map = {}
    internet_exp_risk = 0.0
    crown_jewel_risk = 0.0
    for f in open_f:
        a = assets.get(f['asset_id'], {})
        sc = float(f['risk_score'])
        if a.get('internet_exposed'):
            internet_exp_risk += sc
        if a.get('crown_jewel'):
            crown_jewel_risk += sc

        svc = a.get('business_service') or 'Unknown'
        srow = svc_map.setdefault(svc, {'business_service': svc, 'business_unit': a.get('business_unit', ''), 'finding_count': 0, 'total_risk': 0.0, 'max_risk': 0, 'emergency_count': 0})
        srow['finding_count'] += 1
        srow['total_risk'] = round(srow['total_risk'] + sc, 1)
        srow['max_risk'] = max(srow['max_risk'], int(sc))
        if f['urgency'] == 'EMERGENCY':
            srow['emergency_count'] += 1

        aid = f['asset_id']
        arow = asset_map.setdefault(aid, {'asset_id': aid, 'asset_name': a.get('name', aid), 'business_unit': a.get('business_unit', ''), 'business_service': svc, 'finding_count': 0, 'max_risk': 0, 'total_risk': 0.0, 'emergency_count': 0})
        arow['finding_count'] += 1
        arow['total_risk'] = round(arow['total_risk'] + sc, 1)
        arow['max_risk'] = max(arow['max_risk'], int(sc))
        if f['urgency'] == 'EMERGENCY':
            arow['emergency_count'] += 1

    heatmap = sorted(svc_map.values(), key=lambda x: (-x['total_risk'], -x['max_risk']))
    top_assets = sorted(asset_map.values(), key=lambda x: (-x['max_risk'], -x['total_risk']))

    rels = intel.get('relationships_detailed', intel['relationships'])
    ap_res = compute_detailed_paths(assets, rels, findings=findings, intel=intel, arbac_rules=intel.get('arbac_rules', []))
    ap_trend = [{'date': s['snapshot_date'], 'count': s['attack_paths_count'], 'label': s['label']} for s in snapshots]

    return {
        'risk_trend': snapshots,
        'baseline_risk': baseline_risk,
        'current_risk': current_risk,
        'risk_reduction_pct': risk_reduction_pct,
        'mttr_by_urgency': mttr_by_urgency,
        'sla_compliance_pct': sla_compliance_pct,
        'risk_accepted': {
            'count': len(approved_exc),
            'by_residual_risk': by_res,
            'expiring': expiring_exc,
        },
        'business_service_heatmap': heatmap,
        'top_risky_business_services': heatmap[:5],
        'internet_facing_exposure': round(internet_exp_risk, 1),
        'crown_jewel_exposure': round(crown_jewel_risk, 1),
        'attack_paths_to_crown_jewels': {
            'count': len(ap_res['detailed_paths']),
            'trend': ap_trend,
        },
        'top_risky_assets': top_assets[:10],
    }


def compute_recommendations(session) -> dict:
    """Deterministic ranking of open findings by risk reduction per estimated effort and attack paths broken."""
    assets = get_assets(session)
    findings = get_findings(session)
    intel = get_intel(session)
    rels = intel.get('relationships_detailed', intel['relationships'])
    ap_res = compute_detailed_paths(assets, rels, findings=findings, intel=intel, arbac_rules=intel.get('arbac_rules', []))
    chokes = compute_choke_points(ap_res['detailed_paths'], findings, assets)
    choke_map = {c['finding_id']: c['paths_cut'] for c in chokes if c.get('finding_id')}

    # Also count paths passing through finding's asset
    asset_path_counts = {}
    for p in ap_res['detailed_paths']:
        for aid in set(p['path']):
            asset_path_counts[aid] = asset_path_counts.get(aid, 0) + 1

    recs = []
    for f in findings.values():
        if f.get('status') in ('VERIFIED', 'CLOSED'):
            continue
        cat = (f.get('category') or 'web-app').lower()
        effort = EFFORT_DAYS_BY_CATEGORY.get(cat, 1.5)
        sc = float(f.get('risk_score') or 0)
        paths_broken = choke_map.get(f['finding_id']) or asset_path_counts.get(f['asset_id'], 0)
        roi = round(sc / effort, 2)
        recs.append({
            'finding_id': f['finding_id'],
            'cve_id': f['cve_id'],
            'title': f['title'],
            'asset_id': f['asset_id'],
            'asset_name': f['asset_name'],
            'urgency': f['urgency'],
            'risk_score': int(sc),
            'estimated_effort_days': effort,
            'risk_reduction_per_effort': roi,
            'paths_broken': paths_broken,
            'priority_score': round(roi + paths_broken * 25.0, 2),
        })

    recs.sort(key=lambda x: (-x['priority_score'], -x['paths_broken'], -x['risk_score']))
    return {'recommendations': recs, 'total_open': len(recs)}
