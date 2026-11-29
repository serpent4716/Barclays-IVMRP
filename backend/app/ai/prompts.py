"""Question-aware AI context builder, record filtering, redaction, and deterministic rule answers."""
import json
import re
from ..core.config import DEFAULT_PROMPTS
from ..db.repository import (
    get_assets, get_exceptions, get_findings, get_intel, get_prompts,
    get_tasks, get_teams, list_connectors,
)
from ..graph.path_engine import compute_choke_points, compute_detailed_paths
from ..workflow.metrics import (
    compute_executive_metrics, compute_operational_queues, compute_recommendations,
)
from ..workflow.sla import is_overdue
from .redaction import redact_secrets

CVE_RE = re.compile(r'CVE-\d{4}-\d+', re.IGNORECASE)
FND_RE = re.compile(r'FND-\d+', re.IGNORECASE)


def load_prompts(conn):
    prompts = dict(DEFAULT_PROMPTS)
    try:
        db_prompts = get_prompts(conn)
        prompts.update(db_prompts)
    except Exception:
        pass
    return prompts


def filter_findings_for_question(question: str, findings: dict, assets: dict | None = None) -> tuple[list[dict], list[str]]:
    """Filters findings by CVE, finding_id, asset, team, BU, urgency, or secret type mentioned in question."""
    q_low = (question or '').lower()
    all_sorted = sorted(findings.values(), key=lambda f: -f['risk_score'])

    cves = {m.upper() for m in CVE_RE.findall(question or '')}
    fids = {m.upper() for m in FND_RE.findall(question or '')}
    urgencies = [u for u in ('EMERGENCY', 'HIGH', 'MEDIUM', 'LOW') if u.lower() in q_low]
    wants_secret = any(k in q_low for k in ('secret', 'key', 'token', 'password', 'gitleaks', 'credential'))
    wants_kev = 'kev' in q_low or 'exploited' in q_low

    matched = []
    for f in all_sorted:
        hit = False
        if f['finding_id'].upper() in fids or f['cve_id'].upper() in cves:
            hit = True
        elif f['asset_name'].lower() in q_low:
            hit = True
        elif f['fix_team'].lower() in q_low or f['fix_team'].split('-')[0].lower() in q_low:
            hit = True
        elif f['business_unit'].lower() in q_low:
            hit = True
        elif urgencies and f['urgency'] in urgencies:
            hit = True
        elif wants_secret and (f.get('finding_type') == 'secret_exposure' or f.get('category') == 'secret_exposure'):
            hit = True
        elif wants_kev and f.get('kev'):
            hit = True
        elif assets and 'internet' in q_low and assets.get(f['asset_id'], {}).get('internet_exposed'):
            hit = True
        if hit:
            matched.append(f)

    if not matched:
        matched = all_sorted[:25]
    used_ids = [f['finding_id'] for f in matched]
    return matched, used_ids


def _finding_brief(f: dict) -> dict:
    return {
        'finding_id': f['finding_id'],
        'cve_id': f['cve_id'],
        'title': f['title'],
        'asset_name': f['asset_name'],
        'business_unit': f['business_unit'],
        'risk_score': f['risk_score'],
        'urgency': f['urgency'],
        'fix_team': f['fix_team'],
        'status': f['status'],
        'kev': f['kev'],
        'epss': f['epss'],
        'finding_type': f.get('finding_type', 'cve'),
    }


def build_context(conn, extra=None, question: str = '') -> tuple[str, list[str]]:
    assets = get_assets(conn)
    findings = get_findings(conn)
    tasks = get_tasks(conn)
    exceptions = get_exceptions(conn)
    intel = get_intel(conn)

    matched, used_ids = filter_findings_for_question(question, findings, assets)
    if extra and extra.get('finding_id') and extra['finding_id'] not in used_ids:
        used_ids.insert(0, extra['finding_id'])

    exec_m = compute_executive_metrics(conn)
    queues = compute_operational_queues(conn)
    rels = intel.get('relationships_detailed', intel['relationships'])
    ap_res = compute_detailed_paths(assets, rels, findings=findings, intel=intel, arbac_rules=intel.get('arbac_rules', []))
    chokes = compute_choke_points(ap_res['detailed_paths'], findings, assets)
    recs = compute_recommendations(conn)['recommendations'][:5]
    conns = list_connectors(conn)

    overdue_tasks = [
        {'task_id': t['task_id'], 'finding_id': t['finding_id'], 'fix_team': t['fix_team'], 'due_date': t['due_date']}
        for t in tasks.values() if is_overdue(t, findings)
    ]

    payload = {
        'matched_findings': [_finding_brief(f) for f in matched],
        'selected': _finding_brief(extra) if extra else None,
        'executive_metrics': {
            'current_risk': exec_m['current_risk'],
            'baseline_risk': exec_m['baseline_risk'],
            'risk_reduction_pct': exec_m['risk_reduction_pct'],
            'sla_compliance_pct': exec_m['sla_compliance_pct'],
            'mttr_by_urgency': exec_m['mttr_by_urgency'],
            'top_risky_business_services': exec_m['top_risky_business_services'],
            'top_risky_assets': exec_m['top_risky_assets'][:5],
            'risk_accepted': exec_m['risk_accepted'],
        },
        'queues': queues['counts'],
        'overdue_tasks': overdue_tasks[:15],
        'choke_points': chokes[:5],
        'arbac_patterns': ap_res['arbac']['role_patterns'][:5],
        'recommendations': recs,
        'exceptions_summary': {
            'total': len(exceptions),
            'pending': sum(1 for e in exceptions.values() if e['status'] == 'PENDING'),
            'expiring': exec_m['risk_accepted']['expiring'],
        },
        'connectors': [{'id': c['connector_id'], 'type': c['connector_type'], 'status': c.get('last_status') or 'READY'} for c in conns],
    }
    return redact_secrets(json.dumps(payload, default=str)), used_ids


def why_finding(f):
    return (
        f"{f['finding_id']} ({f['cve_id']} on {f['asset_name']}) scores {f['risk_score']}/100 [{f['risk_level']}], "
        f"urgency {f['urgency']} ({f['urgency_label']}); fix owner: {f['fix_team']}. Main drivers: "
        + ', '.join(f"{x['factor']}={x['value']} (+{x['points']})" for x in sorted(f['risk_factors'], key=lambda x: -x['points'])[:4])
    )


def answer_with_rules(conn, question: str, selected=None) -> tuple[str, list[str]]:
    """Comprehensive deterministic rule-based Q&A grounded in live DB records."""
    findings = get_findings(conn)
    assets = get_assets(conn)
    tasks = get_tasks(conn)
    intel = get_intel(conn)
    F = sorted(findings.values(), key=lambda f: -f['risk_score'])
    q_low = (question or '').lower()

    _, used_ids = filter_findings_for_question(question, findings, assets)
    if selected:
        return why_finding(selected), [selected['finding_id']]

    if any(k in q_low for k in ('choke', 'cut', 'fix first', 'recommend', 'roi', 'effort')):
        recs = compute_recommendations(conn)['recommendations'][:3]
        if recs:
            txt = 'Top recommended fixes: ' + '; '.join(
                f"{r['finding_id']} ({r['cve_id']} on {r['asset_name']}, score {r['risk_score']}, breaks {r['paths_broken']} path(s), {r['estimated_effort_days']}d effort)"
                for r in recs
            )
            return txt, [r['finding_id'] for r in recs]

    if 'arbac' in q_low or ('role' in q_low and ('attack' in q_low or 'escalat' in q_low or 'pattern' in q_low)):
        rels = intel.get('relationships_detailed', intel['relationships'])
        ap_res = compute_detailed_paths(assets, rels, findings=findings, intel=intel, arbac_rules=intel.get('arbac_rules', []))
        pats = ap_res['arbac']['role_patterns'][:5]
        if pats:
            return 'ARBAC role-escalation patterns: ' + '; '.join(
                f"{p['pattern_id']}: {' -> '.join(p['role_chain'])} -> {p['target_asset_name']} (risk {p['risk_score']})"
                for p in pats
            ), [p['target_asset_id'] for p in pats]
        return 'No active ARBAC role-escalation patterns detected.', []

    if 'exception' in q_low or 'expir' in q_low:
        excs = list(get_exceptions(conn).values())
        pending = [e for e in excs if e['status'] == 'PENDING']
        exec_m = compute_executive_metrics(conn)
        expiring = exec_m['risk_accepted']['expiring']
        return (
            f"{len(excs)} total exception(s): {len(pending)} pending approval, "
            f"{exec_m['risk_accepted']['count']} approved, {len(expiring)} expiring within 14 days."
        ), [e['finding_id'] for e in excs[:10]]

    if any(k in q_low for k in ('connector', 'import', 'health', 'stale')):
        conns = list_connectors(conn)
        queues = compute_operational_queues(conn)
        return (
            f"{len(conns)} connector(s) configured; {queues['counts']['awaiting_triage']} tasks awaiting triage, "
            f"{queues['counts']['unowned']} unowned finding(s), {queues['counts']['pending_verification']} pending verification."
        ), []

    if '48' in q_low or 'due soon' in q_low:
        queues = compute_operational_queues(conn)
        due = queues['due_in_48h']
        if due:
            return f"{len(due)} task(s) due within 48h: " + ', '.join(f"{t['task_id']} ({t['fix_team']})" for t in due[:8]), [t['finding_id'] for t in due]
        return '0 tasks due within the next 48 hours.', []

    if 'overdue' in q_low or 'sla' in q_low or 'mttr' in q_low:
        o = [t for t in tasks.values() if is_overdue(t, findings)]
        exec_m = compute_executive_metrics(conn)
        return (
            f"{len(o)} overdue task(s); SLA compliance is {exec_m['sla_compliance_pct']}%; "
            f"Emergency MTTR is {exec_m['mttr_by_urgency'].get('EMERGENCY', 0)}d."
        ), [t['finding_id'] for t in o[:10]]

    if 'internet' in q_low or 'exposed' in q_low:
        exp_f = [f for f in F if assets.get(f['asset_id'], {}).get('internet_exposed')]
        return 'Internet-facing findings: ' + ', '.join(
            f"{f['finding_id']} {f['asset_name']} ({f['risk_score']})" for f in exp_f[:10]
        ), [f['finding_id'] for f in exp_f[:10]]

    if 'path' in q_low or 'crown' in q_low:
        rels = intel.get('relationships_detailed', intel['relationships'])
        ap_res = compute_detailed_paths(assets, rels, findings=findings, intel=intel, arbac_rules=intel.get('arbac_rules', []))
        ps = ap_res['detailed_paths']
        return f"{len(ps)} active attack path(s) to crown jewels: " + '; '.join(
            f"{' -> '.join(p['names'])} (risk {p['path_risk']})" for p in ps[:5]
        ), [p['target_id'] for p in ps[:5]]

    if any(k in q_low for k in ('secret', 'key', 'token', 'gitleaks', 'leaked')):
        secs = [f for f in F if f.get('finding_type') == 'secret_exposure' or f.get('category') == 'secret_exposure']
        if secs:
            return f"{len(secs)} masked secret exposure(s): " + ', '.join(
                f"{f['finding_id']} on {f['asset_name']} ({f['risk_score']}/100)" for f in secs[:8]
            ), [f['finding_id'] for f in secs]
        return 'No active secret_exposure findings detected.', []

    if 'service' in q_low or 'heatmap' in q_low or 'asset' in q_low:
        exec_m = compute_executive_metrics(conn)
        svcs = exec_m['top_risky_business_services'][:3]
        top_a = exec_m['top_risky_assets'][:3]
        return (
            'Top risky services: ' + ', '.join(f"{s['business_service']} ({s['total_risk']})" for s in svcs)
            + '. Top risky assets: ' + ', '.join(f"{a['asset_name']} (max {a['max_risk']}, {a['finding_count']} findings)" for a in top_a)
        ), [a['asset_id'] for a in top_a]

    # Team match
    t_data = get_teams(conn)
    for tm in t_data['description']:
        if tm in q_low or tm.split('-')[0] in q_low:
            team_f = [f for f in F if f['fix_team'] == tm]
            return f"{tm} must fix {len(team_f)} finding(s): " + ', '.join(
                f"{f['finding_id']} {f['cve_id']} [{f['urgency']}]" for f in team_f[:8]
            ), [f['finding_id'] for f in team_f[:8]]

    # Business unit match
    for bu in {x['business_unit'] for x in F}:
        if bu.lower() in q_low:
            bu_f = [f for f in F if f['business_unit'] == bu]
            return f"{bu} has {len(bu_f)} finding(s): " + ', '.join(
                f"{f['finding_id']}={f['risk_score']}" for f in bu_f[:8]
            ), [f['finding_id'] for f in bu_f[:8]]

    # Default / top priority / posture summary
    if F:
        exec_m = compute_executive_metrics(conn)
        return (
            f"Current total risk is {exec_m['current_risk']} ({exec_m['risk_reduction_pct']}% vs baseline), "
            f"SLA compliance {exec_m['sla_compliance_pct']}%. Top priority: {why_finding(F[0])}"
        ), [F[0]['finding_id']]

    return 'No open findings in the database.', []
