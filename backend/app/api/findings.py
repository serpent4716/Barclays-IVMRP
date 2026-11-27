"""Findings and explainable risk API routes."""
from flask import Blueprint, jsonify, request
from ..auth.rbac import current_user, need
from ..db.session import get_connection
from ..db.repository import (
    get_assets, get_intel, get_findings, get_tasks, get_exceptions, get_categories
)
from ..graph.path_engine import compute_paths
from ..workflow.sla import is_overdue

bp = Blueprint('findings_api', __name__)

_public = lambda f: {k: v for k, v in f.items() if k != 'risk_factors'}


def _is_owner_forbidden(user, finding):
    return bool(user and user.get('role') == 'owner' and finding.get('fix_team') != user.get('team'))


@bp.get('/api/findings')
@need()
def findings():
    conn = get_connection()
    try:
        all_findings = get_findings(conn)
    finally:
        conn.close()
    u = current_user()
    r = sorted(all_findings.values(), key=lambda f: -f['risk_score'])
    if u and u.get('role') == 'owner':
        r = [f for f in r if f['fix_team'] == u.get('team')]
    for k in ('asset_id', 'risk_level', 'urgency', 'status', 'fix_team', 'business_unit'):
        if k == 'fix_team' and u and u.get('role') == 'owner':
            continue
        if request.args.get(k):
            r = [f for f in r if f[k] == request.args.get(k)]
    return jsonify([_public(f) for f in r[:int(request.args.get('limit', 500))]])


@bp.get('/api/findings/<fid>/risk')
@need()
def risk(fid):
    conn = get_connection()
    try:
        f = get_findings(conn).get(fid)
    finally:
        conn.close()
    if not f:
        return jsonify(error='not found'), 404
    if _is_owner_forbidden(current_user(), f):
        return jsonify(error='forbidden: finding belongs to another team'), 403
    return jsonify(f)


@bp.get('/api/findings/<fid>/detail')
@need()
def detail(fid):
    conn = get_connection()
    try:
        f = get_findings(conn).get(fid)
        if not f:
            return jsonify(error='not found'), 404
        if _is_owner_forbidden(current_user(), f):
            return jsonify(error='forbidden: finding belongs to another team'), 403
        assets = get_assets(conn)
        intel = get_intel(conn)
        tasks = get_tasks(conn)
        exceptions = get_exceptions(conn)
        cats = get_categories(conn)
    finally:
        conn.close()

    a = assets[f['asset_id']]
    what, fix = cats.get(f['category'], ('A security weakness.', 'Follow the vendor guidance.'))
    attack_paths = compute_paths(assets, intel['relationships'])
    ps = [' → '.join(assets[x]['name'] for x in p) for p in attack_paths if f['asset_id'] in p]
    ctxs = [k.replace('_', ' ') for k in ('internet_exposed', 'customer_facing', 'crown_jewel', 'sensitive_data', 'regulatory_relevance') if a[k]]
    why = [
        f"Found by {len(f['sources'])} source(s): {', '.join(f['sources'])}. First seen {f['first_seen']}.",
        f"It affects {a['name']} ({a['asset_type'].replace('_', ' ')}), part of {a['business_service']} in {a['business_unit']}; business criticality: {a['criticality']}."
    ]
    if ctxs:
        why.append('That asset is: ' + ', '.join(ctxs) + '. This raises the business impact.')
    if f['kev']:
        why.append('It is on the CISA Known Exploited Vulnerabilities list: attackers are already using it in the real world.')
    if f['epss'] >= 0.5:
        why.append(f"EPSS estimates a {round(f['epss'] * 100)}% chance of exploitation soon.")
    if ps:
        why.append('Attack path(s) through this asset: ' + '; '.join(ps) + '.')
    sm = f.get('secret_metadata')
    if sm:
        loc = sm.get('location') or {}
        why.append(
            f"Secret exposure ({sm.get('secret_type', 'secret')}) detected by {sm.get('detector', 'scanner')} "
            f"at {loc.get('repo', '')}/{loc.get('file', '')}:{loc.get('line', 0)} "
            f"(validity: {sm.get('validity', 'unknown')}, exposure: {sm.get('exposure', 'private repo')}). "
            f"Raw value is masked (****; value hidden by policy)."
        )
    t = next((dict(t, overdue=is_overdue(t, {fid: f})) for t in tasks.values() if t['finding_id'] == fid), None)
    return jsonify(
        finding=_public(f),
        risk_factors=f['risk_factors'],
        secret_metadata=sm,
        what=what,
        why=why,
        fix=fix,
        asset=a,
        task=t,
        paths=ps,
        link='https://nvd.nist.gov/vuln/detail/' + f['cve_id'] if f['real_cve'] else None,
        exceptions=[e for e in exceptions.values() if e['finding_id'] == fid]
    )
