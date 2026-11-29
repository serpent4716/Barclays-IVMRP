"""Attack path, relationship CRUD/import, ARBAC role-pattern, choke-point, and what-if API routes."""
from flask import Blueprint, jsonify, request
from ..auth.rbac import current_user, need
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.repository import (
    delete_arbac_rule, delete_relationship, get_arbac_rules, get_assets,
    get_findings, get_intel, get_latest_attack_path_snapshot, get_relationships,
    list_attack_path_snapshots, log_audit, save_attack_path_snapshot,
    upsert_arbac_rule, upsert_relationship,
)
from ..db.session import get_connection, get_session
from ..graph.arbac import analyze_arbac_attack_patterns
from ..graph.path_engine import (
    EDGE_TYPES, build_topology_graph, compute_choke_points,
    compute_detailed_paths, compute_paths, simulate_what_if,
)
from ..ingest.adapters.relationships import parse_relationships_payload

bp = Blueprint('attack_paths_api', __name__)


def compute_and_store_path_snapshot(session, trigger='manual', max_hops=6):
    """Computes NetworkX + ARBAC attack paths & choke points and persists a timestamped snapshot."""
    assets = get_assets(session)
    intel = get_intel(session)
    findings = get_findings(session)
    rels = intel.get('relationships_detailed', intel['relationships'])
    arbac_rules = intel.get('arbac_rules', [])
    res = compute_detailed_paths(
        assets, rels, findings=findings, intel=intel,
        max_hops=max_hops, arbac_rules=arbac_rules,
    )
    choke_points = compute_choke_points(res['detailed_paths'], findings, assets)
    snap = save_attack_path_snapshot(
        session,
        trigger=trigger,
        detailed_paths=res['detailed_paths'],
        choke_points=choke_points,
        arbac_patterns=res['arbac']['role_patterns'],
    )
    return res, choke_points, snap


@bp.get('/api/attack-paths')
@need()
def ap():
    max_hops = int(request.args.get('max_hops', 6))
    conn = get_connection()
    try:
        assets = get_assets(conn)
        intel = get_intel(conn)
        findings = get_findings(conn)
    finally:
        conn.close()
    rels = intel.get('relationships_detailed', intel['relationships'])
    ps = compute_paths(assets, rels, max_hops=max_hops)
    res = compute_detailed_paths(
        assets, rels, findings=findings, intel=intel,
        max_hops=max_hops, arbac_rules=intel.get('arbac_rules', []),
    )
    return jsonify(
        paths=[dict(path=p, names=[assets[x]['name'] for x in p], target=assets[p[-1]]['name']) for p in ps],
        ranked_paths=res['detailed_paths'],
        arbac_patterns=res['arbac']['role_patterns'],
    )


@bp.get('/api/attack-paths/graph')
@need()
def attack_paths_graph():
    max_hops = int(request.args.get('max_hops', 6))
    conn = get_connection()
    try:
        assets = get_assets(conn)
        intel = get_intel(conn)
        findings = get_findings(conn)
        snap = get_latest_attack_path_snapshot(conn)
    finally:
        conn.close()
    rels = intel.get('relationships_detailed', intel['relationships'])
    res = compute_detailed_paths(
        assets, rels, findings=findings, intel=intel,
        max_hops=max_hops, arbac_rules=intel.get('arbac_rules', []),
    )
    choke_points = compute_choke_points(res['detailed_paths'], findings, assets)
    attack_paths = [p['path'] for p in res['detailed_paths']]
    if not attack_paths:
        attack_paths = compute_paths(assets, rels, max_hops=max_hops)
    topo = build_topology_graph(
        assets, findings, rels, attack_paths,
        detailed_paths=res['detailed_paths'] or None,
        choke_points=choke_points,
        arbac_patterns=res['arbac']['role_patterns'],
        snapshot_ts=snap['computed_at'] if snap else None,
    )
    topo['reachable_roles'] = res['arbac']['reachable_roles']
    return jsonify(topo)


@bp.get('/api/v1/relationships')
@need()
def list_relationships_api():
    session = get_session()
    try:
        return jsonify(relationships=get_relationships(session), edge_types=sorted(EDGE_TYPES))
    finally:
        session.close()


@bp.post('/api/v1/relationships')
@need('admin', 'analyst')
def create_relationship_api():
    d = rjson()
    src = (d.get('source_asset_id') or '').strip()
    dst = (d.get('target_asset_id') or '').strip()
    if not src or not dst:
        return jsonify(error='source_asset_id and target_asset_id required'), 400
    if src == dst:
        return jsonify(error='self-loop relationship not allowed'), 400
    etype = d.get('edge_type') or 'network_reachable'
    if etype not in EDGE_TYPES:
        return jsonify(error=f'invalid edge_type; allowed: {sorted(EDGE_TYPES)}'), 400
    direction = (d.get('direction') or 'directed').lower()
    if direction not in ('directed', 'bidirectional'):
        return jsonify(error='direction must be directed or bidirectional'), 400

    rel = {
        'source_asset_id': src,
        'target_asset_id': dst,
        'edge_type': etype,
        'direction': direction,
        'protocol': d.get('protocol'),
        'port': int(d['port']) if d.get('port') is not None else None,
        'source': d.get('source') or 'manual',
        'confidence': float(d.get('confidence', 1.0)),
    }
    session = get_session()
    try:
        upsert_relationship(session, rel)
        _, _, snap = compute_and_store_path_snapshot(session, trigger='relationship_change')
        u = current_user()
        log_audit(session, u['username'] if u else 'system', 'relationship_upsert', f'{src} -> {dst} ({etype})')
        return jsonify(status='ok', relationship=rel, snapshot=snap), 201
    finally:
        session.close()


@bp.delete('/api/v1/relationships')
@need('admin', 'analyst')
def delete_relationship_api():
    d = rjson()
    src = (d.get('source_asset_id') or request.args.get('source_asset_id') or '').strip()
    dst = (d.get('target_asset_id') or request.args.get('target_asset_id') or '').strip()
    if not src or not dst:
        return jsonify(error='source_asset_id and target_asset_id required'), 400
    session = get_session()
    try:
        ok = delete_relationship(session, src, dst)
        if not ok:
            return jsonify(error='relationship not found'), 404
        _, _, snap = compute_and_store_path_snapshot(session, trigger='relationship_change')
        u = current_user()
        log_audit(session, u['username'] if u else 'system', 'relationship_delete', f'{src} -> {dst}')
        return jsonify(status='ok', snapshot=snap)
    finally:
        session.close()


@bp.post('/api/v1/relationships/import')
@need('admin', 'analyst')
def import_relationships_api():
    filename = request.args.get('filename', 'relationships.json')
    if 'file' in request.files:
        f = request.files['file']
        filename = f.filename or filename
        content = f.read()
    elif request.is_json and isinstance(request.json, dict) and 'raw_content' in request.json:
        raw_val = request.json['raw_content']
        filename = request.json.get('filename', filename)
        import json as _json
        content = raw_val.encode('utf-8') if isinstance(raw_val, str) else _json.dumps(raw_val).encode('utf-8')
    else:
        content = request.get_data() or b''

    try:
        rels = parse_relationships_payload(content, filename)
    except ValueError as e:
        return jsonify(error=str(e)), 400

    session = get_session()
    try:
        for rel in rels:
            upsert_relationship(session, rel)
        _, _, snap = compute_and_store_path_snapshot(session, trigger='relationship_import')
        u = current_user()
        log_audit(session, u['username'] if u else 'system', 'relationship_import', f'imported {len(rels)} edges')
        audit_event('relationship_import', f'Imported {len(rels)} relationships')
        return jsonify(status='ok', imported=len(rels), snapshot=snap), 201
    finally:
        session.close()


@bp.get('/api/v1/arbac/rules')
@need()
def list_arbac_rules_api():
    session = get_session()
    try:
        return jsonify(rules=get_arbac_rules(session))
    finally:
        session.close()


@bp.post('/api/v1/arbac/rules')
@need('admin', 'analyst')
def create_arbac_rule_api():
    d = rjson()
    rid = (d.get('rule_id') or '').strip()
    rtype = (d.get('rule_type') or '').strip()
    trole = (d.get('target_role') or '').strip()
    if not rid or rtype not in ('user_role', 'can_assign', 'permission_assignment') or not trole:
        return jsonify(error='rule_id, valid rule_type (user_role|can_assign|permission_assignment), and target_role required'), 400
    rule = {
        'rule_id': rid,
        'rule_type': rtype,
        'admin_role': d.get('admin_role'),
        'precondition': d.get('precondition'),
        'target_role': trole,
        'asset_id': d.get('asset_id'),
        'required_finding_category': d.get('required_finding_category'),
        'confidence': float(d.get('confidence', 1.0)),
    }
    session = get_session()
    try:
        upsert_arbac_rule(session, rule)
        _, _, snap = compute_and_store_path_snapshot(session, trigger='arbac_change')
        return jsonify(status='ok', rule=rule, snapshot=snap), 201
    finally:
        session.close()


@bp.delete('/api/v1/arbac/rules/<rule_id>')
@need('admin', 'analyst')
def delete_arbac_rule_api(rule_id):
    session = get_session()
    try:
        ok = delete_arbac_rule(session, rule_id)
        if not ok:
            return jsonify(error='rule not found'), 404
        _, _, snap = compute_and_store_path_snapshot(session, trigger='arbac_change')
        return jsonify(status='ok', snapshot=snap)
    finally:
        session.close()


@bp.get('/api/v1/attack-paths/arbac')
@need()
def arbac_attack_patterns_api():
    session = get_session()
    try:
        assets = get_assets(session)
        intel = get_intel(session)
        findings = get_findings(session)
        res = analyze_arbac_attack_patterns(
            assets, findings, intel.get('arbac_rules', []),
            intel.get('relationships_detailed', intel['relationships']),
        )
        return jsonify(res)
    finally:
        session.close()


@bp.get('/api/v1/attack-paths/chokepoints')
@need()
def chokepoints_api():
    max_hops = int(request.args.get('max_hops', 6))
    session = get_session()
    try:
        assets = get_assets(session)
        intel = get_intel(session)
        findings = get_findings(session)
        res = compute_detailed_paths(
            assets,
            intel.get('relationships_detailed', intel['relationships']),
            findings=findings,
            intel=intel,
            max_hops=max_hops,
            arbac_rules=intel.get('arbac_rules', []),
        )
        choke_points = compute_choke_points(res['detailed_paths'], findings, assets)
        return jsonify(choke_points=choke_points, total_paths=len(res['detailed_paths']))
    finally:
        session.close()


@bp.post('/api/v1/attack-paths/what-if')
@need()
def what_if_api():
    d = rjson()
    fixed_ids = d.get('fixed_finding_ids') or []
    max_hops = int(d.get('max_hops', 6))
    session = get_session()
    try:
        assets = get_assets(session)
        intel = get_intel(session)
        findings = get_findings(session)
        sim = simulate_what_if(
            assets,
            intel.get('relationships_detailed', intel['relationships']),
            findings,
            intel,
            fixed_finding_ids=fixed_ids,
            max_hops=max_hops,
            arbac_rules=intel.get('arbac_rules', []),
        )
        return jsonify(sim)
    finally:
        session.close()


@bp.get('/api/v1/attack-paths/snapshots')
@need()
def snapshots_api():
    session = get_session()
    try:
        return jsonify(snapshots=list_attack_path_snapshots(session))
    finally:
        session.close()
