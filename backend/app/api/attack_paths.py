"""Attack path and topology graph API routes."""
from flask import Blueprint, jsonify
from ..auth.rbac import need
from ..db.session import get_connection
from ..db.repository import get_assets, get_intel, get_findings
from ..graph.path_engine import compute_paths, build_topology_graph

bp = Blueprint('attack_paths_api', __name__)


@bp.get('/api/attack-paths')
@need()
def ap():
    conn = get_connection()
    try:
        assets = get_assets(conn)
        intel = get_intel(conn)
    finally:
        conn.close()
    ps = compute_paths(assets, intel['relationships'])
    return jsonify(paths=[dict(path=p, names=[assets[x]['name'] for x in p], target=assets[p[-1]]['name']) for p in ps])


@bp.get('/api/attack-paths/graph')
@need()
def attack_paths_graph():
    conn = get_connection()
    try:
        assets = get_assets(conn)
        intel = get_intel(conn)
        findings = get_findings(conn)
    finally:
        conn.close()
    ps = compute_paths(assets, intel['relationships'])
    return jsonify(build_topology_graph(assets, findings, intel['relationships'], ps))
