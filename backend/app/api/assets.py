"""Asset inventory API routes."""
from flask import Blueprint, jsonify
from ..auth.rbac import need
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.session import get_connection
from ..db.repository import get_assets, insert_asset

bp = Blueprint('assets_api', __name__)


@bp.get('/api/assets')
@need()
def assets():
    conn = get_connection()
    try:
        return jsonify(list(get_assets(conn).values()))
    finally:
        conn.close()


@bp.post('/api/assets')
@need('admin')
def add_asset():
    a = rjson()
    a.setdefault('aliases', [])
    if not a.get('asset_id') or not a.get('name'):
        return jsonify(error='asset_id and name required'), 400
    conn = get_connection()
    try:
        insert_asset(conn, a)
    finally:
        conn.close()
    audit_event('asset_registered', a['asset_id'])
    return jsonify(a), 201
