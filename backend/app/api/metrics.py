"""Analytics and metrics API routes."""
from flask import Blueprint, jsonify
from ..auth.rbac import need
from ..db.session import get_connection
from ..workflow.metrics import compute_stats

bp = Blueprint('metrics_api', __name__)


@bp.get('/api/analytics')
@need()
def analytics():
    conn = get_connection()
    try:
        return jsonify(compute_stats(conn))
    finally:
        conn.close()
