"""Analytics, operational queues, connector/import health, team metrics, executive metrics, and recommendations."""
from flask import Blueprint, jsonify
from ..auth.rbac import need
from ..db.session import get_connection, get_session
from ..workflow.metrics import (
    compute_executive_metrics, compute_import_and_connector_health,
    compute_operational_queues, compute_recommendations, compute_stats,
    compute_team_metrics,
)

bp = Blueprint('metrics_api', __name__)


@bp.get('/api/analytics')
@need()
def analytics():
    conn = get_connection()
    try:
        return jsonify(compute_stats(conn))
    finally:
        conn.close()


@bp.get('/api/v1/metrics/queues')
@need()
def operational_queues_api():
    session = get_session()
    try:
        return jsonify(compute_operational_queues(session))
    finally:
        session.close()


@bp.get('/api/v1/metrics/health')
@need()
def import_connector_health_api():
    session = get_session()
    try:
        return jsonify(compute_import_and_connector_health(session))
    finally:
        session.close()


@bp.get('/api/v1/metrics/teams')
@need()
def team_metrics_api():
    session = get_session()
    try:
        return jsonify(compute_team_metrics(session))
    finally:
        session.close()


@bp.get('/api/v1/metrics/executive')
@need()
def executive_metrics_api():
    session = get_session()
    try:
        return jsonify(compute_executive_metrics(session))
    finally:
        session.close()


@bp.get('/api/v1/recommendations')
@need()
def recommendations_api():
    session = get_session()
    try:
        return jsonify(compute_recommendations(session))
    finally:
        session.close()
