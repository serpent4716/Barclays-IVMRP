"""Admin, governance, sources, teams, and audit API routes."""
import csv
import io
from flask import Blueprint, Response, jsonify, request
from ..auth.rbac import current_user, need
from ..auth.users import list_users, get_user_by_username, create_user
from ..core.config import ROLES
from ..core.logging import audit_event
from ..core.security import rjson, validate_password
from ..db.session import get_connection
from ..db.repository import (
    get_audit_log, get_intel, get_teams, get_sources, log_audit,
    update_weights, update_sla_days, verify_audit_chain,
)
from ..ingest.pipeline import run_pipeline
from ..workflow.metrics import compute_stats

bp = Blueprint('admin_api', __name__)


@bp.get('/api/users')
@need('admin', 'auditor')
def get_users():
    conn = get_connection()
    try:
        return jsonify(list_users(conn))
    finally:
        conn.close()


@bp.post('/api/users')
@need('admin')
def add_user():
    b = rjson()
    for req_field in ('username', 'password', 'role'):
        if not b.get(req_field):
            return jsonify(error=f'{req_field} is required'), 400
    if b['role'] not in ROLES:
        return jsonify(error=f'invalid role; must be one of {ROLES}'), 400
    ok_pwd, pwd_err = validate_password(b['password'])
    if not ok_pwd:
        return jsonify(error=pwd_err), 400

    conn = get_connection()
    try:
        if get_user_by_username(conn, b['username'].strip().lower()):
            return jsonify(error='username already exists'), 409
        new_user = create_user(conn, {
            'username': b['username'].strip().lower(),
            'password': b['password'],
            'role': b['role'],
            'team': b.get('team'),
            'full_name': b.get('full_name', b['username']),
            'email': b.get('email', f"{b['username']}@example.com")
        })
    finally:
        conn.close()

    audit_event('user_created', f"User {new_user['username']} ({new_user['role']}) registered")
    u_ret = {k: v for k, v in new_user.items() if k != 'password_hash'}
    return jsonify(u_ret), 201


@bp.get('/api/sources')
@need()
def sources():
    conn = get_connection()
    try:
        srcs = get_sources(conn)
        return jsonify([
            dict(source=cfg['name'], type=cfg['type'], records=len(cfg['records']))
            for cfg in srcs.values()
        ])
    finally:
        conn.close()


@bp.get('/api/teams')
@need()
def teams():
    conn = get_connection()
    try:
        t_data = get_teams(conn)
        st = compute_stats(conn)
        return jsonify(
            routing=[dict(category=k, team=v) for k, v in t_data['routing'].items()],
            urgency=t_data['urgency'],
            workload=[
                dict(team=t, handles=d, **st['by_team'].get(t, dict(open=0, emergency=0, overdue=0)))
                for t, d in t_data['description'].items()
            ]
        )
    finally:
        conn.close()


@bp.get('/api/audit')
@need('admin', 'auditor')
def aud():
    actor = request.args.get('actor')
    action = request.args.get('action')
    object_id = request.args.get('object_id')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    fmt = (request.args.get('format') or 'json').lower()
    conn = get_connection()
    try:
        rows = get_audit_log(
            conn, actor=actor, action=action, object_id=object_id,
            start_date=start_date, end_date=end_date,
        )
        if fmt == 'csv':
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=['id', 'ts', 'user', 'action', 'object_type', 'object_id', 'detail', 'prev_hash', 'row_hash'])
            writer.writeheader()
            for r in rows:
                writer.writerow(r)
            return Response(buf.getvalue(), mimetype='text/csv')
        return jsonify(rows)
    finally:
        conn.close()


@bp.get('/api/v1/audit/verify')
@need('admin', 'auditor')
def audit_verify_api():
    conn = get_connection()
    try:
        return jsonify(verify_audit_chain(conn))
    finally:
        conn.close()


@bp.get('/api/config')
@need('admin', 'auditor')
def cfg():
    conn = get_connection()
    try:
        intel = get_intel(conn)
        t_data = get_teams(conn)
        return jsonify(
            weights=intel['weights'],
            sla_days={k: v['sla_days'] for k, v in t_data['urgency'].items()}
        )
    finally:
        conn.close()


@bp.put('/api/config')
@need('admin')
def update_config():
    data = rjson()
    weights = data.get('weights')
    sla_days = data.get('sla_days')
    if not weights and not sla_days:
        return jsonify(error='at least one of "weights" or "sla_days" must be provided'), 400

    conn = get_connection()
    try:
        if weights and isinstance(weights, dict):
            update_weights(conn, weights)
        if sla_days and isinstance(sla_days, dict):
            update_sla_days(conn, sla_days)
    finally:
        conn.close()

    run_pipeline()
    u = current_user()
    actor = u['username'] if u else 'system'
    conn2 = get_connection()
    try:
        log_audit(conn2, actor, 'config_update', f'Updated weights={weights} sla_days={sla_days}', object_type='config', object_id='scoring')
    finally:
        conn2.close()
    audit_event('config_update', f'Updated weights={bool(weights)} sla_days={bool(sla_days)}')

    conn = get_connection()
    try:
        intel = get_intel(conn)
        t_data = get_teams(conn)
        return jsonify(
            weights=intel['weights'],
            sla_days={k: v['sla_days'] for k, v in t_data['urgency'].items()},
            message='Configuration updated and platform re-scored successfully'
        )
    finally:
        conn.close()
