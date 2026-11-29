"""External feeds, API keys, machine ingest, Jenkins gate, pull connectors, ticketing sync, and notifications."""
import json
import os
import urllib.request
from flask import Blueprint, jsonify, request
from ..auth.rbac import current_user, need
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.session import get_session
from ..db.repository import (
    create_api_key, delete_connector, get_assets, get_connector,
    get_external_ticket_by_key, get_external_ticket_by_task, get_findings,
    get_idempotent_ingest, get_tasks, list_api_keys, list_connectors,
    list_external_tickets, list_feed_metadata, list_notification_logs, log_audit,
    log_notification, revoke_api_key, rotate_api_key, save_idempotent_ingest,
    update_connector_status, update_task_status, upsert_connector,
    upsert_epss_batch, upsert_external_ticket, upsert_feed_metadata,
    upsert_intel_vulnerability, upsert_kev_batch,
)
from ..ingest.jobs import execute_import_job
from ..ingest.pipeline import run_pipeline
from ..ingest.registry import detect_and_parse
from ..db.repository import create_import_job
from ..integrations.connectors import CONNECTOR_REGISTRY
from ..integrations.notifications import dispatch_notification
from ..integrations.ticketing import TICKETING_ADAPTERS, compute_next_retry
from ..workflow.metrics import compute_stats

bp = Blueprint('integrations_api', __name__)


def _extract_api_key(required_scope='ingest:write'):
    raw_key = request.headers.get('X-API-Key') or ''
    if not raw_key:
        auth = request.headers.get('Authorization', '')
        if auth.startswith('Bearer ivmrp_'):
            raw_key = auth.split(' ', 1)[1].strip()
    if not raw_key:
        return None
    session = get_session()
    try:
        from ..db.repository import verify_api_key
        return verify_api_key(session, raw_key, required_scope=required_scope)
    finally:
        session.close()


@bp.post('/api/feeds/sync')
@need('admin', 'analyst')
def sync_feeds():
    """Syncs CISA Known Exploited Vulnerabilities catalog from live CISA JSON or supplied payload."""
    cve_list = []
    source_url = os.environ.get(
        'CISA_KEV_URL',
        'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    )
    b = rjson()
    feed_source = 'live'
    feed_status = 'ok'
    feed_error = None

    if 'cves' in b and isinstance(b['cves'], list):
        cve_list = b['cves']
        feed_source = 'payload'
    else:
        try:
            req = urllib.request.Request(source_url, headers={'User-Agent': 'Mozilla/5.0 (Barclays-IVMRP-Agent)'})
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.load(r)
                cve_list = [v['cveID'] for v in data.get('vulnerabilities', []) if 'cveID' in v]
        except Exception as e:
            feed_source = 'fallback'
            feed_status = 'degraded'
            feed_error = str(e)
            cve_list = ["CVE-2021-44228", "CVE-2022-22965", "CVE-2023-4966", "CVE-2020-1472", "CVE-2023-34362", "CVE-2024-3094"]

    session = get_session()
    try:
        added = upsert_kev_batch(session, cve_list)
    finally:
        session.close()

    res = run_pipeline()
    audit_event('feed_synced', f"CISA KEV catalog sync ({feed_source}): {len(cve_list)} CVEs processed, {added} newly flagged")

    session = get_session()
    try:
        st = compute_stats(session)
    finally:
        session.close()

    payload = dict(
        status=feed_status,
        source=feed_source,
        cves_processed=len(cve_list),
        new_kevs_added=added,
        canonical_findings=res['canonical_findings'],
        emergency_findings=st['emergency_findings'],
    )
    if feed_error:
        payload['error'] = feed_error
    return jsonify(payload)


# ---- Phase 7.1: Machine API Keys ----

@bp.get('/api/v1/api-keys')
@need('admin', 'analyst')
def api_keys_list():
    session = get_session()
    try:
        return jsonify(keys=list_api_keys(session))
    finally:
        session.close()


@bp.post('/api/v1/api-keys')
@need('admin')
def api_keys_create():
    b = rjson()
    name = (b.get('name') or '').strip()
    if not name:
        return jsonify(error='name is required'), 400
    scopes = b.get('scopes') or ['ingest:write']
    u = current_user()
    actor = u['username'] if u else 'system'
    session = get_session()
    try:
        created = create_api_key(session, name, scopes, actor)
        log_audit(session, actor, 'api_key_created', f"Created key {created['key_id']} ({name})", object_type='api_key', object_id=created['key_id'])
        return jsonify(created), 201
    finally:
        session.close()


@bp.post('/api/v1/api-keys/<key_id>/rotate')
@need('admin')
def api_keys_rotate(key_id):
    u = current_user()
    actor = u['username'] if u else 'system'
    session = get_session()
    try:
        rotated = rotate_api_key(session, key_id, actor)
        if not rotated:
            return jsonify(error='api key not found'), 404
        log_audit(session, actor, 'api_key_rotated', f"Rotated {key_id} -> {rotated['key_id']}", object_type='api_key', object_id=rotated['key_id'])
        return jsonify(rotated), 201
    finally:
        session.close()


@bp.delete('/api/v1/api-keys/<key_id>')
@need('admin')
def api_keys_revoke(key_id):
    u = current_user()
    actor = u['username'] if u else 'system'
    session = get_session()
    try:
        ok = revoke_api_key(session, key_id)
        if not ok:
            return jsonify(error='api key not found'), 404
        log_audit(session, actor, 'api_key_revoked', f"Revoked {key_id}", object_type='api_key', object_id=key_id)
        return jsonify(status='revoked', key_id=key_id)
    finally:
        session.close()


# ---- Phase 7.2 & 7.4: Machine Ingest & Jenkins Quality Gate ----

@bp.post('/api/v1/ingest/<source_slug>')
def machine_ingest(source_slug):
    key_info = _extract_api_key('ingest:write')
    if not key_info:
        return jsonify(error='valid API key with ingest:write scope required'), 401

    idem_key = (request.headers.get('Idempotency-Key') or '').strip()
    session = get_session()
    try:
        if idem_key:
            cached = get_idempotent_ingest(session, idem_key)
            if cached:
                cached['idempotent_replay'] = True
                return jsonify(cached), 200
    finally:
        session.close()

    filename = request.args.get('filename', f'{source_slug}.json')
    if 'file' in request.files:
        f = request.files['file']
        filename = f.filename or filename
        content_bytes = f.read()
    elif request.is_json and isinstance(request.json, dict) and 'raw_content' in request.json:
        raw_val = request.json['raw_content']
        filename = request.json.get('filename', filename)
        content_bytes = raw_val.encode('utf-8') if isinstance(raw_val, str) else json.dumps(raw_val).encode('utf-8')
    else:
        content_bytes = request.get_data() or b''

    if not content_bytes:
        return jsonify(error='empty payload'), 400

    try:
        detected_format, _ = detect_and_parse(filename, content_bytes)
    except ValueError as e:
        return jsonify(error=str(e)), 400

    build_num = request.args.get('build_number') or (request.json.get('build_number') if request.is_json and isinstance(request.json, dict) else None)
    job_name = request.args.get('job_name') or (request.json.get('job_name') if request.is_json and isinstance(request.json, dict) else None)

    session = get_session()
    try:
        job_id = create_import_job(
            session,
            source_id=source_slug.upper(),
            filename=filename,
            detected_format=detected_format,
            uploader=f"apikey:{key_info['key_id']}",
            raw_content=content_bytes.decode('utf-8', errors='ignore'),
        )
    finally:
        session.close()

    execute_import_job(job_id, auto_verify=True)

    session = get_session()
    try:
        from ..db.repository import get_import_job
        job = get_import_job(session, job_id)
        resp = {
            'status': job['status'],
            'job_id': job_id,
            'source_slug': source_slug,
            'detected_format': detected_format,
            'parsed_count': job['parsed_count'],
            'new_count': job['new_count'],
            'duplicate_count': job['duplicate_count'],
            'rejected_count': job['rejected_count'],
            'build_number': build_num,
            'job_name': job_name,
        }
        if idem_key:
            save_idempotent_ingest(session, idem_key, source_slug, job_id, resp)
        log_audit(session, f"apikey:{key_info['key_id']}", 'machine_ingest', f"{source_slug} job={job_id} build={build_num}", object_type='import_job', object_id=job_id)
        return jsonify(resp), 201
    finally:
        session.close()


@bp.get('/api/v1/gate')
def ci_quality_gate():
    # Allow either API key or logged-in JWT
    key_info = _extract_api_key('ingest:write')
    if not key_info and not current_user():
        return jsonify(error='authentication or API key required'), 401
    asset_name = (request.args.get('asset') or '').strip().lower()
    if not asset_name:
        return jsonify(error='asset query parameter required'), 400

    session = get_session()
    try:
        findings = get_findings(session)
        matching = [
            f for f in findings.values()
            if f['asset_name'].lower() == asset_name
            and f['status'] not in ('VERIFIED', 'CLOSED', 'EXCEPTION_APPROVED')
        ]
        blockers = [f for f in matching if f['urgency'] == 'EMERGENCY' or f['risk_level'] == 'CRITICAL']
        status = 'FAIL' if blockers else 'PASS'
        return jsonify(
            asset=asset_name,
            status=status,
            open_findings=len(matching),
            blocking_findings=len(blockers),
            blockers=[{'finding_id': f['finding_id'], 'cve_id': f['cve_id'], 'urgency': f['urgency'], 'risk_score': f['risk_score']} for f in blockers],
        )
    finally:
        session.close()


# ---- Phase 7.3, 7.5, 7.9, 7.11: Connectors (SonarQube, GitHub, Ticketing, Notifications) ----

@bp.get('/api/v1/connectors')
@need('admin', 'analyst', 'auditor')
def connectors_list():
    session = get_session()
    try:
        return jsonify(connectors=list_connectors(session))
    finally:
        session.close()


@bp.post('/api/v1/connectors')
@need('admin')
def connectors_upsert():
    b = rjson()
    cid = (b.get('connector_id') or '').strip()
    ctype = (b.get('connector_type') or '').strip()
    name = (b.get('name') or cid).strip()
    if not cid or not ctype:
        return jsonify(error='connector_id and connector_type required'), 400
    u = current_user()
    actor = u['username'] if u else 'system'
    session = get_session()
    try:
        cfg = upsert_connector(session, {
            'connector_id': cid,
            'connector_type': ctype,
            'name': name,
            'url': b.get('url'),
            'auth_type': b.get('auth_type', 'token'),
            'schedule': b.get('schedule'),
            'mapping': b.get('mapping') or {},
            'secret': b.get('secret'),
            'extra_config': b.get('extra_config') or {},
            'enabled': bool(b.get('enabled', True)),
        })
        log_audit(session, actor, 'connector_upserted', f'{cid} ({ctype})', object_type='connector', object_id=cid)
        return jsonify(cfg), 201
    finally:
        session.close()


@bp.delete('/api/v1/connectors/<connector_id>')
@need('admin')
def connectors_delete(connector_id):
    session = get_session()
    try:
        if not delete_connector(session, connector_id):
            return jsonify(error='connector not found'), 404
        return jsonify(status='deleted')
    finally:
        session.close()


@bp.post('/api/v1/connectors/<connector_id>/test')
@need('admin', 'analyst')
def connectors_test(connector_id):
    session = get_session()
    try:
        cfg = get_connector(session, connector_id, include_secret=True)
        if not cfg:
            return jsonify(error='connector not found'), 404
        ctype = cfg['connector_type']
        secret = cfg.get('secret', '')
        try:
            if ctype in CONNECTOR_REGISTRY:
                res = CONNECTOR_REGISTRY[ctype].health_check(cfg, secret)
            elif ctype in TICKETING_ADAPTERS:
                res = TICKETING_ADAPTERS[ctype].test_connection(cfg, secret)
            elif ctype in ('slack', 'teams', 'smtp'):
                res = {'ok': bool(cfg.get('url') or cfg.get('extra_config', {}).get('smtp_host')), 'provider': ctype}
            else:
                res = {'ok': False, 'error': f'unknown connector_type: {ctype}'}
            update_connector_status(session, connector_id, 'HEALTHY' if res.get('ok') else 'ERROR', res.get('error'))
            return jsonify(res), (200 if res.get('ok') else 502)
        except Exception as e:
            update_connector_status(session, connector_id, 'ERROR', str(e))
            return jsonify(ok=False, error=str(e)), 502
    finally:
        session.close()


@bp.post('/api/v1/connectors/<connector_id>/pull')
@need('admin', 'analyst')
def connectors_pull(connector_id):
    session = get_session()
    try:
        cfg = get_connector(session, connector_id, include_secret=True)
        if not cfg:
            return jsonify(error='connector not found'), 404
        impl = CONNECTOR_REGISTRY.get(cfg['connector_type'])
        if not impl:
            return jsonify(error='connector does not support pull'), 400
        records = impl.pull(cfg, cfg.get('secret', ''))
        job_id = create_import_job(
            session,
            source_id=f"CONN-{connector_id.upper()}",
            filename=f"{connector_id}.json",
            detected_format='generic_json',
            uploader=(current_user() or {}).get('username', 'connector'),
            raw_content=json.dumps(records),
        )
        update_connector_status(session, connector_id, 'SYNCED')
    except Exception as e:
        update_connector_status(session, connector_id, 'ERROR', str(e))
        return jsonify(error=str(e)), 502
    finally:
        session.close()

    execute_import_job(job_id, auto_verify=False)
    return jsonify(status='ok', connector_id=connector_id, job_id=job_id, records_pulled=len(records))


@bp.post('/api/v1/webhooks/sonarqube')
def sonarqube_webhook():
    b = rjson()
    project = (b.get('project') or {}).get('key') or 'payment-api-prod'
    issues = b.get('issues') or []
    if not issues:
        issues = [{'cve_id': f"SONAR-WH-{b.get('taskId', '1')}", 'host': project, 'title': b.get('status', 'SonarQube webhook'), 'cvss_score': 6.5}]
    session = get_session()
    try:
        job_id = create_import_job(
            session, source_id='SONARQUBE-WEBHOOK', filename='sonarqube_webhook.json',
            detected_format='generic_json', uploader='webhook:sonarqube', raw_content=json.dumps(issues),
        )
    finally:
        session.close()
    execute_import_job(job_id, auto_verify=False)
    return jsonify(status='ok', job_id=job_id, ingested=len(issues)), 202


# ---- Phase 7.6 & 7.7: Real Persisted Ticketing & Two-Way Sync ----

@bp.get('/api/tickets')
@need()
def tickets():
    session = get_session()
    try:
        return jsonify(list_external_tickets(session))
    finally:
        session.close()


@bp.post('/api/v1/tasks/<tid>/ticket')
@need('admin', 'analyst', 'manager')
def create_ticket_for_task(tid):
    b = rjson()
    provider = (b.get('provider') or 'jira').lower()
    if provider not in TICKETING_ADAPTERS:
        return jsonify(error='provider must be jira or servicenow'), 400

    session = get_session()
    try:
        tasks = get_tasks(session)
        task = tasks.get(tid)
        if not task:
            return jsonify(error='task not found'), 404

        connectors = [c for c in list_connectors(session) if c['connector_type'] == provider and c['enabled']]
        cfg = get_connector(session, connectors[0]['connector_id'], include_secret=True) if connectors else {'url': 'http://localhost', 'mapping': {}, 'secret': ''}
        adapter = TICKETING_ADAPTERS[provider]
        try:
            res = adapter.create(task, cfg, cfg.get('secret', ''))
            t_rec = {
                'ticket_key': res['ticket_key'],
                'task_id': tid,
                'provider': provider,
                'project_or_group': res.get('project_or_group'),
                'summary': f"[{task['urgency']}] {task['title']}",
                'external_status': res['external_status'],
                'sync_status': 'SYNCED',
                'retry_count': 0,
            }
            upsert_external_ticket(session, t_rec)
            return jsonify(t_rec), 201
        except Exception as e:
            fallback_key = f"PENDING-{tid}"
            t_rec = {
                'ticket_key': fallback_key,
                'task_id': tid,
                'provider': provider,
                'project_or_group': None,
                'summary': f"[{task['urgency']}] {task['title']}",
                'external_status': 'OPEN',
                'sync_status': 'PENDING_RETRY',
                'retry_count': 1,
                'next_retry_at': compute_next_retry(1),
                'last_error': str(e),
            }
            upsert_external_ticket(session, t_rec)
            return jsonify(t_rec), 202
    finally:
        session.close()


@bp.post('/api/v1/tickets/retry')
@need('admin', 'analyst', 'manager')
def retry_failed_tickets():
    session = get_session()
    try:
        tickets_all = list_external_tickets(session)
        tasks = get_tasks(session)
        retried, succeeded = 0, 0
        for tk in tickets_all:
            if tk['sync_status'] not in ('PENDING_RETRY', 'FAILED'):
                continue
            retried += 1
            provider = tk['provider']
            adapter = TICKETING_ADAPTERS.get(provider)
            task = tasks.get(tk['task_id'])
            connectors = [c for c in list_connectors(session) if c['connector_type'] == provider and c['enabled']]
            cfg = get_connector(session, connectors[0]['connector_id'], include_secret=True) if connectors else None
            if not adapter or not task or not cfg:
                continue
            try:
                res = adapter.create(task, cfg, cfg.get('secret', ''))
                upsert_external_ticket(session, {
                    'ticket_key': res['ticket_key'],
                    'task_id': tk['task_id'],
                    'provider': provider,
                    'project_or_group': res.get('project_or_group'),
                    'summary': tk['summary'],
                    'external_status': res['external_status'],
                    'sync_status': 'SYNCED',
                    'retry_count': tk['retry_count'],
                })
                succeeded += 1
            except Exception as e:
                rc = tk['retry_count'] + 1
                upsert_external_ticket(session, {
                    'ticket_key': tk['ticket_key'],
                    'task_id': tk['task_id'],
                    'provider': provider,
                    'project_or_group': tk.get('project_or_group'),
                    'summary': tk['summary'],
                    'external_status': tk['external_status'],
                    'sync_status': 'FAILED' if rc >= 5 else 'PENDING_RETRY',
                    'retry_count': rc,
                    'next_retry_at': compute_next_retry(rc),
                    'last_error': str(e),
                })
        return jsonify(retried=retried, succeeded=succeeded)
    finally:
        session.close()


@bp.post('/api/v1/webhooks/jira')
@bp.post('/api/v1/webhooks/servicenow')
def ticketing_webhook():
    b = rjson()
    ticket_key = b.get('ticket_key') or (b.get('issue') or {}).get('key') or b.get('number')
    ext_status = b.get('status') or (((b.get('issue') or {}).get('fields') or {}).get('status') or {}).get('name') or 'In Progress'
    if not ticket_key:
        return jsonify(error='ticket_key required'), 400

    status_map = {
        'to do': 'ASSIGNED', 'new': 'ASSIGNED',
        'in progress': 'IN_PROGRESS',
        'resolved': 'REMEDIATED', 'remediated': 'REMEDIATED',
        'done': 'REMEDIATED', 'closed': 'REMEDIATED',
    }
    mapped_task_status = status_map.get(str(ext_status).lower(), 'IN_PROGRESS')

    session = get_session()
    try:
        tk = get_external_ticket_by_key(session, ticket_key)
        if not tk:
            return jsonify(error='unknown ticket_key'), 404
        tk.external_status = ext_status
        tk.sync_status = 'SYNCED'
        session.commit()
        update_task_status(session, tk.task_id, mapped_task_status, None)
        log_audit(session, 'webhook:ticketing', 'ticket_webhook_sync', f'{ticket_key} ({ext_status}) -> {tk.task_id}={mapped_task_status}', object_type='task', object_id=tk.task_id)
        return jsonify(status='ok', ticket_key=ticket_key, task_id=tk.task_id, task_status=mapped_task_status)
    finally:
        session.close()


# ---- Phase 7.8: Notifications ----

@bp.post('/api/v1/notifications/send')
@need('admin', 'analyst', 'manager')
def send_notifications_api():
    b = rjson()
    event_type = b.get('event_type') or 'new_emergency'
    title = b.get('title') or 'IVMRP Alert'
    message = b.get('message') or ''
    session = get_session()
    try:
        channels = [c for c in list_connectors(session) if c['connector_type'] in ('slack', 'teams', 'smtp') and c['enabled']]
        results = []
        for ch in channels:
            full_cfg = get_connector(session, ch['connector_id'], include_secret=True)
            st, err = dispatch_notification(full_cfg, full_cfg.get('secret', ''), event_type, title, message, b.get('metadata'))
            log_notification(session, ch['connector_id'], ch['connector_type'], event_type, ch.get('url') or '', {'title': title, 'message': message}, st, err)
            results.append({'channel_id': ch['connector_id'], 'status': st, 'error': err})
        return jsonify(dispatched=len(results), results=results)
    finally:
        session.close()


@bp.get('/api/v1/notifications/logs')
@need('admin', 'analyst', 'auditor')
def notification_logs_api():
    session = get_session()
    try:
        return jsonify(logs=list_notification_logs(session))
    finally:
        session.close()


# ---- Phase 11.3 & 11.4: Scheduled Jobs & NVD/EPSS Refresh ----

@bp.get('/api/v1/jobs/schedule')
@need('admin', 'analyst', 'auditor')
def schedule_status_api():
    from ..workflow.scheduler import get_schedule_status
    return jsonify(get_schedule_status())


@bp.post('/api/v1/jobs/run-scheduled')
@need('admin', 'analyst')
def run_scheduled_api():
    from ..workflow.scheduler import run_scheduled_cycle
    summary = run_scheduled_cycle()
    return jsonify(status='ok', summary=summary)


@bp.get('/api/v1/feeds/status')
@need()
def feeds_status_api():
    session = get_session()
    try:
        return jsonify(feeds=list_feed_metadata(session))
    finally:
        session.close()


@bp.post('/api/v1/feeds/refresh-intel')
@need('admin', 'analyst')
def refresh_intel_feeds_api():
    from ..ingest.jobs import load_nvd_snapshot
    b = rjson()
    nvd_data = b.get('nvd') if isinstance(b.get('nvd'), dict) else load_nvd_snapshot()
    epss_data = b.get('epss') if isinstance(b.get('epss'), dict) else {}
    src = b.get('source') or ('payload' if (b.get('nvd') or b.get('epss')) else 'nvd_snapshot.json')

    session = get_session()
    try:
        for cve_id, meta in nvd_data.items():
            upsert_intel_vulnerability(
                session,
                cve_id=cve_id,
                title=meta.get('title') or f'Vulnerability {cve_id}',
                cvss_score=float(meta.get('cvss_score', 6.5)),
                cwe=meta.get('cwe', 'CWE-119'),
                category=meta.get('category', 'web-app'),
                real_cve=bool(meta.get('real', True)),
                pending_enrichment=False,
            )
        upsert_feed_metadata(session, 'nvd', src, len(nvd_data), status='ok')
        if epss_data:
            upsert_epss_batch(session, epss_data)
            upsert_feed_metadata(session, 'epss', src, len(epss_data), status='ok')
        return jsonify(status='ok', source=src, nvd_updated=len(nvd_data), epss_updated=len(epss_data), feeds=list_feed_metadata(session))
    finally:
        session.close()
