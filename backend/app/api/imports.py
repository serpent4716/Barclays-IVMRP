"""Pipeline execution, scanner upload, and v1 ingestion framework API routes."""
import csv
import io
import json
from flask import Blueprint, jsonify, request
from ..auth.rbac import current_user, need
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.repository import (
    add_source_record, create_import_job, ensure_source_config,
    get_import_errors, get_import_job, get_sources, list_import_jobs,
    mark_import_error_resolved, update_source_mapping, upsert_intel_vulnerability
)
from ..db.session import get_session
from ..ingest.jobs import preview_import, start_import_job_async
from ..ingest.masking import mask_raw_text_for_storage, sanitize_secret_record
from ..ingest.pipeline import run_pipeline
from ..ingest.registry import detect_and_parse

bp = Blueprint('imports_api', __name__)


@bp.post('/api/pipeline/run')
@need('admin', 'analyst')
def run():
    res = run_pipeline()
    return jsonify(**res)


@bp.post('/api/sources/upload')
@need('admin', 'analyst')
def upload_scans():
    """Legacy dynamic scanner upload endpoint supporting JSON lists or CSV scan exports."""
    records = []
    source_name = 'Uploaded Scanner'
    source_type = 'Dynamic Scan'
    source_id = 'UPLOAD'

    if request.is_json:
        data = request.json
        if isinstance(data, list):
            records = data
        elif isinstance(data, dict):
            source_id = data.get('source_id', 'UPLOAD')
            source_name = data.get('source_name', 'Uploaded Scanner')
            source_type = data.get('source_type', 'Dynamic Scan')
            records = data.get('records', [])
    elif 'file' in request.files:
        f = request.files['file']
        stream = io.StringIO(f.stream.read().decode('utf-8', errors='ignore'))
        records = list(csv.DictReader(stream))
    elif request.data:
        try:
            stream = io.StringIO(request.data.decode('utf-8', errors='ignore'))
            records = list(csv.DictReader(stream))
        except Exception:
            records = []

    if not records:
        return jsonify(error='no scan records found in payload'), 400

    conn = get_session()
    try:
        ensure_source_config(conn, source_id, source_name, source_type)
        for r in records:
            if isinstance(r, dict) and (
                r.get('finding_type') == 'secret_exposure'
                or any(k in r for k in ('Secret', 'secret', 'secret_value', 'Raw', 'raw'))
            ):
                r = sanitize_secret_record(r)
            if isinstance(r, dict) and r.get('cve_id') and (r.get('cvss_score') is not None or r.get('title')):
                upsert_intel_vulnerability(
                    conn,
                    cve_id=str(r['cve_id']).strip(),
                    title=str(r.get('title') or r['cve_id']),
                    cvss_score=float(r.get('cvss_score') if r.get('cvss_score') is not None else 7.5),
                    cwe=str(r.get('cwe') or 'CWE-Other'),
                    category=str(r.get('category') or 'web-app'),
                    real_cve=True,
                    pending_enrichment=False,
                )
            add_source_record(conn, source_id, source_name, source_type, r)
    finally:
        conn.close()

    res = run_pipeline()
    audit_event('scanner_upload', f"Ingested {len(records)} records into {source_name}")
    return jsonify(
        status='ok',
        records_ingested=len(records),
        canonical_findings=res['canonical_findings'],
        raw_records=res['raw_records'],
        import_errors=res['import_errors']
    )


def _extract_upload():
    filename = 'upload.json'
    source_id = request.form.get('source_id') or request.args.get('source_id') or 'UPLOAD'
    mapping = None
    auto_verify = request.args.get('auto_verify', '1') != '0'

    if 'file' in request.files:
        f = request.files['file']
        filename = f.filename or filename
        content_bytes = f.read()
        if request.form.get('mapping'):
            mapping = json.loads(request.form['mapping'])
    elif request.is_json and isinstance(request.json, dict) and 'raw_content' in request.json:
        body = request.json
        filename = body.get('filename', filename)
        source_id = body.get('source_id', source_id)
        mapping = body.get('mapping')
        auto_verify = body.get('auto_verify', True)
        raw_val = body['raw_content']
        content_bytes = raw_val.encode('utf-8') if isinstance(raw_val, str) else json.dumps(raw_val).encode('utf-8')
    else:
        content_bytes = request.get_data() or b''
        filename = request.args.get('filename', filename)

    return filename, content_bytes, source_id, mapping, auto_verify


@bp.post('/api/v1/imports/preview')
@need('admin', 'analyst')
def imports_preview():
    filename, content_bytes, source_id, mapping, _ = _extract_upload()
    if not content_bytes:
        return jsonify(error='empty payload'), 400
    try:
        res = preview_import(filename, content_bytes, mapping=mapping)
        res['source_id'] = source_id
        return jsonify(res)
    except ValueError as e:
        return jsonify(error=str(e)), 400


@bp.post('/api/v1/imports')
@need('admin', 'analyst')
def imports_create():
    filename, content_bytes, source_id, mapping, auto_verify = _extract_upload()
    if not content_bytes:
        return jsonify(error='empty payload'), 400
    try:
        detected_format, parsed_records = detect_and_parse(filename, content_bytes, mapping=mapping)
    except ValueError as e:
        return jsonify(error=str(e)), 400

    raw_text = content_bytes.decode('utf-8', errors='ignore')
    if detected_format == 'gitleaks':
        try:
            raw_items = json.loads(raw_text)
            if isinstance(raw_items, list):
                sanitized_items = []
                for idx, item in enumerate(raw_items):
                    copy_item = dict(item) if isinstance(item, dict) else {}
                    for sk in ('Secret', 'Raw', 'secret_value', 'password', 'token', 'api_key'):
                        if sk in copy_item and copy_item[sk]:
                            copy_item[sk] = '****'
                    if idx < len(parsed_records) and parsed_records[idx].get('secret_fingerprint'):
                        copy_item['secret_fingerprint'] = parsed_records[idx]['secret_fingerprint']
                    sanitized_items.append(copy_item)
                raw_text = json.dumps(sanitized_items)
        except Exception:
            raw_text = mask_raw_text_for_storage(raw_text)
    raw_text = mask_raw_text_for_storage(raw_text)

    u = current_user()
    uploader = u['username'] if u else 'system'
    session = get_session()
    try:
        job_id = create_import_job(
            session,
            source_id=source_id,
            filename=filename,
            detected_format=detected_format,
            uploader=uploader,
            raw_content=raw_text,
            field_mapping=mapping,
        )
    finally:
        session.close()

    start_import_job_async(job_id, auto_verify=auto_verify)
    return jsonify(job_id=job_id, status='PENDING', detected_format=detected_format), 202


@bp.get('/api/v1/imports')
@need('admin', 'analyst', 'manager', 'auditor')
def imports_list():
    session = get_session()
    try:
        return jsonify(list_import_jobs(session))
    finally:
        session.close()


@bp.get('/api/v1/imports/<job_id>')
@need('admin', 'analyst', 'manager', 'auditor')
def imports_get(job_id):
    session = get_session()
    try:
        job = get_import_job(session, job_id)
        if not job:
            return jsonify(error='not found'), 404
        job['errors'] = get_import_errors(session, job_id)
        return jsonify(job)
    finally:
        session.close()


@bp.get('/api/v1/imports/<job_id>/errors')
@need('admin', 'analyst')
def imports_errors(job_id):
    session = get_session()
    try:
        job = get_import_job(session, job_id)
        if not job:
            return jsonify(error='not found'), 404
        return jsonify(get_import_errors(session, job_id))
    finally:
        session.close()


@bp.post('/api/v1/imports/<job_id>/retry')
@need('admin', 'analyst')
def imports_retry(job_id):
    body = rjson()
    corrected_rows = body.get('rows')
    session = get_session()
    try:
        job = get_import_job(session, job_id)
        if not job:
            return jsonify(error='not found'), 404
        errs = get_import_errors(session, job_id)
        if not corrected_rows:
            corrected_rows = [e['raw_row'] for e in errs if not e['resolved']]
        for e in errs:
            if not e['resolved']:
                mark_import_error_resolved(session, e['id'])

        u = current_user()
        new_job_id = create_import_job(
            session,
            source_id=job['source_id'],
            filename=f"retry_{job['filename']}",
            detected_format='generic_json',
            uploader=u['username'] if u else 'system',
            raw_content=json.dumps(corrected_rows),
            field_mapping=None,
        )
    finally:
        session.close()

    start_import_job_async(new_job_id, auto_verify=False)
    return jsonify(job_id=new_job_id, retried_from=job_id, status='PENDING'), 202


@bp.post('/api/v1/imports/<job_id>/replay')
@need('admin', 'analyst')
def imports_replay(job_id):
    session = get_session()
    try:
        job = get_import_job(session, job_id, include_raw=True)
        if not job:
            return jsonify(error='not found'), 404
        u = current_user()
        new_job_id = create_import_job(
            session,
            source_id=job['source_id'],
            filename=f"replay_{job['filename']}",
            detected_format=job['detected_format'],
            uploader=u['username'] if u else 'system',
            raw_content=job['raw_content'],
            field_mapping=job['field_mapping'],
        )
    finally:
        session.close()

    start_import_job_async(new_job_id, auto_verify=True)
    return jsonify(job_id=new_job_id, replayed_from=job_id, status='PENDING'), 202


@bp.get('/api/v1/sources')
@need('admin', 'analyst', 'auditor')
def v1_sources_list():
    session = get_session()
    try:
        srcs = get_sources(session)
        return jsonify([
            dict(source_id=sid, name=cfg['name'], type=cfg['type'], map=cfg['map'], records_count=len(cfg['records']))
            for sid, cfg in srcs.items()
        ])
    finally:
        session.close()


@bp.put('/api/v1/sources/<source_id>/mapping')
@need('admin', 'analyst')
def v1_source_mapping_update(source_id):
    mapping = rjson().get('map')
    if not isinstance(mapping, dict):
        return jsonify(error='map object is required'), 400
    session = get_session()
    try:
        updated = update_source_mapping(session, source_id, mapping)
        if not updated:
            return jsonify(error='source not found'), 404
    finally:
        session.close()
    audit_event('source_mapping_updated', f'{source_id}: {mapping}')
    return jsonify(updated)


@bp.post('/api/v1/intel/vulnerabilities')
@need('admin')
def v1_intel_upsert():
    b = rjson()
    cve_id = (b.get('cve_id') or '').strip()
    title = (b.get('title') or '').strip()
    if not cve_id or not title or b.get('cvss_score') is None:
        return jsonify(error='cve_id, title, and cvss_score are required'), 400
    session = get_session()
    try:
        upsert_intel_vulnerability(
            session,
            cve_id=cve_id,
            title=title,
            cvss_score=float(b['cvss_score']),
            cwe=b.get('cwe', 'CWE-Other'),
            category=b.get('category', 'unknown'),
            real_cve=bool(b.get('real_cve', cve_id.startswith('CVE-'))),
            pending_enrichment=False,
        )
    finally:
        session.close()
    run_pipeline()
    audit_event('intel_vulnerability_upserted', cve_id)
    return jsonify(status='ok', cve_id=cve_id, pending_enrichment=False), 201
