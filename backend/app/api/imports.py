"""Pipeline execution and scanner upload API routes."""
import csv
import io
from flask import Blueprint, jsonify, request
from ..auth.rbac import need
from ..core.logging import audit_event
from ..db.session import get_connection
from ..db.repository import ensure_source_config, add_source_record
from ..ingest.pipeline import run_pipeline

bp = Blueprint('imports_api', __name__)


@bp.post('/api/pipeline/run')
@need('admin', 'analyst')
def run():
    res = run_pipeline()
    return jsonify(**res)


@bp.post('/api/sources/upload')
@need('admin', 'analyst')
def upload_scans():
    """Dynamic scanner upload endpoint supporting JSON lists or CSV scan exports."""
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

    conn = get_connection()
    try:
        ensure_source_config(conn, source_id, source_name, source_type)
        for r in records:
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
