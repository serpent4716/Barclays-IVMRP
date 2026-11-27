"""Background import job execution, preview/dry-run, unknown CVE enrichment, and auto-verification."""
import datetime as dt
import json
import os
import threading
import time
from ..core.config import SEED_DIR, get_database_url
from ..db.repository import (
    add_import_error, add_source_record, auto_verify_and_reopen_for_source,
    ensure_source_config, get_assets, get_findings, get_import_job, get_intel,
    get_sources, log_audit, update_import_job, upsert_intel_vulnerability
)
from ..db.session import get_session
from .masking import mask_raw_text_for_storage, sanitize_secret_record
from .pipeline import run_pipeline
from .registry import detect_and_parse


def load_nvd_snapshot():
    snap_path = os.path.join(SEED_DIR, 'nvd_snapshot.json')
    if os.path.exists(snap_path):
        with open(snap_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {}


def _build_asset_index(assets):
    idx = {}
    for a in assets.values():
        for k in [a['name'], a['ip']] + a['aliases']:
            if k:
                idx[str(k).lower()] = a['asset_id']
    return idx


def preview_import(filename: str, content_bytes: bytes, mapping: dict | None = None, limit: int = 10):
    """Dry-run parse returning detected format, mapped preview rows, and validation errors."""
    detected_format, records = detect_and_parse(filename, content_bytes, mapping=mapping)
    session = get_session()
    try:
        assets = get_assets(session)
        intel = get_intel(session)
    finally:
        session.close()

    idx = _build_asset_index(assets)
    snapshot = load_nvd_snapshot()
    preview_rows = []
    errors = []

    for i, rec in enumerate(records):
        cve_id = rec.get('cve_id')
        host = rec.get('host')
        aid = idx.get(str(host).lower()) if host else None
        if not cve_id or not host:
            errors.append({'row_index': i, 'row': rec, 'reason': 'missing cve_id or host'})
        elif not aid:
            errors.append({'row_index': i, 'row': rec, 'reason': f'unmapped asset: {host}'})
        else:
            pending = cve_id not in intel['nvd'] and cve_id not in snapshot
            if len(preview_rows) < limit:
                preview_rows.append(dict(rec, asset_id=aid, pending_enrichment=pending))

    return {
        'detected_format': detected_format,
        'total_rows': len(records),
        'valid_count': len(records) - len(errors),
        'error_count': len(errors),
        'mapped_fields': ['cve_id', 'host', 'first_seen', 'title', 'cvss_score', 'cwe', 'category'],
        'preview_rows': preview_rows,
        'errors': errors[:25],
    }


def _enrich_or_create_pending_cve(session, rec, intel_nvd, snapshot):
    cve_id = rec['cve_id']
    if cve_id in intel_nvd:
        return
    if cve_id in snapshot:
        s = snapshot[cve_id]
        upsert_intel_vulnerability(
            session,
            cve_id=cve_id,
            title=s.get('title', cve_id),
            cvss_score=s.get('cvss_score', 5.0),
            cwe=s.get('cwe', 'CWE-Other'),
            category=s.get('category', 'unknown'),
            real_cve=bool(s.get('real', True)),
            pending_enrichment=False,
        )
        intel_nvd[cve_id] = s
    else:
        upsert_intel_vulnerability(
            session,
            cve_id=cve_id,
            title=rec.get('title') or f'{cve_id} (pending enrichment)',
            cvss_score=rec.get('cvss_score') or 5.0,
            cwe=rec.get('cwe') or 'CWE-Other',
            category=rec.get('category') or 'unknown',
            real_cve=str(cve_id).startswith('CVE-'),
            pending_enrichment=True,
        )
        intel_nvd[cve_id] = dict(title=rec.get('title') or cve_id, cvss_score=rec.get('cvss_score') or 5.0)


def execute_import_job(job_id: str, database_url: str | None = None, auto_verify: bool = True):
    t0 = time.perf_counter()
    url = get_database_url(database_url)
    session = get_session(url)
    try:
        job = get_import_job(session, job_id, include_raw=True)
        if not job:
            return
        update_import_job(session, job_id, status='RUNNING')

        raw_bytes = job['raw_content'].encode('utf-8')
        mapping = job['field_mapping']
        source_id = job['source_id']
        detected_format, records = detect_and_parse(job['filename'], raw_bytes, mapping=mapping)

        sources = get_sources(session)
        if source_id in sources:
            source_name = sources[source_id]['name']
            source_type = sources[source_id]['type']
            if not mapping:
                mapping = sources[source_id]['map']
        else:
            source_name = f'Import ({source_id})'
            source_type = detected_format
            ensure_source_config(session, source_id, source_name, source_type, mapping)

        assets = get_assets(session)
        intel = get_intel(session)
        existing_findings = get_findings(session)
        existing_pairs = {(f.get('secret_fingerprint') or f['cve_id'], f['asset_id']) for f in existing_findings.values()}
        idx = _build_asset_index(assets)
        snapshot = load_nvd_snapshot()

        parsed_count = len(records)
        new_count = 0
        duplicate_count = 0
        rejected_count = 0
        active_pairs = set()
        seen_in_job = set()

        for i, rec in enumerate(records):
            if rec.get('finding_type') == 'secret_exposure' or rec.get('secret_value'):
                rec = sanitize_secret_record(rec)
            cve_id = rec.get('cve_id')
            host = rec.get('host')
            if not cve_id or not host:
                safe_rec = json.loads(mask_raw_text_for_storage(json.dumps(rec)))
                add_import_error(session, job_id, i, safe_rec, 'missing cve_id or host')
                rejected_count += 1
                continue

            aid = idx.get(str(host).lower())
            if not aid:
                safe_rec = json.loads(mask_raw_text_for_storage(json.dumps(rec)))
                add_import_error(session, job_id, i, safe_rec, f'unmapped asset: {host}')
                rejected_count += 1
                continue

            _enrich_or_create_pending_cve(session, rec, intel['nvd'], snapshot)
            pair = (rec.get('secret_fingerprint') or cve_id, aid)
            active_pairs.add((cve_id, aid))

            if pair in existing_pairs or pair in seen_in_job:
                duplicate_count += 1
            else:
                new_count += 1
            seen_in_job.add(pair)

            payload = {
                'cve_id': cve_id,
                'host': host,
                'first_seen': rec.get('first_seen') or str(dt.date.today()),
            }
            if rec.get('finding_type') == 'secret_exposure':
                for k in ('finding_type', 'secret_fingerprint', 'secret_metadata', 'title', 'cwe', 'category', 'cvss_score'):
                    if rec.get(k) is not None:
                        payload[k] = rec[k]
                payload['secret_value'] = '****'
            add_source_record(session, source_id, source_name, source_type, payload)

        session.close()
        session = None

        run_pipeline(url, actor=job['uploader'])

        session = get_session(url)
        if auto_verify and os.environ.get('AUTO_VERIFY_ON_IMPORT', '1') != '0':
            auto_verify_and_reopen_for_source(session, source_name, active_pairs, actor=job['uploader'])

        duration_ms = int((time.perf_counter() - t0) * 1000)
        update_import_job(
            session,
            job_id,
            status='COMPLETED',
            detected_format=detected_format,
            parsed_count=parsed_count,
            new_count=new_count,
            duplicate_count=duplicate_count,
            rejected_count=rejected_count,
            duration_ms=duration_ms,
            completed_at=str(dt.datetime.now())[:19],
        )
        log_audit(session, job['uploader'], 'import_completed',
                  f"{job_id} ({source_id}/{detected_format}): parsed={parsed_count} new={new_count} dup={duplicate_count} rejected={rejected_count}")
    except Exception as exc:
        if session is not None:
            update_import_job(
                session,
                job_id,
                status='FAILED',
                error_message=str(exc),
                completed_at=str(dt.datetime.now())[:19],
            )
    finally:
        if session is not None:
            session.close()


def start_import_job_async(job_id: str, database_url: str | None = None, auto_verify: bool = True):
    url = get_database_url(database_url)
    t = threading.Thread(target=execute_import_job, args=(job_id, url, auto_verify), daemon=True)
    t.start()
    return t
