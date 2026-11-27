"""External feeds and ticketing API routes."""
import json
import os
import urllib.request
from flask import Blueprint, jsonify
from ..auth.rbac import need
from ..core.logging import audit_event
from ..core.security import rjson
from ..db.session import get_session
from ..db.repository import get_tasks, upsert_kev_batch
from ..ingest.pipeline import run_pipeline
from ..workflow.metrics import compute_stats

bp = Blueprint('integrations_api', __name__)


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


@bp.get('/api/tickets')
@need()
def tickets():
    session = get_session()
    try:
        tasks = get_tasks(session)
    finally:
        session.close()
    return jsonify([
        dict(key='JIRA-' + t['task_id'][5:], summary=f"[{t['urgency']}] {t['title']}", assignee=t['fix_team'], status=t['status'])
        for t in tasks.values()
    ])
