"""Database CRUD repository functions."""
import datetime as dt
import json
from werkzeug.security import generate_password_hash


def get_assets(conn):
    cur = conn.cursor()
    cur.execute("SELECT * FROM assets")
    res = {}
    for r in cur.fetchall():
        d = dict(r)
        d['aliases'] = json.loads(d['aliases']) if d['aliases'] else []
        d['internet_exposed'] = bool(d['internet_exposed'])
        d['customer_facing'] = bool(d['customer_facing'])
        d['crown_jewel'] = bool(d['crown_jewel'])
        d['sensitive_data'] = bool(d['sensitive_data'])
        d['regulatory_relevance'] = bool(d['regulatory_relevance'])
        res[d['asset_id']] = d
    return res


def insert_asset(conn, a):
    cur = conn.cursor()
    cur.execute("""
    INSERT OR REPLACE INTO assets
    (asset_id, name, asset_type, business_service, business_unit, owner, criticality,
     internet_exposed, customer_facing, crown_jewel, sensitive_data, regulatory_relevance, ip, aliases)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        a['asset_id'], a['name'], a.get('asset_type'), a.get('business_service'),
        a.get('business_unit'), a.get('owner'), a.get('criticality', 'medium'),
        int(bool(a.get('internet_exposed'))), int(bool(a.get('customer_facing'))),
        int(bool(a.get('crown_jewel'))), int(bool(a.get('sensitive_data'))),
        int(bool(a.get('regulatory_relevance'))), a.get('ip'),
        json.dumps(a.get('aliases', []))
    ))
    conn.commit()


def get_intel(conn):
    cur = conn.cursor()
    nvd = {}
    cur.execute("SELECT * FROM intel_nvd")
    for r in cur.fetchall():
        nvd[r['cve_id']] = dict(title=r['title'], cvss_score=r['cvss_score'], cwe=r['cwe'], category=r['category'], real=bool(r['real_cve']))

    cur.execute("SELECT cve_id FROM intel_kev")
    kev = [r['cve_id'] for r in cur.fetchall()]

    cur.execute("SELECT cve_id, score FROM intel_epss")
    epss = {r['cve_id']: r['score'] for r in cur.fetchall()}

    cur.execute("SELECT name, weight FROM intel_weights")
    weights = {r['name']: r['weight'] for r in cur.fetchall()}

    cur.execute("SELECT source_asset_id, target_asset_id FROM asset_relationships")
    rel = [[r['source_asset_id'], r['target_asset_id']] for r in cur.fetchall()]

    return dict(nvd=nvd, kev=kev, epss=epss, weights=weights, relationships=rel)


def get_teams(conn):
    cur = conn.cursor()
    cur.execute("SELECT category, team FROM teams_routing")
    routing = {r['category']: r['team'] for r in cur.fetchall()}

    cur.execute("SELECT team, description FROM teams_description")
    description = {r['team']: r['description'] for r in cur.fetchall()}

    cur.execute("SELECT urgency, sla_days, label FROM teams_urgency")
    urgency = {r['urgency']: dict(sla_days=r['sla_days'], label=r['label']) for r in cur.fetchall()}

    return dict(routing=routing, description=description, urgency=urgency)


def get_categories(conn):
    cur = conn.cursor()
    cur.execute("SELECT category, what, fix FROM category_guidance")
    return {r['category']: (r['what'], r['fix']) for r in cur.fetchall()}


def get_prompts(conn):
    cur = conn.cursor()
    cur.execute("SELECT name, template FROM ai_prompts")
    return {r['name']: r['template'] for r in cur.fetchall()}


def get_sources(conn):
    cur = conn.cursor()
    cur.execute("SELECT * FROM sources_config")
    sources = {}
    for r in cur.fetchall():
        sources[r['source_id']] = dict(
            name=r['name'],
            type=r['type'],
            map=json.loads(r['field_mapping']),
            records=[]
        )
    cur.execute("SELECT source_id, payload FROM source_records ORDER BY id ASC")
    for r in cur.fetchall():
        if r['source_id'] in sources:
            sources[r['source_id']]['records'].append(json.loads(r['payload']))
    return sources


def ensure_source_config(conn, source_id, source_name, source_type, field_mapping=None):
    cur = conn.cursor()
    cur.execute("SELECT source_id FROM sources_config WHERE source_id = ?", (source_id,))
    if not cur.fetchone():
        mapping = field_mapping or {'cve_id': 'cve_id', 'host': 'host', 'first_seen': 'first_seen'}
        cur.execute(
            "INSERT INTO sources_config (source_id, name, type, field_mapping) VALUES (?, ?, ?, ?)",
            (source_id, source_name, source_type, json.dumps(mapping))
        )
        conn.commit()


def add_source_record(conn, source_id, source_name, source_type, payload):
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]
    cur.execute("""
    INSERT INTO source_records (source_id, source_name, source_type, payload, created_at)
    VALUES (?, ?, ?, ?, ?)
    """, (source_id, source_name, source_type, json.dumps(payload), now_str))
    conn.commit()


def get_findings(conn):
    cur = conn.cursor()
    cur.execute("SELECT * FROM findings")
    res = {}
    for r in cur.fetchall():
        d = dict(r)
        d['real_cve'] = bool(d['real_cve'])
        d['kev'] = bool(d['kev'])
        d['sources'] = json.loads(d['sources_json'])
        d['risk_factors'] = json.loads(d['risk_factors_json'])
        res[d['finding_id']] = d
    return res


def get_tasks(conn):
    cur = conn.cursor()
    cur.execute("SELECT * FROM tasks")
    return {r['task_id']: dict(r) for r in cur.fetchall()}


def get_exceptions(conn):
    cur = conn.cursor()
    cur.execute("SELECT * FROM exceptions")
    return {r['exception_id']: dict(r) for r in cur.fetchall()}


def get_audit_log(conn):
    cur = conn.cursor()
    cur.execute("SELECT ts, user, action, detail FROM audit_log ORDER BY id DESC")
    return [dict(r) for r in cur.fetchall()]


def log_audit(conn, user, action, detail):
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]
    cur.execute("INSERT INTO audit_log (ts, user, action, detail) VALUES (?, ?, ?, ?)",
                (now_str, user or 'system', action, detail))
    conn.commit()


def log_pipeline_run(conn, sources_count, raw_records, canonical_findings, duplicates_merged, errors_json):
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]
    cur.execute("""
    INSERT INTO pipeline_runs (ts, sources_count, raw_records, canonical_findings, duplicates_merged, errors_json)
    VALUES (?, ?, ?, ?, ?, ?)
    """, (now_str, sources_count, raw_records, canonical_findings, duplicates_merged, json.dumps(errors_json)))
    conn.commit()


def upsert_canonical_finding_and_task(conn, f, t_default):
    """Non-destructive upsert: preserves user-managed task status, reassignment, and exceptions."""
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]

    cur.execute("SELECT finding_id, status FROM findings WHERE finding_id = ?", (f['finding_id'],))
    existing_finding = cur.fetchone()

    finding_status = f['status']
    if existing_finding and existing_finding['status'] == 'EXCEPTION_APPROVED':
        finding_status = 'EXCEPTION_APPROVED'

    cur.execute("""
    INSERT INTO findings
    (finding_id, cve_id, asset_id, asset_name, business_unit, title, cvss_score, cwe,
     category, real_cve, risk_score, risk_level, urgency, urgency_label, fix_team,
     business_owner, fix_reason, first_seen, status, kev, epss, sources_json, risk_factors_json,
     created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(finding_id) DO UPDATE SET
        title = excluded.title,
        cvss_score = excluded.cvss_score,
        risk_score = excluded.risk_score,
        risk_level = excluded.risk_level,
        urgency = excluded.urgency,
        urgency_label = excluded.urgency_label,
        kev = excluded.kev,
        epss = excluded.epss,
        sources_json = excluded.sources_json,
        risk_factors_json = excluded.risk_factors_json,
        updated_at = excluded.updated_at
    """, (
        f['finding_id'], f['cve_id'], f['asset_id'], f['asset_name'], f['business_unit'],
        f['title'], f['cvss_score'], f['cwe'], f['category'], int(f['real_cve']),
        f['risk_score'], f['risk_level'], f['urgency'], f['urgency_label'], f['fix_team'],
        f['business_owner'], f['fix_reason'], f['first_seen'], finding_status,
        int(f['kev']), float(f['epss']), json.dumps(f['sources']),
        json.dumps(f['risk_factors']), now_str, now_str
    ))

    cur.execute("SELECT * FROM tasks WHERE finding_id = ?", (f['finding_id'],))
    existing_task = cur.fetchone()

    if existing_task:
        cur.execute("""
        UPDATE tasks SET
            title = ?,
            urgency = ?,
            updated_at = ?
        WHERE finding_id = ?
        """, (f['title'], f['urgency'], now_str, f['finding_id']))
    else:
        cur.execute("""
        INSERT INTO tasks
        (task_id, finding_id, cve_id, title, asset_name, fix_team, business_owner,
         urgency, status, due_date, closed_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            t_default['task_id'], t_default['finding_id'], t_default['cve_id'],
            t_default['title'], t_default['asset_name'], t_default['fix_team'],
            t_default['business_owner'], t_default['urgency'], t_default['status'],
            t_default['due_date'], t_default['closed_at'], now_str, now_str
        ))

    conn.commit()


def update_task_status(conn, task_id, status, closed_at):
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]
    cur.execute("UPDATE tasks SET status = ?, closed_at = ?, updated_at = ? WHERE task_id = ?",
                (status, closed_at, now_str, task_id))
    cur.execute("SELECT finding_id FROM tasks WHERE task_id = ?", (task_id,))
    row = cur.fetchone()
    if row:
        cur.execute("UPDATE findings SET status = ?, updated_at = ? WHERE finding_id = ?",
                    (status, now_str, row['finding_id']))
    conn.commit()


def reassign_task(conn, task_id, new_team):
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]
    cur.execute("UPDATE tasks SET fix_team = ?, updated_at = ? WHERE task_id = ?",
                (new_team, now_str, task_id))
    cur.execute("SELECT finding_id FROM tasks WHERE task_id = ?", (task_id,))
    row = cur.fetchone()
    if row:
        cur.execute("UPDATE findings SET fix_team = ?, updated_at = ? WHERE finding_id = ?",
                    (new_team, now_str, row['finding_id']))
    conn.commit()


def insert_exception(conn, e):
    cur = conn.cursor()
    cur.execute("""
    INSERT INTO exceptions (exception_id, finding_id, reason, requested_by, status, days, expires_at, decided_by, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        e['exception_id'], e['finding_id'], e['reason'], e['requested_by'],
        e['status'], e['days'], e['expires_at'], e['decided_by'], e['created_at']
    ))
    conn.commit()


def decide_exception(conn, exception_id, decision, decided_by, expires_at=None):
    cur = conn.cursor()
    cur.execute("UPDATE exceptions SET status = ?, decided_by = ?, expires_at = ? WHERE exception_id = ?",
                (decision, decided_by, expires_at, exception_id))
    cur.execute("SELECT finding_id FROM exceptions WHERE exception_id = ?", (exception_id,))
    row = cur.fetchone()
    if row and decision == 'APPROVED':
        cur.execute("UPDATE findings SET status = 'EXCEPTION_APPROVED' WHERE finding_id = ?", (row['finding_id'],))
    conn.commit()


def get_or_create_finding_id(conn, cve_id, asset_id):
    cur = conn.cursor()
    cur.execute("SELECT finding_id FROM findings WHERE cve_id = ? AND asset_id = ?", (cve_id, asset_id))
    row = cur.fetchone()
    if row:
        return row['finding_id']
    cur.execute("SELECT MAX(CAST(SUBSTR(finding_id, 5) AS INTEGER)) FROM findings")
    val = cur.fetchone()[0]
    m = val if val is not None else 0
    return f"FND-{m + 1:06d}"


def get_or_create_task_id(conn, finding_id):
    cur = conn.cursor()
    cur.execute("SELECT task_id FROM tasks WHERE finding_id = ?", (finding_id,))
    row = cur.fetchone()
    if row:
        return row['task_id']
    cur.execute("SELECT MAX(CAST(SUBSTR(task_id, 6) AS INTEGER)) FROM tasks")
    val = cur.fetchone()[0]
    m = val if val is not None else 0
    return f"TASK-{m + 1:04d}"


def get_user_by_username(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    return dict(row) if row else None


def get_user_by_id(conn, user_id):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
    row = cur.fetchone()
    return dict(row) if row else None


def list_users(conn):
    cur = conn.cursor()
    cur.execute("SELECT user_id, username, role, team, full_name, email, created_at FROM users ORDER BY user_id ASC")
    return [dict(r) for r in cur.fetchall()]


def create_user(conn, u):
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]
    cur.execute("SELECT MAX(CAST(SUBSTR(user_id, 5) AS INTEGER)) FROM users")
    val = cur.fetchone()[0]
    m = val if val is not None else 0
    uid = f"USR-{m + 1:04d}"
    phash = generate_password_hash(u['password'])
    cur.execute("""
    INSERT INTO users (user_id, username, password_hash, role, team, full_name, email, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (uid, u['username'], phash, u['role'], u.get('team'), u.get('full_name', u['username']), u.get('email', f"{u['username']}@example.com"), now_str))
    conn.commit()
    return get_user_by_id(conn, uid)


def upsert_kev_batch(conn, cve_ids):
    cur = conn.cursor()
    added = 0
    for cve in cve_ids:
        cur.execute("SELECT cve_id FROM intel_kev WHERE cve_id = ?", (cve,))
        if not cur.fetchone():
            cur.execute("INSERT OR IGNORE INTO intel_kev (cve_id) VALUES (?)", (cve,))
            added += 1
    conn.commit()
    return added


def update_weights(conn, weights_dict):
    """Updates intel scoring weights in intel_weights table."""
    cur = conn.cursor()
    for name, weight in weights_dict.items():
        cur.execute("INSERT OR REPLACE INTO intel_weights (name, weight) VALUES (?, ?)", (name, float(weight)))
    conn.commit()
    cur.execute("SELECT name, weight FROM intel_weights")
    return {r['name']: r['weight'] for r in cur.fetchall()}


def update_sla_days(conn, sla_dict):
    """Updates SLA turnaround days in teams_urgency table."""
    cur = conn.cursor()
    for urgency, val in sla_dict.items():
        days = val['sla_days'] if isinstance(val, dict) and 'sla_days' in val else int(val)
        label = val.get('label') if isinstance(val, dict) else None
        cur.execute("SELECT label FROM teams_urgency WHERE urgency = ?", (urgency,))
        row = cur.fetchone()
        if row:
            lbl = label or row['label']
            cur.execute("UPDATE teams_urgency SET sla_days = ?, label = ? WHERE urgency = ?", (days, lbl, urgency))
        else:
            lbl = label or f"SLA {days} days"
            cur.execute("INSERT INTO teams_urgency (urgency, sla_days, label) VALUES (?, ?, ?)", (urgency, days, lbl))
    conn.commit()
    cur.execute("SELECT urgency, sla_days, label FROM teams_urgency")
    return {r['urgency']: dict(sla_days=r['sla_days'], label=r['label']) for r in cur.fetchall()}


def process_expired_exceptions(conn, today_str):
    """Scans APPROVED exceptions where expires_at < today_str, marks them EXPIRED, and resets finding status."""
    cur = conn.cursor()
    cur.execute("""
    SELECT exception_id, finding_id, reason, requested_by, status, days, expires_at, decided_by, created_at
    FROM exceptions
    WHERE status = 'APPROVED' AND expires_at IS NOT NULL AND expires_at < ?
    """, (today_str,))
    rows = cur.fetchall()
    expired = []
    for r in rows:
        exp_id = r['exception_id']
        fid = r['finding_id']
        cur.execute("UPDATE exceptions SET status = 'EXPIRED' WHERE exception_id = ?", (exp_id,))
        cur.execute("UPDATE findings SET status = 'ASSIGNED' WHERE finding_id = ? AND status = 'EXCEPTION_APPROVED'", (fid,))
        expired.append(dict(r))
    conn.commit()
    return expired
