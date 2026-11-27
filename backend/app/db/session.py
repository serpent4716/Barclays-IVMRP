"""SQLite database session, schema initialization, and seeding."""
import datetime as dt
import json
import os
import sqlite3
from werkzeug.security import generate_password_hash
from ..core.config import SEED_DIR, get_db_path


def get_connection(db_path=None):
    path = get_db_path(db_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path=None, seed_if_empty=True):
    """Initializes tables and seeds from data/seed/ JSON files if database is empty."""
    conn = get_connection(db_path)
    cur = conn.cursor()

    cur.executescript("""
    CREATE TABLE IF NOT EXISTS assets (
        asset_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        asset_type TEXT,
        business_service TEXT,
        business_unit TEXT,
        owner TEXT,
        criticality TEXT,
        internet_exposed INTEGER DEFAULT 0,
        customer_facing INTEGER DEFAULT 0,
        crown_jewel INTEGER DEFAULT 0,
        sensitive_data INTEGER DEFAULT 0,
        regulatory_relevance INTEGER DEFAULT 0,
        ip TEXT,
        aliases TEXT
    );

    CREATE TABLE IF NOT EXISTS asset_relationships (
        source_asset_id TEXT,
        target_asset_id TEXT,
        PRIMARY KEY (source_asset_id, target_asset_id)
    );

    CREATE TABLE IF NOT EXISTS intel_nvd (
        cve_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        cvss_score REAL NOT NULL,
        cwe TEXT,
        category TEXT,
        real_cve INTEGER DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS intel_kev (
        cve_id TEXT PRIMARY KEY
    );

    CREATE TABLE IF NOT EXISTS intel_epss (
        cve_id TEXT PRIMARY KEY,
        score REAL NOT NULL
    );

    CREATE TABLE IF NOT EXISTS intel_weights (
        name TEXT PRIMARY KEY,
        weight REAL NOT NULL
    );

    CREATE TABLE IF NOT EXISTS teams_routing (
        category TEXT PRIMARY KEY,
        team TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS teams_description (
        team TEXT PRIMARY KEY,
        description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS teams_urgency (
        urgency TEXT PRIMARY KEY,
        sla_days INTEGER NOT NULL,
        label TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS category_guidance (
        category TEXT PRIMARY KEY,
        what TEXT NOT NULL,
        fix TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ai_prompts (
        name TEXT PRIMARY KEY,
        template TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sources_config (
        source_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        field_mapping TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS source_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_id TEXT NOT NULL,
        source_name TEXT NOT NULL,
        source_type TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS findings (
        finding_id TEXT PRIMARY KEY,
        cve_id TEXT NOT NULL,
        asset_id TEXT NOT NULL,
        asset_name TEXT NOT NULL,
        business_unit TEXT NOT NULL,
        title TEXT NOT NULL,
        cvss_score REAL NOT NULL,
        cwe TEXT,
        category TEXT,
        real_cve INTEGER DEFAULT 1,
        risk_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        urgency TEXT NOT NULL,
        urgency_label TEXT NOT NULL,
        fix_team TEXT NOT NULL,
        business_owner TEXT NOT NULL,
        fix_reason TEXT,
        first_seen TEXT NOT NULL,
        status TEXT NOT NULL,
        kev INTEGER DEFAULT 0,
        epss REAL DEFAULT 0,
        sources_json TEXT NOT NULL,
        risk_factors_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(asset_id)
    );

    CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL,
        cve_id TEXT NOT NULL,
        title TEXT NOT NULL,
        asset_name TEXT NOT NULL,
        fix_team TEXT NOT NULL,
        business_owner TEXT NOT NULL,
        urgency TEXT NOT NULL,
        status TEXT NOT NULL,
        due_date TEXT NOT NULL,
        closed_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (finding_id) REFERENCES findings(finding_id)
    );

    CREATE TABLE IF NOT EXISTS exceptions (
        exception_id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL,
        reason TEXT,
        requested_by TEXT,
        status TEXT NOT NULL,
        days INTEGER NOT NULL,
        expires_at TEXT,
        decided_by TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (finding_id) REFERENCES findings(finding_id)
    );

    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        user TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS pipeline_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        sources_count INTEGER NOT NULL,
        raw_records INTEGER NOT NULL,
        canonical_findings INTEGER NOT NULL,
        duplicates_merged INTEGER NOT NULL,
        errors_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        team TEXT,
        full_name TEXT,
        email TEXT,
        created_at TEXT NOT NULL
    );
    """)
    conn.commit()

    if seed_if_empty:
        cur.execute("SELECT COUNT(*) FROM assets")
        if cur.fetchone()[0] == 0:
            seed_from_json(conn)
        else:
            seed_reference_tables(conn)
        cur.execute("SELECT COUNT(*) FROM users")
        if cur.fetchone()[0] == 0:
            seed_default_users(conn)

    conn.close()


def _read_json(name):
    with open(os.path.join(SEED_DIR, name + '.json'), 'r', encoding='utf-8') as f:
        return json.load(f)


def seed_reference_tables(conn):
    """Ensures category_guidance and ai_prompts tables are populated even on existing DBs."""
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM category_guidance")
    if cur.fetchone()[0] == 0 and os.path.exists(os.path.join(SEED_DIR, 'categories.json')):
        for cat, info in _read_json('categories').items():
            cur.execute(
                "INSERT OR REPLACE INTO category_guidance (category, what, fix) VALUES (?, ?, ?)",
                (cat, info['what'], info['fix'])
            )

    cur.execute("SELECT COUNT(*) FROM ai_prompts")
    if cur.fetchone()[0] == 0 and os.path.exists(os.path.join(SEED_DIR, 'prompts.json')):
        for name, tpl in _read_json('prompts').items():
            cur.execute(
                "INSERT OR REPLACE INTO ai_prompts (name, template) VALUES (?, ?)",
                (name, tpl)
            )
    conn.commit()


def seed_from_json(conn):
    """Loads default JSON files from data/seed directory into SQLite."""
    cur = conn.cursor()
    L = _read_json

    if os.path.exists(os.path.join(SEED_DIR, 'assets.json')):
        for a in L('assets'):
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

    if os.path.exists(os.path.join(SEED_DIR, 'intel.json')):
        intel_data = L('intel')
        for cve_id, v in intel_data.get('nvd', {}).items():
            cur.execute("""
            INSERT OR REPLACE INTO intel_nvd (cve_id, title, cvss_score, cwe, category, real_cve)
            VALUES (?, ?, ?, ?, ?, ?)
            """, (cve_id, v['title'], float(v['cvss_score']), v.get('cwe'), v.get('category'), int(v.get('real', True))))

        for cve_id in intel_data.get('kev', []):
            cur.execute("INSERT OR REPLACE INTO intel_kev (cve_id) VALUES (?)", (cve_id,))

        for cve_id, ep in intel_data.get('epss', {}).items():
            cur.execute("INSERT OR REPLACE INTO intel_epss (cve_id, score) VALUES (?, ?)", (cve_id, float(ep)))

        for rel in intel_data.get('relationships', []):
            if len(rel) == 2:
                cur.execute("INSERT OR REPLACE INTO asset_relationships (source_asset_id, target_asset_id) VALUES (?, ?)", (rel[0], rel[1]))

        for w_name, w_val in intel_data.get('weights', {}).items():
            cur.execute("INSERT OR REPLACE INTO intel_weights (name, weight) VALUES (?, ?)", (w_name, float(w_val)))

    if os.path.exists(os.path.join(SEED_DIR, 'teams.json')):
        teams_data = L('teams')
        for cat, tm in teams_data.get('routing', {}).items():
            cur.execute("INSERT OR REPLACE INTO teams_routing (category, team) VALUES (?, ?)", (cat, tm))
        for tm, desc in teams_data.get('description', {}).items():
            cur.execute("INSERT OR REPLACE INTO teams_description (team, description) VALUES (?, ?)", (tm, desc))
        for urg, u_info in teams_data.get('urgency', {}).items():
            cur.execute("INSERT OR REPLACE INTO teams_urgency (urgency, sla_days, label) VALUES (?, ?, ?)",
                        (urg, int(u_info['sla_days']), u_info['label']))

    if os.path.exists(os.path.join(SEED_DIR, 'sources.json')):
        sources_data = L('sources')
        now_str = str(dt.datetime.now())[:19]
        for sid, scfg in sources_data.items():
            cur.execute("INSERT OR REPLACE INTO sources_config (source_id, name, type, field_mapping) VALUES (?, ?, ?, ?)",
                        (sid, scfg['name'], scfg['type'], json.dumps(scfg.get('map', {}))))
            for r in scfg.get('records', []):
                cur.execute("""
                INSERT INTO source_records (source_id, source_name, source_type, payload, created_at)
                VALUES (?, ?, ?, ?, ?)
                """, (sid, scfg['name'], scfg['type'], json.dumps(r), now_str))

    conn.commit()
    seed_reference_tables(conn)


def seed_default_users(conn):
    cur = conn.cursor()
    now_str = str(dt.datetime.now())[:19]
    default_users = [
        ('USR-0001', 'admin', 'admin123', 'admin', None, 'Platform Administrator', 'admin@example.com'),
        ('USR-0002', 'analyst', 'analyst123', 'analyst', None, 'Security Analyst', 'analyst@example.com'),
        ('USR-0003', 'manager', 'manager123', 'manager', None, 'Vulnerability Manager', 'manager@example.com'),
        ('USR-0004', 'owner', 'owner123', 'owner', 'backend-dev-team', 'Backend Team Lead', 'owner@example.com'),
        ('USR-0005', 'executive', 'executive123', 'executive', None, 'Chief Information Security Officer', 'ciso@example.com'),
        ('USR-0006', 'auditor', 'auditor123', 'auditor', None, 'External Compliance Auditor', 'auditor@example.com')
    ]
    for uid, u, p, r, tm, name, email in default_users:
        phash = generate_password_hash(p)
        cur.execute("""
        INSERT OR REPLACE INTO users (user_id, username, password_hash, role, team, full_name, email, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (uid, u, phash, r, tm, name, email, now_str))
    conn.commit()
