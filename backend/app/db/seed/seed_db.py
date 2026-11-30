"""Idempotent seed script loading data/seed/ JSON files into PostgreSQL."""
import datetime as dt
import json
import os
import secrets
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from werkzeug.security import generate_password_hash
from ...core.config import SEED_DIR, is_demo_mode
from ..models import (
    AiPrompt, ArbacRule, Asset, AssetRelationship, CategoryGuidance, FeedMetadata, IntelEpss, IntelKev,
    IntelNvd, IntelWeight, OwnershipRule, RiskSnapshot, SlaEscalationRule, SourceConfig, SourceRecord,
    TeamDescription, TeamRouting, TeamUrgency, User
)
from ..session import get_session, init_db


def _read_json(name):
    with open(os.path.join(SEED_DIR, name + '.json'), 'r', encoding='utf-8') as f:
        return json.load(f)


def seed_reference_tables(session):
    """Idempotently seeds category_guidance and ai_prompts."""
    cat_path = os.path.join(SEED_DIR, 'categories.json')
    if os.path.exists(cat_path):
        for cat, info in _read_json('categories').items():
            stmt = pg_insert(CategoryGuidance).values(
                category=cat, what=info['what'], fix=info['fix']
            ).on_conflict_do_nothing(index_elements=['category'])
            session.execute(stmt)

    prompt_path = os.path.join(SEED_DIR, 'prompts.json')
    if os.path.exists(prompt_path):
        for name, tpl in _read_json('prompts').items():
            stmt = pg_insert(AiPrompt).values(
                name=name, template=tpl
            ).on_conflict_do_nothing(index_elements=['name'])
            session.execute(stmt)

    session.commit()


def seed_from_json(session):
    """Idempotently loads default JSON files from data/seed/ into PostgreSQL."""
    if os.path.exists(os.path.join(SEED_DIR, 'assets.json')):
        for a in _read_json('assets'):
            aname = a['name'].lower()
            env = a.get('environment') or ('dev' if ('dev' in aname or 'laptop' in aname) else ('test' if ('test' in aname or 'staging' in aname) else 'prod'))
            stmt = pg_insert(Asset).values(
                asset_id=a['asset_id'],
                name=a['name'],
                asset_type=a.get('asset_type'),
                business_service=a.get('business_service'),
                business_unit=a.get('business_unit'),
                owner=a.get('owner'),
                criticality=a.get('criticality', 'medium'),
                internet_exposed=bool(a.get('internet_exposed')),
                customer_facing=bool(a.get('customer_facing')),
                crown_jewel=bool(a.get('crown_jewel')),
                sensitive_data=bool(a.get('sensitive_data')),
                regulatory_relevance=bool(a.get('regulatory_relevance')),
                environment=env,
                ip=a.get('ip'),
                aliases=json.dumps(a.get('aliases', [])),
            ).on_conflict_do_nothing(index_elements=['asset_id'])
            session.execute(stmt)

    if os.path.exists(os.path.join(SEED_DIR, 'intel.json')):
        intel_data = _read_json('intel')
        for cve_id, v in intel_data.get('nvd', {}).items():
            stmt = pg_insert(IntelNvd).values(
                cve_id=cve_id,
                title=v['title'],
                cvss_score=float(v['cvss_score']),
                cwe=v.get('cwe'),
                category=v.get('category'),
                real_cve=bool(v.get('real', True)),
            ).on_conflict_do_nothing(index_elements=['cve_id'])
            session.execute(stmt)

        kev_raw = intel_data.get('kev', {})
        kev_items = kev_raw.items() if isinstance(kev_raw, dict) else [(c, {}) for c in kev_raw]
        for cve_id, meta in kev_items:
            rw = bool((meta or {}).get('known_ransomware_campaign_use', False))
            stmt = pg_insert(IntelKev).values(
                cve_id=cve_id, known_ransomware_campaign_use=rw
            ).on_conflict_do_nothing(index_elements=['cve_id'])
            session.execute(stmt)

        for cve_id, ep in intel_data.get('epss', {}).items():
            stmt = pg_insert(IntelEpss).values(cve_id=cve_id, score=float(ep)).on_conflict_do_nothing(index_elements=['cve_id'])
            session.execute(stmt)

        for rel in intel_data.get('relationships', []):
            if len(rel) == 2:
                stmt = pg_insert(AssetRelationship).values(
                    source_asset_id=rel[0], target_asset_id=rel[1]
                ).on_conflict_do_nothing(index_elements=['source_asset_id', 'target_asset_id'])
                session.execute(stmt)

        weights = dict(intel_data.get('weights', {}))
        weights.setdefault('ransomware', 5.0)
        weights.setdefault('environment', 5.0)
        for w_name, w_val in weights.items():
            stmt = pg_insert(IntelWeight).values(
                name=w_name, weight=float(w_val)
            ).on_conflict_do_nothing(index_elements=['name'])
            session.execute(stmt)
        now_str = str(dt.datetime.now())[:19]
        for fname, cnt in [('nvd', len(intel_data.get('nvd', {}))), ('kev', len(intel_data.get('kev', {}))), ('epss', len(intel_data.get('epss', {})))]:
            session.execute(pg_insert(FeedMetadata).values(
                feed_name=fname, source='seed:intel.json', refreshed_at=now_str, records_count=cnt, status='ok'
            ).on_conflict_do_nothing(index_elements=['feed_name']))

    if os.path.exists(os.path.join(SEED_DIR, 'teams.json')):
        teams_data = _read_json('teams')
        for cat, tm in teams_data.get('routing', {}).items():
            stmt = pg_insert(TeamRouting).values(category=cat, team=tm).on_conflict_do_nothing(index_elements=['category'])
            session.execute(stmt)
        for tm, desc in teams_data.get('description', {}).items():
            stmt = pg_insert(TeamDescription).values(team=tm, description=desc).on_conflict_do_nothing(index_elements=['team'])
            session.execute(stmt)
        for urg, u_info in teams_data.get('urgency', {}).items():
            stmt = pg_insert(TeamUrgency).values(
                urgency=urg, sla_days=int(u_info['sla_days']), label=u_info['label']
            ).on_conflict_do_nothing(index_elements=['urgency'])
            session.execute(stmt)

    if os.path.exists(os.path.join(SEED_DIR, 'sources.json')):
        sources_data = _read_json('sources')
        now_str = str(dt.datetime.now())[:19]
        existing_records_cnt = session.scalar(select(func.count()).select_from(SourceRecord))
        for sid, scfg in sources_data.items():
            stmt = pg_insert(SourceConfig).values(
                source_id=sid,
                name=scfg['name'],
                type=scfg['type'],
                field_mapping=json.dumps(scfg.get('map', {})),
            ).on_conflict_do_nothing(index_elements=['source_id'])
            session.execute(stmt)

            if existing_records_cnt == 0:
                for r in scfg.get('records', []):
                    session.add(SourceRecord(
                        source_id=sid,
                        source_name=scfg['name'],
                        source_type=scfg['type'],
                        payload=json.dumps(r),
                        created_at=now_str,
                    ))

    session.commit()
    seed_reference_tables(session)


def seed_default_users(session):
    now_str = str(dt.datetime.now())[:19]
    demo = is_demo_mode()
    admin_pwd = os.environ.get('SEED_ADMIN_PASSWORD') or ('admin123' if demo else secrets.token_urlsafe(18))
    default_users = [
        ('USR-0001', 'admin', admin_pwd, 'admin', None, 'Platform Administrator', 'admin@example.com'),
        ('USR-0002', 'analyst', 'analyst123' if demo else secrets.token_urlsafe(18), 'analyst', None, 'Security Analyst', 'analyst@example.com'),
        ('USR-0003', 'manager', 'manager123' if demo else secrets.token_urlsafe(18), 'manager', None, 'Vulnerability Manager', 'manager@example.com'),
        ('USR-0004', 'owner', 'owner123' if demo else secrets.token_urlsafe(18), 'owner', 'backend-dev-team', 'Backend Team Lead', 'owner@example.com'),
        ('USR-0005', 'executive', 'executive123' if demo else secrets.token_urlsafe(18), 'executive', None, 'Chief Information Security Officer', 'ciso@example.com'),
        ('USR-0006', 'auditor', 'auditor123' if demo else secrets.token_urlsafe(18), 'auditor', None, 'External Compliance Auditor', 'auditor@example.com'),
        ('USR-0007', 'frontend-team', 'frontend-team123' if demo else secrets.token_urlsafe(18), 'owner', 'frontend-team', 'Frontend Team Lead', 'frontend-team@example.com'),
        ('USR-0008', 'infra-ops-team', 'infra-ops-team123' if demo else secrets.token_urlsafe(18), 'owner', 'infra-ops-team', 'Infra Ops Team Lead', 'infra-ops-team@example.com'),
        ('USR-0009', 'cloud-ops-team', 'cloud-ops-team123' if demo else secrets.token_urlsafe(18), 'owner', 'cloud-ops-team', 'Cloud Ops Team Lead', 'cloud-ops-team@example.com'),
        ('USR-0010', 'platform-team', 'platform-team123' if demo else secrets.token_urlsafe(18), 'owner', 'platform-team', 'Platform Team Lead', 'platform-team@example.com'),
        ('USR-0011', 'dba-team', 'dba-team123' if demo else secrets.token_urlsafe(18), 'owner', 'dba-team', 'DBA Team Lead', 'dba-team@example.com'),
        ('USR-0012', 'iam-ops-team', 'iam-ops-team123' if demo else secrets.token_urlsafe(18), 'owner', 'iam-ops-team', 'IAM Ops Team Lead', 'iam-ops-team@example.com'),
        ('USR-0013', 'security-triage-team', 'security-triage-team123' if demo else secrets.token_urlsafe(18), 'owner', 'security-triage-team', 'Security Triage Lead', 'security-triage-team@example.com'),
    ]
    for uid, u, p, r, tm, name, email in default_users:
        stmt = pg_insert(User).values(
            user_id=uid,
            username=u,
            password_hash=generate_password_hash(p),
            role=r,
            team=tm,
            full_name=name,
            email=email,
            created_at=now_str,
        ).on_conflict_do_nothing(index_elements=['username'])
        session.execute(stmt)
    session.commit()


DEFAULT_ARBAC_RULES = [
    {'rule_id': 'ARBAC-UA-01', 'rule_type': 'user_role', 'admin_role': None, 'precondition': None, 'target_role': 'public_ingress', 'asset_id': 'AST-0002', 'required_finding_category': None, 'confidence': 1.0},
    {'rule_id': 'ARBAC-CR-01', 'rule_type': 'can_assign', 'admin_role': 'public_ingress', 'precondition': 'TRUE', 'target_role': 'app_service_role', 'asset_id': 'AST-0001', 'required_finding_category': 'rce', 'confidence': 0.95},
    {'rule_id': 'ARBAC-CR-02', 'rule_type': 'can_assign', 'admin_role': 'public_ingress', 'precondition': 'TRUE', 'target_role': 'ci_deployer', 'asset_id': None, 'required_finding_category': 'secret_exposure', 'confidence': 0.95},
    {'rule_id': 'ARBAC-CR-03', 'rule_type': 'can_assign', 'admin_role': 'app_service_role', 'precondition': 'app_service_role', 'target_role': 'vault_reader', 'asset_id': None, 'required_finding_category': 'auth_bypass', 'confidence': 0.9},
    {'rule_id': 'ARBAC-CR-04', 'rule_type': 'can_assign', 'admin_role': 'ci_deployer', 'precondition': 'ci_deployer', 'target_role': 'db_admin', 'asset_id': 'AST-0004', 'required_finding_category': None, 'confidence': 0.9},
    {'rule_id': 'ARBAC-CR-05', 'rule_type': 'can_assign', 'admin_role': 'vault_reader', 'precondition': 'vault_reader', 'target_role': 'db_admin', 'asset_id': 'AST-0004', 'required_finding_category': None, 'confidence': 0.9},
    {'rule_id': 'ARBAC-PA-01', 'rule_type': 'permission_assignment', 'admin_role': None, 'precondition': None, 'target_role': 'app_service_role', 'asset_id': 'AST-0001', 'required_finding_category': None, 'confidence': 0.95},
    {'rule_id': 'ARBAC-PA-02', 'rule_type': 'permission_assignment', 'admin_role': None, 'precondition': None, 'target_role': 'db_admin', 'asset_id': 'AST-0004', 'required_finding_category': None, 'confidence': 1.0},
]


def seed_arbac_rules(session):
    for r in DEFAULT_ARBAC_RULES:
        stmt = pg_insert(ArbacRule).values(**r).on_conflict_do_nothing(index_elements=['rule_id'])
        session.execute(stmt)
    session.commit()


DEFAULT_OWNERSHIP_RULES = [
    {'rule_id': 'OWN-001', 'priority': 10, 'business_unit': 'Core Banking', 'category': 'database', 'team': 'dba-team', 'individual': 'alice.db@ivmrp.local'},
    {'rule_id': 'OWN-002', 'priority': 20, 'asset_tag': 'k8s-cluster-a', 'team': 'platform-team', 'individual': 'bob.k8s@ivmrp.local'},
    {'rule_id': 'OWN-003', 'priority': 30, 'category': 'secret_exposure', 'team': 'security-triage-team', 'individual': 'sec.triage@ivmrp.local'},
    {'rule_id': 'OWN-004', 'priority': 40, 'environment': 'prod', 'category': 'java-library', 'team': 'backend-dev-team', 'individual': 'dev.lead@ivmrp.local'},
]

DEFAULT_SLA_ESCALATION_RULES = [
    {'level': 'due_date_passed', 'delay_days': 0, 'target_role': 'team-lead'},
    {'level': 'vulnerability_manager', 'delay_days': 3, 'target_role': 'vulnerability-manager'},
    {'level': 'ciso', 'delay_days': 7, 'target_role': 'ciso'},
]


def seed_workflow_rules(session):
    now_str = str(dt.datetime.now())[:19]
    for r in DEFAULT_OWNERSHIP_RULES:
        stmt = pg_insert(OwnershipRule).values(
            rule_id=r['rule_id'],
            priority=r['priority'],
            asset_tag=r.get('asset_tag'),
            business_unit=r.get('business_unit'),
            asset_type=r.get('asset_type'),
            category=r.get('category'),
            environment=r.get('environment'),
            team=r['team'],
            individual=r.get('individual'),
            enabled=True,
            created_at=now_str,
        ).on_conflict_do_nothing(index_elements=['rule_id'])
        session.execute(stmt)
    for e in DEFAULT_SLA_ESCALATION_RULES:
        stmt = pg_insert(SlaEscalationRule).values(**e).on_conflict_do_nothing(index_elements=['level'])
        session.execute(stmt)
    session.commit()


def seed_synthetic_risk_history(session):
    """Seeds 4 weeks of labeled synthetic demo history if risk_snapshots is empty (Phase 8.8)."""
    cnt = session.scalar(select(func.count()).select_from(RiskSnapshot))
    if cnt and cnt > 0:
        return
    today = dt.date.today()
    now_str = str(dt.datetime.now())[:19]
    points = [
        (21, 1420.0, 540.0, {'EMERGENCY': 5, 'HIGH': 7, 'MEDIUM': 5, 'LOW': 3}, 6),
        (14, 1340.0, 490.0, {'EMERGENCY': 4, 'HIGH': 7, 'MEDIUM': 5, 'LOW': 3}, 5),
        (7, 1260.0, 450.0, {'EMERGENCY': 4, 'HIGH': 6, 'MEDIUM': 5, 'LOW': 3}, 4),
        (1, 1180.0, 410.0, {'EMERGENCY': 3, 'HIGH': 6, 'MEDIUM': 5, 'LOW': 3}, 3),
    ]
    for days_ago, tot, exp, urg, ap_cnt in points:
        session.add(RiskSnapshot(
            snapshot_date=str(today - dt.timedelta(days=days_ago)),
            total_risk=tot,
            exposed_risk=exp,
            per_bu_json=json.dumps({'Core Banking': round(tot * 0.45, 1), 'Payments': round(tot * 0.35, 1), 'Corporate': round(tot * 0.2, 1)}),
            per_service_json=json.dumps({'Payment Gateway': round(tot * 0.4, 1), 'Core Ledger': round(tot * 0.35, 1), 'Web Portal': round(tot * 0.25, 1)}),
            urgency_mix_json=json.dumps(urg),
            attack_paths_count=ap_cnt,
            is_synthetic=True,
            created_at=now_str,
        ))
    session.commit()


def seed_all(session):
    seed_from_json(session)
    seed_default_users(session)
    seed_arbac_rules(session)
    seed_workflow_rules(session)
    seed_synthetic_risk_history(session)


if __name__ == '__main__':
    init_db(seed_if_empty=True)
    s = get_session()
    try:
        seed_all(s)
    finally:
        s.close()
    print('Database seeded idempotently.')
