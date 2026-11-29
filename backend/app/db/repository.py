"""Database CRUD repository functions backed by SQLAlchemy + PostgreSQL."""
import datetime as dt
import hashlib
import json
import secrets
from sqlalchemy import cast, func, Integer, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from werkzeug.security import generate_password_hash
from ..ai.redaction import redact_secrets
from ..core.crypto import decrypt_secret, encrypt_secret
from .models import (
    AiPrompt, ApiKey, ArbacRule, Asset, AssetRelationship, AttackPathSnapshot, AuditLog,
    CategoryGuidance, ConnectorConfig, ExternalTicket, FeedMetadata, Finding, FindingTimeline,
    ImportErrorRow, ImportJob, IngestIdempotency, IntelEpss, IntelKev, IntelNvd,
    IntelWeight, LoginAttempt, NotificationLog, OwnershipRule, PipelineRun,
    ReassignmentHistory, RevokedToken, RiskException, RiskSnapshot, SlaBreachEvent,
    SlaEscalationRule, SourceConfig, SourceRecord, Task, TaskNote, TeamDescription,
    TeamRouting, TeamUrgency, User
)


def get_assets(session):
    rows = session.scalars(select(Asset)).all()
    res = {}
    for r in rows:
        res[r.asset_id] = {
            'asset_id': r.asset_id,
            'name': r.name,
            'asset_type': r.asset_type,
            'business_service': r.business_service,
            'business_unit': r.business_unit,
            'owner': r.owner,
            'criticality': r.criticality,
            'internet_exposed': bool(r.internet_exposed),
            'customer_facing': bool(r.customer_facing),
            'crown_jewel': bool(r.crown_jewel),
            'sensitive_data': bool(r.sensitive_data),
            'regulatory_relevance': bool(r.regulatory_relevance),
            'environment': getattr(r, 'environment', 'prod') or 'prod',
            'ip': r.ip,
            'aliases': json.loads(r.aliases) if r.aliases else [],
        }
    return res


def insert_asset(session, a):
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
        environment=a.get('environment', 'prod'),
        ip=a.get('ip'),
        aliases=json.dumps(a.get('aliases', [])),
    ).on_conflict_do_update(
        index_elements=['asset_id'],
        set_=dict(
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
            environment=a.get('environment', 'prod'),
            ip=a.get('ip'),
            aliases=json.dumps(a.get('aliases', [])),
        )
    )
    session.execute(stmt)
    session.commit()


def get_intel(session):
    nvd = {
        r.cve_id: dict(
            title=r.title,
            cvss_score=r.cvss_score,
            cwe=r.cwe,
            category=r.category,
            real=bool(r.real_cve),
        )
        for r in session.scalars(select(IntelNvd)).all()
    }
    kev_rows = session.scalars(select(IntelKev)).all()
    kev = [r.cve_id for r in kev_rows]
    kev_ransomware = {r.cve_id for r in kev_rows if getattr(r, 'known_ransomware_campaign_use', False)}
    epss = {r.cve_id: r.score for r in session.scalars(select(IntelEpss)).all()}
    weights = {r.name: r.weight for r in session.scalars(select(IntelWeight)).all()}
    rel_rows = session.scalars(select(AssetRelationship)).all()
    rel = [[r.source_asset_id, r.target_asset_id] for r in rel_rows]
    rel_detailed = [
        {
            'source_asset_id': r.source_asset_id,
            'target_asset_id': r.target_asset_id,
            'edge_type': getattr(r, 'edge_type', 'network_reachable') or 'network_reachable',
            'direction': getattr(r, 'direction', 'directed') or 'directed',
            'protocol': getattr(r, 'protocol', None),
            'port': getattr(r, 'port', None),
            'source': getattr(r, 'source', 'manual') or 'manual',
            'confidence': float(getattr(r, 'confidence', 1.0) or 1.0),
            'created_at': getattr(r, 'created_at', None),
        }
        for r in rel_rows
    ]
    arbac_rules = get_arbac_rules(session)
    return dict(
        nvd=nvd, kev=kev, kev_ransomware=kev_ransomware, epss=epss, weights=weights,
        relationships=rel, relationships_detailed=rel_detailed,
        arbac_rules=arbac_rules,
    )


def get_teams(session):
    routing = {r.category: r.team for r in session.scalars(select(TeamRouting)).all()}
    description = {r.team: r.description for r in session.scalars(select(TeamDescription)).all()}
    urgency = {
        r.urgency: dict(sla_days=r.sla_days, label=r.label)
        for r in session.scalars(select(TeamUrgency)).all()
    }
    return dict(routing=routing, description=description, urgency=urgency)


def get_categories(session):
    return {r.category: (r.what, r.fix) for r in session.scalars(select(CategoryGuidance)).all()}


def get_prompts(session):
    return {r.name: r.template for r in session.scalars(select(AiPrompt)).all()}


def get_sources(session):
    sources = {}
    for r in session.scalars(select(SourceConfig)).all():
        sources[r.source_id] = dict(
            name=r.name,
            type=r.type,
            map=json.loads(r.field_mapping),
            records=[],
        )
    for rec in session.scalars(select(SourceRecord).order_by(SourceRecord.id.asc())).all():
        if rec.source_id in sources:
            sources[rec.source_id]['records'].append(json.loads(rec.payload))
    return sources


def ensure_source_config(session, source_id, source_name, source_type, field_mapping=None):
    mapping = field_mapping or {'cve_id': 'cve_id', 'host': 'host', 'first_seen': 'first_seen'}
    stmt = pg_insert(SourceConfig).values(
        source_id=source_id,
        name=source_name,
        type=source_type,
        field_mapping=json.dumps(mapping),
    ).on_conflict_do_nothing(index_elements=['source_id'])
    session.execute(stmt)
    session.commit()


def add_source_record(session, source_id, source_name, source_type, payload):
    now_str = str(dt.datetime.now())[:19]
    session.add(SourceRecord(
        source_id=source_id,
        source_name=source_name,
        source_type=source_type,
        payload=json.dumps(payload),
        created_at=now_str,
    ))
    session.commit()


def get_findings(session):
    res = {}
    for r in session.scalars(select(Finding)).all():
        res[r.finding_id] = {
            'finding_id': r.finding_id,
            'cve_id': r.cve_id,
            'asset_id': r.asset_id,
            'asset_name': r.asset_name,
            'business_unit': r.business_unit,
            'title': r.title,
            'cvss_score': r.cvss_score,
            'cwe': r.cwe,
            'category': r.category,
            'real_cve': bool(r.real_cve),
            'risk_score': r.risk_score,
            'risk_level': r.risk_level,
            'urgency': r.urgency,
            'urgency_label': r.urgency_label,
            'fix_team': r.fix_team,
            'business_owner': r.business_owner,
            'fix_reason': r.fix_reason,
            'first_seen': r.first_seen,
            'status': r.status,
            'kev': bool(r.kev),
            'epss': r.epss,
            'sources_json': r.sources_json,
            'risk_factors_json': r.risk_factors_json,
            'sources': json.loads(r.sources_json),
            'risk_factors': json.loads(r.risk_factors_json),
            'finding_type': getattr(r, 'finding_type', None) or 'vulnerability',
            'secret_fingerprint': getattr(r, 'secret_fingerprint', None),
            'secret_metadata': json.loads(r.secret_metadata_json) if getattr(r, 'secret_metadata_json', None) else None,
            'assigned_user': getattr(r, 'assigned_user', None),
            'matched_rule_id': getattr(r, 'matched_rule_id', None),
            'unowned': bool(getattr(r, 'unowned', False)),
            'created_at': r.created_at,
            'updated_at': r.updated_at,
        }
    return res


def get_tasks(session):
    res = {}
    for r in session.scalars(select(Task)).all():
        res[r.task_id] = {
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'cve_id': r.cve_id,
            'title': r.title,
            'asset_name': r.asset_name,
            'fix_team': r.fix_team,
            'business_owner': r.business_owner,
            'urgency': r.urgency,
            'status': r.status,
            'due_date': r.due_date,
            'closed_at': r.closed_at,
            'sla_paused_at': getattr(r, 'sla_paused_at', None),
            'sla_paused_days': int(getattr(r, 'sla_paused_days', 0) or 0),
            'sla_category': getattr(r, 'sla_category', None),
            'ticket_key': getattr(r, 'ticket_key', None),
            'created_at': r.created_at,
            'updated_at': r.updated_at,
        }
    return res


def get_exceptions(session):
    res = {}
    for r in session.scalars(select(RiskException)).all():
        res[r.exception_id] = {
            'exception_id': r.exception_id,
            'finding_id': r.finding_id,
            'reason': r.reason,
            'requested_by': r.requested_by,
            'status': r.status,
            'days': r.days,
            'expires_at': r.expires_at,
            'decided_by': r.decided_by,
            'exception_type': getattr(r, 'exception_type', 'temporary') or 'temporary',
            'justification': getattr(r, 'justification', None),
            'compensating_controls': getattr(r, 'compensating_controls', None),
            'residual_risk': getattr(r, 'residual_risk', None),
            'required_approvers': json.loads(r.required_approvers_json) if getattr(r, 'required_approvers_json', None) else [],
            'approvals': json.loads(r.approvals_json) if getattr(r, 'approvals_json', None) else [],
            'reviewer_comment': getattr(r, 'reviewer_comment', None),
            'reminder_stage': int(getattr(r, 'reminder_stage', 0) or 0),
            'created_at': r.created_at,
        }
    return res


def get_audit_log(session, actor=None, action=None, object_id=None, start_date=None, end_date=None):
    stmt = select(AuditLog).order_by(AuditLog.id.desc())
    if actor:
        stmt = stmt.where(AuditLog.user == actor)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if object_id:
        stmt = stmt.where(AuditLog.object_id == object_id)
    if start_date:
        stmt = stmt.where(AuditLog.ts >= start_date)
    if end_date:
        stmt = stmt.where(AuditLog.ts <= end_date + ' 23:59:59')
    rows = session.scalars(stmt).all()
    return [
        dict(
            id=r.id, ts=r.ts, user=r.user, action=r.action, detail=r.detail,
            object_type=r.object_type, object_id=r.object_id,
            prev_hash=r.prev_hash, row_hash=r.row_hash,
        )
        for r in rows
    ]


def get_ownership_rules(session):
    rows = session.scalars(select(OwnershipRule).order_by(OwnershipRule.priority.asc(), OwnershipRule.rule_id.asc())).all()
    return [
        {
            'rule_id': r.rule_id,
            'priority': r.priority,
            'asset_tag': r.asset_tag,
            'business_unit': r.business_unit,
            'asset_type': r.asset_type,
            'category': r.category,
            'environment': r.environment,
            'team': r.team,
            'individual': r.individual,
            'enabled': bool(r.enabled),
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_ownership_rule(session, rule):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(OwnershipRule).values(
        rule_id=rule['rule_id'],
        priority=int(rule.get('priority', 100)),
        asset_tag=rule.get('asset_tag'),
        business_unit=rule.get('business_unit'),
        asset_type=rule.get('asset_type'),
        category=rule.get('category'),
        environment=rule.get('environment'),
        team=rule['team'],
        individual=rule.get('individual'),
        enabled=bool(rule.get('enabled', True)),
        created_at=rule.get('created_at') or now_str,
    ).on_conflict_do_update(
        index_elements=['rule_id'],
        set_=dict(
            priority=int(rule.get('priority', 100)),
            asset_tag=rule.get('asset_tag'),
            business_unit=rule.get('business_unit'),
            asset_type=rule.get('asset_type'),
            category=rule.get('category'),
            environment=rule.get('environment'),
            team=rule['team'],
            individual=rule.get('individual'),
            enabled=bool(rule.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()


def delete_ownership_rule(session, rule_id):
    row = session.get(OwnershipRule, rule_id)
    if not row:
        return False
    session.delete(row)
    session.commit()
    return True


def get_reassignment_history(session, task_id=None):
    stmt = select(ReassignmentHistory).order_by(ReassignmentHistory.id.desc())
    if task_id:
        stmt = stmt.where(ReassignmentHistory.task_id == task_id)
    rows = session.scalars(stmt).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'old_team': r.old_team,
            'new_team': r.new_team,
            'old_owner': r.old_owner,
            'new_owner': r.new_owner,
            'reason': r.reason,
            'actor': r.actor,
            'ts': r.ts,
        }
        for r in rows
    ]


def add_task_note(session, task_id, finding_id, author, note, old_status=None, new_status=None, evidence_link=None, attachment_ref=None):
    now_str = str(dt.datetime.now())[:19]
    row = TaskNote(
        task_id=task_id,
        finding_id=finding_id,
        author=author or 'system',
        old_status=old_status,
        new_status=new_status,
        note=note,
        evidence_link=evidence_link,
        attachment_ref=attachment_ref,
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return {
        'id': row.id,
        'task_id': row.task_id,
        'finding_id': row.finding_id,
        'author': row.author,
        'old_status': row.old_status,
        'new_status': row.new_status,
        'note': row.note,
        'evidence_link': row.evidence_link,
        'attachment_ref': row.attachment_ref,
        'created_at': row.created_at,
    }


def get_task_notes(session, task_id):
    rows = session.scalars(select(TaskNote).where(TaskNote.task_id == task_id).order_by(TaskNote.id.asc())).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'author': r.author,
            'old_status': r.old_status,
            'new_status': r.new_status,
            'note': r.note,
            'evidence_link': r.evidence_link,
            'attachment_ref': r.attachment_ref,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def pause_sla_for_finding(session, finding_id, paused_at):
    t = session.scalar(select(Task).where(Task.finding_id == finding_id))
    if t and not t.sla_paused_at:
        t.sla_paused_at = paused_at
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def resume_paused_sla_task(session, task_id, paused_days, resumed_at):
    t = session.get(Task, task_id)
    if t and t.sla_paused_at:
        new_due = dt.date.fromisoformat(t.due_date) + dt.timedelta(days=max(0, int(paused_days)))
        t.due_date = str(new_due)
        t.sla_paused_days = int(t.sla_paused_days or 0) + max(0, int(paused_days))
        t.sla_paused_at = None
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def get_sla_escalation_rules(session):
    rows = session.scalars(select(SlaEscalationRule).order_by(SlaEscalationRule.delay_days.asc())).all()
    if not rows:
        return [
            {'level': 'due_date_passed', 'delay_days': 0, 'target_role': 'team-lead'},
            {'level': 'vulnerability_manager', 'delay_days': 3, 'target_role': 'vulnerability-manager'},
            {'level': 'ciso', 'delay_days': 7, 'target_role': 'ciso'},
        ]
    return [{'level': r.level, 'delay_days': r.delay_days, 'target_role': r.target_role} for r in rows]


def upsert_sla_escalation_rule(session, level, delay_days, target_role):
    stmt = pg_insert(SlaEscalationRule).values(
        level=level, delay_days=int(delay_days), target_role=target_role
    ).on_conflict_do_update(
        index_elements=['level'],
        set_=dict(delay_days=int(delay_days), target_role=target_role),
    )
    session.execute(stmt)
    session.commit()


def record_sla_breach_event(session, task_id, finding_id, fix_team, urgency, escalation_level, escalated_to, days_overdue):
    now_str = str(dt.datetime.now())[:19]
    session.add(SlaBreachEvent(
        task_id=task_id,
        finding_id=finding_id,
        fix_team=fix_team,
        urgency=urgency,
        escalation_level=escalation_level,
        escalated_to=escalated_to,
        days_overdue=int(days_overdue),
        created_at=now_str,
    ))
    session.commit()


def get_sla_breach_events(session, limit=100):
    rows = session.scalars(select(SlaBreachEvent).order_by(SlaBreachEvent.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'fix_team': r.fix_team,
            'urgency': r.urgency,
            'escalation_level': r.escalation_level,
            'escalated_to': r.escalated_to,
            'days_overdue': r.days_overdue,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def update_exception_reminder_stage(session, exception_id, stage):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.reminder_stage = int(stage)
        session.commit()


def update_exception_approvals(session, exception_id, approvals, reviewer_comment=None):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.approvals_json = json.dumps(approvals)
        if reviewer_comment is not None:
            exc.reviewer_comment = reviewer_comment
        session.commit()


def record_finding_timeline(session, finding_id, event_type, actor, reason=None, diff=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(FindingTimeline(
        finding_id=finding_id,
        event_type=event_type,
        actor=actor or 'system',
        reason=reason,
        diff_json=json.dumps(diff) if diff is not None else None,
        ts=now_str,
    ))
    session.commit()


def get_finding_timeline(session, finding_id):
    rows = session.scalars(
        select(FindingTimeline).where(FindingTimeline.finding_id == finding_id).order_by(FindingTimeline.id.asc())
    ).all()
    return [
        {
            'id': r.id,
            'finding_id': r.finding_id,
            'event_type': r.event_type,
            'actor': r.actor,
            'reason': r.reason,
            'diff': json.loads(r.diff_json) if r.diff_json else None,
            'ts': r.ts,
        }
        for r in rows
    ]


def create_api_key(session, name, scopes, created_by):
    now_str = str(dt.datetime.now())[:19]
    raw_key = 'ivmrp_' + secrets.token_urlsafe(24)
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    key_id = 'KEY-' + secrets.token_hex(4).upper()
    prefix = raw_key[:12]
    session.add(ApiKey(
        key_id=key_id,
        name=name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes_json=json.dumps(scopes or ['ingest:write']),
        created_by=created_by or 'system',
        created_at=now_str,
    ))
    session.commit()
    return {
        'key_id': key_id,
        'name': name,
        'key_prefix': prefix,
        'api_key': raw_key,
        'scopes': scopes or ['ingest:write'],
        'created_by': created_by or 'system',
        'created_at': now_str,
    }


def list_api_keys(session):
    rows = session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return [
        {
            'key_id': r.key_id,
            'name': r.name,
            'key_prefix': r.key_prefix,
            'scopes': json.loads(r.scopes_json),
            'created_by': r.created_by,
            'created_at': r.created_at,
            'last_used_at': r.last_used_at,
            'revoked_at': r.revoked_at,
        }
        for r in rows
    ]


def verify_api_key(session, raw_key, required_scope='ingest:write'):
    if not raw_key:
        return None
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
    if not row or row.revoked_at:
        return None
    scopes = json.loads(row.scopes_json)
    if required_scope and required_scope not in scopes and '*' not in scopes:
        return None
    row.last_used_at = str(dt.datetime.now())[:19]
    session.commit()
    return {'key_id': row.key_id, 'name': row.name, 'scopes': scopes, 'created_by': row.created_by}


def rotate_api_key(session, key_id, actor):
    old = session.get(ApiKey, key_id)
    if not old:
        return None
    old.revoked_at = str(dt.datetime.now())[:19]
    scopes = json.loads(old.scopes_json)
    session.commit()
    return create_api_key(session, old.name, scopes, actor or old.created_by)


def revoke_api_key(session, key_id):
    row = session.get(ApiKey, key_id)
    if not row:
        return False
    row.revoked_at = str(dt.datetime.now())[:19]
    session.commit()
    return True


def get_idempotent_ingest(session, idempotency_key):
    row = session.get(IngestIdempotency, idempotency_key)
    if not row:
        return None
    return json.loads(row.response_json)


def save_idempotent_ingest(session, idempotency_key, source_slug, job_id, response_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(IngestIdempotency).values(
        idempotency_key=idempotency_key,
        source_slug=source_slug,
        job_id=job_id,
        response_json=json.dumps(response_dict),
        created_at=now_str,
    ).on_conflict_do_nothing(index_elements=['idempotency_key'])
    session.execute(stmt)
    session.commit()


def _connector_public_dict(r):
    return {
        'connector_id': r.connector_id,
        'connector_type': r.connector_type,
        'name': r.name,
        'url': r.url,
        'auth_type': r.auth_type,
        'schedule': r.schedule,
        'mapping': json.loads(r.mapping_json) if r.mapping_json else {},
        'has_secret': bool(r.encrypted_secret),
        'secret_masked': '****' if r.encrypted_secret else None,
        'extra_config': json.loads(r.extra_config_json) if r.extra_config_json else {},
        'enabled': bool(r.enabled),
        'last_run_at': r.last_run_at,
        'last_status': r.last_status,
        'last_error': r.last_error,
        'created_at': r.created_at,
    }


def list_connectors(session):
    rows = session.scalars(select(ConnectorConfig).order_by(ConnectorConfig.created_at.desc())).all()
    return [_connector_public_dict(r) for r in rows]


def get_connector(session, connector_id, include_secret=False):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return None
    d = _connector_public_dict(r)
    if include_secret:
        d['secret'] = decrypt_secret(r.encrypted_secret) if r.encrypted_secret else ''
    return d


def upsert_connector(session, cfg):
    now_str = str(dt.datetime.now())[:19]
    existing = session.get(ConnectorConfig, cfg['connector_id'])
    enc_sec = existing.encrypted_secret if existing else None
    if cfg.get('secret'):
        enc_sec = encrypt_secret(cfg['secret'])
    stmt = pg_insert(ConnectorConfig).values(
        connector_id=cfg['connector_id'],
        connector_type=cfg['connector_type'],
        name=cfg['name'],
        url=cfg.get('url'),
        auth_type=cfg.get('auth_type') or 'token',
        schedule=cfg.get('schedule'),
        mapping_json=json.dumps(cfg.get('mapping') or {}),
        encrypted_secret=enc_sec,
        extra_config_json=json.dumps(cfg.get('extra_config') or {}),
        enabled=bool(cfg.get('enabled', True)),
        created_at=now_str,
    ).on_conflict_do_update(
        index_elements=['connector_id'],
        set_=dict(
            connector_type=cfg['connector_type'],
            name=cfg['name'],
            url=cfg.get('url'),
            auth_type=cfg.get('auth_type') or 'token',
            schedule=cfg.get('schedule'),
            mapping_json=json.dumps(cfg.get('mapping') or {}),
            encrypted_secret=enc_sec,
            extra_config_json=json.dumps(cfg.get('extra_config') or {}),
            enabled=bool(cfg.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()
    return get_connector(session, cfg['connector_id'], include_secret=False)


def update_connector_status(session, connector_id, status, error=None):
    r = session.get(ConnectorConfig, connector_id)
    if r:
        r.last_run_at = str(dt.datetime.now())[:19]
        r.last_status = status
        r.last_error = error
        session.commit()


def delete_connector(session, connector_id):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return False
    session.delete(r)
    session.commit()
    return True


def list_external_tickets(session):
    rows = session.scalars(select(ExternalTicket).order_by(ExternalTicket.updated_at.desc())).all()
    return [
        {
            'ticket_key': r.ticket_key,
            'key': r.ticket_key,
            'task_id': r.task_id,
            'provider': r.provider,
            'project_or_group': r.project_or_group,
            'summary': r.summary,
            'status': r.external_status,
            'external_status': r.external_status,
            'sync_status': r.sync_status,
            'retry_count': r.retry_count,
            'next_retry_at': r.next_retry_at,
            'last_error': r.last_error,
            'created_at': r.created_at,
            'updated_at': r.updated_at,
        }
        for r in rows
    ]


def get_external_ticket_by_key(session, ticket_key):
    return session.get(ExternalTicket, ticket_key)


def get_external_ticket_by_task(session, task_id):
    return session.scalar(select(ExternalTicket).where(ExternalTicket.task_id == task_id))


def upsert_external_ticket(session, t_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(ExternalTicket).values(
        ticket_key=t_dict['ticket_key'],
        task_id=t_dict['task_id'],
        provider=t_dict['provider'],
        project_or_group=t_dict.get('project_or_group'),
        summary=t_dict['summary'],
        external_status=t_dict['external_status'],
        sync_status=t_dict.get('sync_status', 'SYNCED'),
        retry_count=int(t_dict.get('retry_count', 0)),
        next_retry_at=t_dict.get('next_retry_at'),
        last_error=t_dict.get('last_error'),
        created_at=now_str,
        updated_at=now_str,
    ).on_conflict_do_update(
        index_elements=['task_id'],
        set_=dict(
            ticket_key=t_dict['ticket_key'],
            provider=t_dict['provider'],
            project_or_group=t_dict.get('project_or_group'),
            summary=t_dict['summary'],
            external_status=t_dict['external_status'],
            sync_status=t_dict.get('sync_status', 'SYNCED'),
            retry_count=int(t_dict.get('retry_count', 0)),
            next_retry_at=t_dict.get('next_retry_at'),
            last_error=t_dict.get('last_error'),
            updated_at=now_str,
        ),
    )
    session.execute(stmt)
    task = session.get(Task, t_dict['task_id'])
    if task:
        task.ticket_key = t_dict['ticket_key']
    session.commit()


def log_notification(session, channel_id, channel_type, event_type, recipient, payload, status, error=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(NotificationLog(
        channel_id=channel_id,
        channel_type=channel_type,
        event_type=event_type,
        recipient=recipient,
        payload_json=json.dumps(payload),
        status=status,
        error=error,
        created_at=now_str,
    ))
    session.commit()


def list_notification_logs(session, limit=100):
    rows = session.scalars(select(NotificationLog).order_by(NotificationLog.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'channel_id': r.channel_id,
            'channel_type': r.channel_type,
            'event_type': r.event_type,
            'recipient': r.recipient,
            'payload': json.loads(r.payload_json),
            'status': r.status,
            'error': r.error,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def save_risk_snapshot(session, snap):
    now_str = str(dt.datetime.now())[:19]
    row = RiskSnapshot(
        snapshot_date=snap['snapshot_date'],
        total_risk=float(snap['total_risk']),
        exposed_risk=float(snap['exposed_risk']),
        per_bu_json=json.dumps(snap['per_bu']),
        per_service_json=json.dumps(snap['per_service']),
        urgency_mix_json=json.dumps(snap['urgency_mix']),
        attack_paths_count=int(snap.get('attack_paths_count', 0)),
        is_synthetic=bool(snap.get('is_synthetic', False)),
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return row.id


def list_risk_snapshots(session, limit=60):
    rows = session.scalars(select(RiskSnapshot).order_by(RiskSnapshot.snapshot_date.asc(), RiskSnapshot.id.asc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'snapshot_date': r.snapshot_date,
            'total_risk': float(r.total_risk),
            'exposed_risk': float(r.exposed_risk),
            'per_bu': json.loads(r.per_bu_json),
            'per_service': json.loads(r.per_service_json),
            'urgency_mix': json.loads(r.urgency_mix_json),
            'attack_paths_count': r.attack_paths_count,
            'is_synthetic': bool(r.is_synthetic),
            'label': 'synthetic demo history' if r.is_synthetic else 'live snapshot',
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_feed_metadata(session, feed_name, source, records_count, status='ok'):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(FeedMetadata).values(
        feed_name=feed_name,
        source=source,
        refreshed_at=now_str,
        records_count=int(records_count),
        status=status,
    ).on_conflict_do_update(
        index_elements=['feed_name'],
        set_=dict(source=source, refreshed_at=now_str, records_count=int(records_count), status=status),
    )
    session.execute(stmt)
    session.commit()


def list_feed_metadata(session):
    rows = session.scalars(select(FeedMetadata).order_by(FeedMetadata.feed_name.asc())).all()
    return [
        {
            'feed_name': r.feed_name,
            'source': r.source,
            'refreshed_at': r.refreshed_at,
            'records_count': r.records_count,
            'status': r.status,
        }
        for r in rows
    ]


def upsert_epss_batch(session, epss_dict):
    for cve_id, score in epss_dict.items():
        stmt = pg_insert(IntelEpss).values(cve_id=cve_id, score=float(score)).on_conflict_do_update(
            index_elements=['cve_id'],
            set_=dict(score=float(score)),
        )
        session.execute(stmt)
    session.commit()
    return len(epss_dict)


def _compute_audit_hash(prev_hash, ts, user, action, detail, object_type, object_id):
    raw = f"{prev_hash or 'GENESIS'}|{ts}|{user}|{action}|{detail}|{object_type or ''}|{object_id or ''}"
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def log_audit(session, user, action, detail, object_type=None, object_id=None):
    now_str = str(dt.datetime.now())[:19]
    safe_detail = redact_secrets(str(detail)) if detail is not None else ''
    actor = user or 'system'
    last = session.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
    prev_hash = last.row_hash if (last and last.row_hash) else 'GENESIS'
    row_hash = _compute_audit_hash(prev_hash, now_str, actor, action, safe_detail, object_type, object_id)
    session.add(AuditLog(
        ts=now_str, user=actor, action=action, detail=safe_detail,
        object_type=object_type, object_id=object_id,
        prev_hash=prev_hash, row_hash=row_hash,
    ))
    session.commit()


def verify_audit_chain(session):
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    expected_prev = 'GENESIS'
    checked = 0
    for r in rows:
        if r.row_hash is None:
            continue
        checked += 1
        expected_hash = _compute_audit_hash(expected_prev, r.ts, r.user, r.action, r.detail, r.object_type, r.object_id)
        if r.prev_hash != expected_prev or r.row_hash != expected_hash:
            return {'valid': False, 'checked': checked, 'broken_id': r.id}
        expected_prev = r.row_hash
    return {'valid': True, 'checked': checked, 'broken_id': None}


def log_pipeline_run(session, sources_count, raw_records, canonical_findings, duplicates_merged, errors_json):
    now_str = str(dt.datetime.now())[:19]
    session.add(PipelineRun(
        ts=now_str,
        sources_count=sources_count,
        raw_records=raw_records,
        canonical_findings=canonical_findings,
        duplicates_merged=duplicates_merged,
        errors_json=json.dumps(errors_json),
    ))
    session.commit()


def upsert_canonical_finding_and_task(session, f, t_default):
    """Non-destructive upsert: preserves user-managed task status, reassignment, and exceptions."""
    now_str = str(dt.datetime.now())[:19]

    existing_finding = session.get(Finding, f['finding_id'])
    finding_status = f['status']
    if existing_finding and existing_finding.status == 'EXCEPTION_APPROVED':
        finding_status = 'EXCEPTION_APPROVED'

    stmt = pg_insert(Finding).values(
        finding_id=f['finding_id'],
        cve_id=f['cve_id'],
        asset_id=f['asset_id'],
        asset_name=f['asset_name'],
        business_unit=f['business_unit'],
        title=f['title'],
        cvss_score=f['cvss_score'],
        cwe=f['cwe'],
        category=f['category'],
        real_cve=bool(f['real_cve']),
        risk_score=f['risk_score'],
        risk_level=f['risk_level'],
        urgency=f['urgency'],
        urgency_label=f['urgency_label'],
        fix_team=f['fix_team'],
        business_owner=f['business_owner'],
        fix_reason=f['fix_reason'],
        first_seen=f['first_seen'],
        status=finding_status,
        kev=bool(f['kev']),
        epss=float(f['epss']),
        sources_json=json.dumps(f['sources']),
        risk_factors_json=json.dumps(f['risk_factors']),
        finding_type=f.get('finding_type') or 'vulnerability',
        secret_fingerprint=f.get('secret_fingerprint'),
        secret_metadata_json=json.dumps(f['secret_metadata']) if f.get('secret_metadata') else None,
        assigned_user=f.get('assigned_user'),
        matched_rule_id=f.get('matched_rule_id'),
        unowned=bool(f.get('unowned', False)),
        created_at=now_str,
        updated_at=now_str,
    ).on_conflict_do_update(
        index_elements=['finding_id'],
        set_=dict(
            title=f['title'],
            cvss_score=f['cvss_score'],
            risk_score=f['risk_score'],
            risk_level=f['risk_level'],
            urgency=f['urgency'],
            urgency_label=f['urgency_label'],
            kev=bool(f['kev']),
            epss=float(f['epss']),
            sources_json=json.dumps(f['sources']),
            risk_factors_json=json.dumps(f['risk_factors']),
            finding_type=f.get('finding_type') or 'vulnerability',
            secret_fingerprint=f.get('secret_fingerprint'),
            secret_metadata_json=json.dumps(f['secret_metadata']) if f.get('secret_metadata') else None,
            updated_at=now_str,
        )
    )
    session.execute(stmt)

    # Record chronological timeline diffs for score / urgency / initial import
    if not existing_finding:
        record_finding_timeline(
            session, f['finding_id'], 'import', 'pipeline',
            f"Ingested from {', '.join(f['sources'])}; {f.get('fix_reason', '')}",
            {'risk_score': f['risk_score'], 'urgency': f['urgency'], 'fix_team': f['fix_team']},
        )
    else:
        if existing_finding.risk_score != f['risk_score'] or existing_finding.urgency != f['urgency']:
            old_fx = {x['factor']: x['points'] for x in json.loads(existing_finding.risk_factors_json or '[]')}
            new_fx = {x['factor']: x['points'] for x in (f.get('risk_factors') or [])}
            factor_diff = {
                k: {'old': old_fx.get(k, 0), 'new': new_fx.get(k, 0)}
                for k in sorted(set(old_fx) | set(new_fx))
                if old_fx.get(k, 0) != new_fx.get(k, 0)
            }
            record_finding_timeline(
                session, f['finding_id'], 'score_change', 'pipeline',
                f"Score {existing_finding.risk_score}->{f['risk_score']}, Urgency {existing_finding.urgency}->{f['urgency']}",
                {'old_score': existing_finding.risk_score, 'new_score': f['risk_score'], 'factor_diff': factor_diff},
            )

    existing_task = session.scalar(select(Task).where(Task.finding_id == f['finding_id']))
    if existing_task:
        existing_task.title = f['title']
        existing_task.urgency = f['urgency']
        if t_default.get('sla_category'):
            existing_task.sla_category = t_default['sla_category']
        existing_task.updated_at = now_str
    else:
        session.add(Task(
            task_id=t_default['task_id'],
            finding_id=t_default['finding_id'],
            cve_id=t_default['cve_id'],
            title=t_default['title'],
            asset_name=t_default['asset_name'],
            fix_team=t_default['fix_team'],
            business_owner=t_default['business_owner'],
            urgency=t_default['urgency'],
            status=t_default['status'],
            due_date=t_default['due_date'],
            closed_at=t_default['closed_at'],
            sla_category=t_default.get('sla_category'),
            created_at=now_str,
            updated_at=now_str,
        ))

    session.commit()


def update_task_status(session, task_id, status, closed_at):
    now_str = str(dt.datetime.now())[:19]
    t = session.get(Task, task_id)
    if t:
        t.status = status
        t.closed_at = closed_at
        t.updated_at = now_str
        f = session.get(Finding, t.finding_id)
        if f:
            f.status = status
            f.updated_at = now_str
    session.commit()


def reassign_task(session, task_id, new_team, reason='', actor='system', new_owner=None):
    now_str = str(dt.datetime.now())[:19]
    t = session.get(Task, task_id)
    if t:
        old_team = t.fix_team
        f = session.get(Finding, t.finding_id)
        old_owner = f.assigned_user if f else None
        t.fix_team = new_team
        if new_owner is not None:
            t.business_owner = new_owner
        t.updated_at = now_str
        if f:
            f.fix_team = new_team
            if new_owner is not None:
                f.assigned_user = new_owner
            f.unowned = False
            f.updated_at = now_str
        session.add(ReassignmentHistory(
            task_id=task_id,
            finding_id=t.finding_id,
            old_team=old_team,
            new_team=new_team,
            old_owner=old_owner,
            new_owner=new_owner,
            reason=reason or 'Team reassignment',
            actor=actor or 'system',
            ts=now_str,
        ))
        record_finding_timeline(
            session, t.finding_id, 'owner_change', actor or 'system',
            reason or f'Reassigned {old_team} -> {new_team}',
            {'old_team': old_team, 'new_team': new_team, 'old_owner': old_owner, 'new_owner': new_owner},
        )
    session.commit()


def insert_exception(session, e):
    session.add(RiskException(
        exception_id=e['exception_id'],
        finding_id=e['finding_id'],
        reason=e['reason'],
        requested_by=e['requested_by'],
        status=e['status'],
        days=e['days'],
        expires_at=e['expires_at'],
        decided_by=e['decided_by'],
        exception_type=e.get('exception_type') or 'temporary',
        justification=e.get('justification'),
        compensating_controls=e.get('compensating_controls'),
        residual_risk=e.get('residual_risk'),
        required_approvers_json=json.dumps(e.get('required_approvers') or []),
        approvals_json=json.dumps(e.get('approvals') or []),
        reviewer_comment=e.get('reviewer_comment'),
        reminder_stage=int(e.get('reminder_stage') or 0),
        created_at=e['created_at'],
    ))
    record_finding_timeline(
        session, e['finding_id'], 'exception', e.get('requested_by') or 'system',
        f"Requested {e.get('exception_type', 'temporary')} exception {e['exception_id']} for {e['days']} days",
        {'exception_id': e['exception_id'], 'days': e['days']},
    )
    session.commit()


def decide_exception(session, exception_id, decision, decided_by, expires_at=None, reviewer_comment=None, approvals=None):
    now_str = str(dt.datetime.now())[:19]
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.status = decision
        exc.decided_by = decided_by
        exc.expires_at = expires_at
        if reviewer_comment is not None:
            exc.reviewer_comment = reviewer_comment
        if approvals is not None:
            exc.approvals_json = json.dumps(approvals)
        if decision == 'APPROVED':
            f = session.get(Finding, exc.finding_id)
            if f:
                f.status = 'EXCEPTION_APPROVED'
            pause_sla_for_finding(session, exc.finding_id, str(dt.date.today()))
        record_finding_timeline(
            session, exc.finding_id, 'exception', decided_by or 'system',
            f"Exception {exception_id} {decision}: {reviewer_comment or ''}".strip(),
            {'exception_id': exception_id, 'decision': decision, 'expires_at': expires_at},
        )
    session.commit()


def get_or_create_finding_id(session, cve_id, asset_id, secret_fingerprint=None):
    if secret_fingerprint:
        row = session.scalar(
            select(Finding).where(Finding.secret_fingerprint == secret_fingerprint, Finding.asset_id == asset_id)
        )
    else:
        row = session.scalar(
            select(Finding).where(Finding.cve_id == cve_id, Finding.asset_id == asset_id)
        )
    if row:
        return row.finding_id
    val = session.scalar(
        select(func.max(cast(func.substr(Finding.finding_id, 5), Integer)))
    )
    m = val if val is not None else 0
    return f"FND-{m + 1:06d}"


def get_or_create_task_id(session, finding_id):
    row = session.scalar(select(Task).where(Task.finding_id == finding_id))
    if row:
        return row.task_id
    val = session.scalar(
        select(func.max(cast(func.substr(Task.task_id, 6), Integer)))
    )
    m = val if val is not None else 0
    return f"TASK-{m + 1:04d}"


def _user_dict(u):
    if not u:
        return None
    return {
        'user_id': u.user_id,
        'username': u.username,
        'password_hash': u.password_hash,
        'role': u.role,
        'team': u.team,
        'full_name': u.full_name,
        'email': u.email,
        'created_at': u.created_at,
    }


def get_user_by_username(session, username):
    return _user_dict(session.scalar(select(User).where(User.username == username)))


def get_user_by_id(session, user_id):
    return _user_dict(session.get(User, user_id))


def list_users(session):
    rows = session.scalars(select(User).order_by(User.user_id.asc())).all()
    return [
        {
            'user_id': u.user_id,
            'username': u.username,
            'role': u.role,
            'team': u.team,
            'full_name': u.full_name,
            'email': u.email,
            'created_at': u.created_at,
        }
        for u in rows
    ]


def create_user(session, u):
    now_str = str(dt.datetime.now())[:19]
    val = session.scalar(
        select(func.max(cast(func.substr(User.user_id, 5), Integer)))
    )
    m = val if val is not None else 0
    uid = f"USR-{m + 1:04d}"
    phash = generate_password_hash(u['password'])
    session.add(User(
        user_id=uid,
        username=u['username'],
        password_hash=phash,
        role=u['role'],
        team=u.get('team'),
        full_name=u.get('full_name', u['username']),
        email=u.get('email', f"{u['username']}@example.com"),
        created_at=now_str,
    ))
    session.commit()
    return get_user_by_id(session, uid)


def upsert_kev_batch(session, cve_ids):
    existing = {r.cve_id for r in session.scalars(select(IntelKev)).all()}
    added = 0
    for cve in cve_ids:
        if cve not in existing:
            stmt = pg_insert(IntelKev).values(cve_id=cve).on_conflict_do_nothing(index_elements=['cve_id'])
            session.execute(stmt)
            existing.add(cve)
            added += 1
    session.commit()
    return added


def update_weights(session, weights_dict):
    for name, weight in weights_dict.items():
        stmt = pg_insert(IntelWeight).values(
            name=name, weight=float(weight)
        ).on_conflict_do_update(
            index_elements=['name'], set_=dict(weight=float(weight))
        )
        session.execute(stmt)
    session.commit()
    return {r.name: r.weight for r in session.scalars(select(IntelWeight)).all()}


def update_sla_days(session, sla_dict):
    for urgency, val in sla_dict.items():
        days = val['sla_days'] if isinstance(val, dict) and 'sla_days' in val else int(val)
        label = val.get('label') if isinstance(val, dict) else None
        existing = session.get(TeamUrgency, urgency)
        if existing:
            existing.sla_days = days
            if label:
                existing.label = label
        else:
            session.add(TeamUrgency(urgency=urgency, sla_days=days, label=label or f"SLA {days} days"))
    session.commit()
    return {
        r.urgency: dict(sla_days=r.sla_days, label=r.label)
        for r in session.scalars(select(TeamUrgency)).all()
    }


def process_expired_exceptions(session, today_str):
    rows = session.scalars(
        select(RiskException).where(
            RiskException.status == 'APPROVED',
            RiskException.expires_at.is_not(None),
            RiskException.expires_at < today_str,
        )
    ).all()
    expired = []
    for r in rows:
        expired.append({
            'exception_id': r.exception_id,
            'finding_id': r.finding_id,
            'reason': r.reason,
            'requested_by': r.requested_by,
            'status': r.status,
            'days': r.days,
            'expires_at': r.expires_at,
            'decided_by': r.decided_by,
            'created_at': r.created_at,
        })
        r.status = 'EXPIRED'
        f = session.get(Finding, r.finding_id)
        if f and f.status == 'EXCEPTION_APPROVED':
            f.status = 'ASSIGNED'
    session.commit()
    return expired


def revoke_token(session, jti, expires_at=None):
    now_str = dt.datetime.now(dt.timezone.utc).isoformat()
    stmt = pg_insert(RevokedToken).values(
        jti=jti, revoked_at=now_str, expires_at=expires_at
    ).on_conflict_do_nothing(index_elements=['jti'])
    session.execute(stmt)
    session.commit()


def is_token_revoked(session, jti):
    if not jti:
        return False
    return session.get(RevokedToken, jti) is not None


def check_login_lockout(session, username):
    """Returns remaining lockout seconds if user is locked out, else 0."""
    row = session.get(LoginAttempt, username)
    if not row or not row.locked_until:
        return 0
    now = dt.datetime.now(dt.timezone.utc)
    locked_until = dt.datetime.fromisoformat(row.locked_until)
    if locked_until > now:
        return max(1, int((locked_until - now).total_seconds()))
    return 0


def record_login_failure(session, username, max_attempts, lockout_seconds):
    now = dt.datetime.now(dt.timezone.utc)
    now_str = now.isoformat()
    row = session.get(LoginAttempt, username)
    if not row:
        failed_count = 1
        locked_until = (now + dt.timedelta(seconds=lockout_seconds)).isoformat() if failed_count >= max_attempts else None
        session.add(LoginAttempt(username=username, failed_count=failed_count, locked_until=locked_until, updated_at=now_str))
    else:
        if row.locked_until and dt.datetime.fromisoformat(row.locked_until) <= now:
            row.failed_count = 1
            row.locked_until = None
        else:
            row.failed_count += 1
        if row.failed_count >= max_attempts:
            row.locked_until = (now + dt.timedelta(seconds=lockout_seconds)).isoformat()
        row.updated_at = now_str
    session.commit()


def reset_login_failures(session, username):
    row = session.get(LoginAttempt, username)
    if row:
        row.failed_count = 0
        row.locked_until = None
        row.updated_at = dt.datetime.now(dt.timezone.utc).isoformat()
        session.commit()


def update_source_mapping(session, source_id, field_mapping):
    cfg = session.get(SourceConfig, source_id)
    if not cfg:
        return None
    cfg.field_mapping = json.dumps(field_mapping)
    session.commit()
    return dict(source_id=cfg.source_id, name=cfg.name, type=cfg.type, map=field_mapping)


def upsert_intel_vulnerability(session, cve_id, title, cvss_score, cwe='CWE-Other', category='unknown', real_cve=True, pending_enrichment=False):
    stmt = pg_insert(IntelNvd).values(
        cve_id=cve_id,
        title=title or cve_id,
        cvss_score=float(cvss_score if cvss_score is not None else 5.0),
        cwe=cwe or 'CWE-Other',
        category=category or 'unknown',
        real_cve=bool(real_cve),
        pending_enrichment=bool(pending_enrichment),
    ).on_conflict_do_update(
        index_elements=['cve_id'],
        set_=dict(
            title=title or cve_id,
            cvss_score=float(cvss_score if cvss_score is not None else 5.0),
            cwe=cwe or 'CWE-Other',
            category=category or 'unknown',
            real_cve=bool(real_cve),
            pending_enrichment=bool(pending_enrichment),
        )
    )
    session.execute(stmt)
    session.commit()


def create_import_job(session, source_id, filename, detected_format, uploader, raw_content, field_mapping=None):
    val = session.scalar(select(func.max(cast(func.substr(ImportJob.job_id, 5), Integer))))
    m = val if val is not None else 0
    job_id = f"IMP-{m + 1:04d}"
    now_str = str(dt.datetime.now())[:19]
    job = ImportJob(
        job_id=job_id,
        source_id=source_id,
        filename=filename,
        detected_format=detected_format,
        uploader=uploader,
        status='PENDING',
        parsed_count=0,
        new_count=0,
        duplicate_count=0,
        rejected_count=0,
        duration_ms=0,
        raw_content=raw_content,
        field_mapping_json=json.dumps(field_mapping) if field_mapping else None,
        created_at=now_str,
    )
    session.add(job)
    session.commit()
    return job_id


def update_import_job(session, job_id, **fields):
    job = session.get(ImportJob, job_id)
    if job:
        for k, v in fields.items():
            setattr(job, k, v)
        session.commit()


def _job_dict(j, include_raw=False):
    if not j:
        return None
    d = {
        'job_id': j.job_id,
        'source_id': j.source_id,
        'filename': j.filename,
        'detected_format': j.detected_format,
        'uploader': j.uploader,
        'status': j.status,
        'parsed_count': j.parsed_count,
        'new_count': j.new_count,
        'duplicate_count': j.duplicate_count,
        'rejected_count': j.rejected_count,
        'duration_ms': j.duration_ms,
        'field_mapping': json.loads(j.field_mapping_json) if j.field_mapping_json else None,
        'error_message': j.error_message,
        'created_at': j.created_at,
        'completed_at': j.completed_at,
    }
    if include_raw:
        d['raw_content'] = j.raw_content
    return d


def get_import_job(session, job_id, include_raw=False):
    return _job_dict(session.get(ImportJob, job_id), include_raw=include_raw)


def list_import_jobs(session):
    rows = session.scalars(select(ImportJob).order_by(ImportJob.created_at.desc(), ImportJob.job_id.desc())).all()
    return [_job_dict(j) for j in rows]


def add_import_error(session, job_id, row_index, raw_row, reason):
    now_str = str(dt.datetime.now())[:19]
    session.add(ImportErrorRow(
        job_id=job_id,
        row_index=row_index,
        raw_row_json=json.dumps(raw_row),
        reason=reason,
        resolved=False,
        created_at=now_str,
    ))
    session.commit()


def get_import_errors(session, job_id):
    rows = session.scalars(
        select(ImportErrorRow).where(ImportErrorRow.job_id == job_id).order_by(ImportErrorRow.row_index.asc())
    ).all()
    return [
        {
            'id': r.id,
            'job_id': r.job_id,
            'row_index': r.row_index,
            'raw_row': json.loads(r.raw_row_json),
            'reason': r.reason,
            'resolved': r.resolved,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def get_ownership_rules(session):
    rows = session.scalars(select(OwnershipRule).order_by(OwnershipRule.priority.asc(), OwnershipRule.rule_id.asc())).all()
    return [
        {
            'rule_id': r.rule_id,
            'priority': r.priority,
            'asset_tag': r.asset_tag,
            'business_unit': r.business_unit,
            'asset_type': r.asset_type,
            'category': r.category,
            'environment': r.environment,
            'team': r.team,
            'individual': r.individual,
            'enabled': bool(r.enabled),
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_ownership_rule(session, rule):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(OwnershipRule).values(
        rule_id=rule['rule_id'],
        priority=int(rule.get('priority', 100)),
        asset_tag=rule.get('asset_tag'),
        business_unit=rule.get('business_unit'),
        asset_type=rule.get('asset_type'),
        category=rule.get('category'),
        environment=rule.get('environment'),
        team=rule['team'],
        individual=rule.get('individual'),
        enabled=bool(rule.get('enabled', True)),
        created_at=rule.get('created_at') or now_str,
    ).on_conflict_do_update(
        index_elements=['rule_id'],
        set_=dict(
            priority=int(rule.get('priority', 100)),
            asset_tag=rule.get('asset_tag'),
            business_unit=rule.get('business_unit'),
            asset_type=rule.get('asset_type'),
            category=rule.get('category'),
            environment=rule.get('environment'),
            team=rule['team'],
            individual=rule.get('individual'),
            enabled=bool(rule.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()


def delete_ownership_rule(session, rule_id):
    row = session.get(OwnershipRule, rule_id)
    if not row:
        return False
    session.delete(row)
    session.commit()
    return True


def get_reassignment_history(session, task_id=None):
    stmt = select(ReassignmentHistory).order_by(ReassignmentHistory.id.desc())
    if task_id:
        stmt = stmt.where(ReassignmentHistory.task_id == task_id)
    rows = session.scalars(stmt).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'old_team': r.old_team,
            'new_team': r.new_team,
            'old_owner': r.old_owner,
            'new_owner': r.new_owner,
            'reason': r.reason,
            'actor': r.actor,
            'ts': r.ts,
        }
        for r in rows
    ]


def add_task_note(session, task_id, finding_id, author, note, old_status=None, new_status=None, evidence_link=None, attachment_ref=None):
    now_str = str(dt.datetime.now())[:19]
    row = TaskNote(
        task_id=task_id,
        finding_id=finding_id,
        author=author or 'system',
        old_status=old_status,
        new_status=new_status,
        note=note,
        evidence_link=evidence_link,
        attachment_ref=attachment_ref,
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return {
        'id': row.id,
        'task_id': row.task_id,
        'finding_id': row.finding_id,
        'author': row.author,
        'old_status': row.old_status,
        'new_status': row.new_status,
        'note': row.note,
        'evidence_link': row.evidence_link,
        'attachment_ref': row.attachment_ref,
        'created_at': row.created_at,
    }


def get_task_notes(session, task_id):
    rows = session.scalars(select(TaskNote).where(TaskNote.task_id == task_id).order_by(TaskNote.id.asc())).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'author': r.author,
            'old_status': r.old_status,
            'new_status': r.new_status,
            'note': r.note,
            'evidence_link': r.evidence_link,
            'attachment_ref': r.attachment_ref,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def pause_sla_for_finding(session, finding_id, paused_at):
    t = session.scalar(select(Task).where(Task.finding_id == finding_id))
    if t and not t.sla_paused_at:
        t.sla_paused_at = paused_at
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def resume_paused_sla_task(session, task_id, paused_days, resumed_at):
    t = session.get(Task, task_id)
    if t and t.sla_paused_at:
        new_due = dt.date.fromisoformat(t.due_date) + dt.timedelta(days=max(0, int(paused_days)))
        t.due_date = str(new_due)
        t.sla_paused_days = int(t.sla_paused_days or 0) + max(0, int(paused_days))
        t.sla_paused_at = None
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def get_sla_escalation_rules(session):
    rows = session.scalars(select(SlaEscalationRule).order_by(SlaEscalationRule.delay_days.asc())).all()
    if not rows:
        return [
            {'level': 'due_date_passed', 'delay_days': 0, 'target_role': 'team-lead'},
            {'level': 'vulnerability_manager', 'delay_days': 3, 'target_role': 'vulnerability-manager'},
            {'level': 'ciso', 'delay_days': 7, 'target_role': 'ciso'},
        ]
    return [{'level': r.level, 'delay_days': r.delay_days, 'target_role': r.target_role} for r in rows]


def upsert_sla_escalation_rule(session, level, delay_days, target_role):
    stmt = pg_insert(SlaEscalationRule).values(
        level=level, delay_days=int(delay_days), target_role=target_role
    ).on_conflict_do_update(
        index_elements=['level'],
        set_=dict(delay_days=int(delay_days), target_role=target_role),
    )
    session.execute(stmt)
    session.commit()


def record_sla_breach_event(session, task_id, finding_id, fix_team, urgency, escalation_level, escalated_to, days_overdue):
    now_str = str(dt.datetime.now())[:19]
    session.add(SlaBreachEvent(
        task_id=task_id,
        finding_id=finding_id,
        fix_team=fix_team,
        urgency=urgency,
        escalation_level=escalation_level,
        escalated_to=escalated_to,
        days_overdue=int(days_overdue),
        created_at=now_str,
    ))
    session.commit()


def get_sla_breach_events(session, limit=100):
    rows = session.scalars(select(SlaBreachEvent).order_by(SlaBreachEvent.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'fix_team': r.fix_team,
            'urgency': r.urgency,
            'escalation_level': r.escalation_level,
            'escalated_to': r.escalated_to,
            'days_overdue': r.days_overdue,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def update_exception_reminder_stage(session, exception_id, stage):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.reminder_stage = int(stage)
        session.commit()


def update_exception_approvals(session, exception_id, approvals, reviewer_comment=None):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.approvals_json = json.dumps(approvals)
        if reviewer_comment is not None:
            exc.reviewer_comment = reviewer_comment
        session.commit()


def record_finding_timeline(session, finding_id, event_type, actor, reason=None, diff=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(FindingTimeline(
        finding_id=finding_id,
        event_type=event_type,
        actor=actor or 'system',
        reason=reason,
        diff_json=json.dumps(diff) if diff is not None else None,
        ts=now_str,
    ))
    session.commit()


def get_finding_timeline(session, finding_id):
    rows = session.scalars(
        select(FindingTimeline).where(FindingTimeline.finding_id == finding_id).order_by(FindingTimeline.id.asc())
    ).all()
    return [
        {
            'id': r.id,
            'finding_id': r.finding_id,
            'event_type': r.event_type,
            'actor': r.actor,
            'reason': r.reason,
            'diff': json.loads(r.diff_json) if r.diff_json else None,
            'ts': r.ts,
        }
        for r in rows
    ]


def create_api_key(session, name, scopes, created_by):
    now_str = str(dt.datetime.now())[:19]
    raw_key = 'ivmrp_' + secrets.token_urlsafe(24)
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    key_id = 'KEY-' + secrets.token_hex(4).upper()
    prefix = raw_key[:12]
    session.add(ApiKey(
        key_id=key_id,
        name=name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes_json=json.dumps(scopes or ['ingest:write']),
        created_by=created_by or 'system',
        created_at=now_str,
    ))
    session.commit()
    return {
        'key_id': key_id,
        'name': name,
        'key_prefix': prefix,
        'api_key': raw_key,
        'scopes': scopes or ['ingest:write'],
        'created_by': created_by or 'system',
        'created_at': now_str,
    }


def list_api_keys(session):
    rows = session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return [
        {
            'key_id': r.key_id,
            'name': r.name,
            'key_prefix': r.key_prefix,
            'scopes': json.loads(r.scopes_json),
            'created_by': r.created_by,
            'created_at': r.created_at,
            'last_used_at': r.last_used_at,
            'revoked_at': r.revoked_at,
        }
        for r in rows
    ]


def verify_api_key(session, raw_key, required_scope='ingest:write'):
    if not raw_key:
        return None
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
    if not row or row.revoked_at:
        return None
    scopes = json.loads(row.scopes_json)
    if required_scope and required_scope not in scopes and '*' not in scopes:
        return None
    row.last_used_at = str(dt.datetime.now())[:19]
    session.commit()
    return {'key_id': row.key_id, 'name': row.name, 'scopes': scopes, 'created_by': row.created_by}


def rotate_api_key(session, key_id, actor):
    old = session.get(ApiKey, key_id)
    if not old:
        return None
    old.revoked_at = str(dt.datetime.now())[:19]
    scopes = json.loads(old.scopes_json)
    session.commit()
    return create_api_key(session, old.name, scopes, actor or old.created_by)


def revoke_api_key(session, key_id):
    row = session.get(ApiKey, key_id)
    if not row:
        return False
    row.revoked_at = str(dt.datetime.now())[:19]
    session.commit()
    return True


def get_idempotent_ingest(session, idempotency_key):
    row = session.get(IngestIdempotency, idempotency_key)
    if not row:
        return None
    return json.loads(row.response_json)


def save_idempotent_ingest(session, idempotency_key, source_slug, job_id, response_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(IngestIdempotency).values(
        idempotency_key=idempotency_key,
        source_slug=source_slug,
        job_id=job_id,
        response_json=json.dumps(response_dict),
        created_at=now_str,
    ).on_conflict_do_nothing(index_elements=['idempotency_key'])
    session.execute(stmt)
    session.commit()


def _connector_public_dict(r):
    return {
        'connector_id': r.connector_id,
        'connector_type': r.connector_type,
        'name': r.name,
        'url': r.url,
        'auth_type': r.auth_type,
        'schedule': r.schedule,
        'mapping': json.loads(r.mapping_json) if r.mapping_json else {},
        'has_secret': bool(r.encrypted_secret),
        'secret_masked': '****' if r.encrypted_secret else None,
        'extra_config': json.loads(r.extra_config_json) if r.extra_config_json else {},
        'enabled': bool(r.enabled),
        'last_run_at': r.last_run_at,
        'last_status': r.last_status,
        'last_error': r.last_error,
        'created_at': r.created_at,
    }


def list_connectors(session):
    rows = session.scalars(select(ConnectorConfig).order_by(ConnectorConfig.created_at.desc())).all()
    return [_connector_public_dict(r) for r in rows]


def get_connector(session, connector_id, include_secret=False):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return None
    d = _connector_public_dict(r)
    if include_secret:
        d['secret'] = decrypt_secret(r.encrypted_secret) if r.encrypted_secret else ''
    return d


def upsert_connector(session, cfg):
    now_str = str(dt.datetime.now())[:19]
    existing = session.get(ConnectorConfig, cfg['connector_id'])
    enc_sec = existing.encrypted_secret if existing else None
    if cfg.get('secret'):
        enc_sec = encrypt_secret(cfg['secret'])
    stmt = pg_insert(ConnectorConfig).values(
        connector_id=cfg['connector_id'],
        connector_type=cfg['connector_type'],
        name=cfg['name'],
        url=cfg.get('url'),
        auth_type=cfg.get('auth_type') or 'token',
        schedule=cfg.get('schedule'),
        mapping_json=json.dumps(cfg.get('mapping') or {}),
        encrypted_secret=enc_sec,
        extra_config_json=json.dumps(cfg.get('extra_config') or {}),
        enabled=bool(cfg.get('enabled', True)),
        created_at=now_str,
    ).on_conflict_do_update(
        index_elements=['connector_id'],
        set_=dict(
            connector_type=cfg['connector_type'],
            name=cfg['name'],
            url=cfg.get('url'),
            auth_type=cfg.get('auth_type') or 'token',
            schedule=cfg.get('schedule'),
            mapping_json=json.dumps(cfg.get('mapping') or {}),
            encrypted_secret=enc_sec,
            extra_config_json=json.dumps(cfg.get('extra_config') or {}),
            enabled=bool(cfg.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()
    return get_connector(session, cfg['connector_id'], include_secret=False)


def update_connector_status(session, connector_id, status, error=None):
    r = session.get(ConnectorConfig, connector_id)
    if r:
        r.last_run_at = str(dt.datetime.now())[:19]
        r.last_status = status
        r.last_error = error
        session.commit()


def delete_connector(session, connector_id):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return False
    session.delete(r)
    session.commit()
    return True


def list_external_tickets(session):
    rows = session.scalars(select(ExternalTicket).order_by(ExternalTicket.updated_at.desc())).all()
    return [
        {
            'ticket_key': r.ticket_key,
            'key': r.ticket_key,
            'task_id': r.task_id,
            'provider': r.provider,
            'project_or_group': r.project_or_group,
            'summary': r.summary,
            'status': r.external_status,
            'external_status': r.external_status,
            'sync_status': r.sync_status,
            'retry_count': r.retry_count,
            'next_retry_at': r.next_retry_at,
            'last_error': r.last_error,
            'created_at': r.created_at,
            'updated_at': r.updated_at,
        }
        for r in rows
    ]


def get_external_ticket_by_key(session, ticket_key):
    return session.get(ExternalTicket, ticket_key)


def get_external_ticket_by_task(session, task_id):
    return session.scalar(select(ExternalTicket).where(ExternalTicket.task_id == task_id))


def upsert_external_ticket(session, t_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(ExternalTicket).values(
        ticket_key=t_dict['ticket_key'],
        task_id=t_dict['task_id'],
        provider=t_dict['provider'],
        project_or_group=t_dict.get('project_or_group'),
        summary=t_dict['summary'],
        external_status=t_dict['external_status'],
        sync_status=t_dict.get('sync_status', 'SYNCED'),
        retry_count=int(t_dict.get('retry_count', 0)),
        next_retry_at=t_dict.get('next_retry_at'),
        last_error=t_dict.get('last_error'),
        created_at=now_str,
        updated_at=now_str,
    ).on_conflict_do_update(
        index_elements=['task_id'],
        set_=dict(
            ticket_key=t_dict['ticket_key'],
            provider=t_dict['provider'],
            project_or_group=t_dict.get('project_or_group'),
            summary=t_dict['summary'],
            external_status=t_dict['external_status'],
            sync_status=t_dict.get('sync_status', 'SYNCED'),
            retry_count=int(t_dict.get('retry_count', 0)),
            next_retry_at=t_dict.get('next_retry_at'),
            last_error=t_dict.get('last_error'),
            updated_at=now_str,
        ),
    )
    session.execute(stmt)
    task = session.get(Task, t_dict['task_id'])
    if task:
        task.ticket_key = t_dict['ticket_key']
    session.commit()


def log_notification(session, channel_id, channel_type, event_type, recipient, payload, status, error=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(NotificationLog(
        channel_id=channel_id,
        channel_type=channel_type,
        event_type=event_type,
        recipient=recipient,
        payload_json=json.dumps(payload),
        status=status,
        error=error,
        created_at=now_str,
    ))
    session.commit()


def list_notification_logs(session, limit=100):
    rows = session.scalars(select(NotificationLog).order_by(NotificationLog.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'channel_id': r.channel_id,
            'channel_type': r.channel_type,
            'event_type': r.event_type,
            'recipient': r.recipient,
            'payload': json.loads(r.payload_json),
            'status': r.status,
            'error': r.error,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def save_risk_snapshot(session, snap):
    now_str = str(dt.datetime.now())[:19]
    row = RiskSnapshot(
        snapshot_date=snap['snapshot_date'],
        total_risk=float(snap['total_risk']),
        exposed_risk=float(snap['exposed_risk']),
        per_bu_json=json.dumps(snap['per_bu']),
        per_service_json=json.dumps(snap['per_service']),
        urgency_mix_json=json.dumps(snap['urgency_mix']),
        attack_paths_count=int(snap.get('attack_paths_count', 0)),
        is_synthetic=bool(snap.get('is_synthetic', False)),
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return row.id


def list_risk_snapshots(session, limit=60):
    rows = session.scalars(select(RiskSnapshot).order_by(RiskSnapshot.snapshot_date.asc(), RiskSnapshot.id.asc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'snapshot_date': r.snapshot_date,
            'total_risk': float(r.total_risk),
            'exposed_risk': float(r.exposed_risk),
            'per_bu': json.loads(r.per_bu_json),
            'per_service': json.loads(r.per_service_json),
            'urgency_mix': json.loads(r.urgency_mix_json),
            'attack_paths_count': r.attack_paths_count,
            'is_synthetic': bool(r.is_synthetic),
            'label': 'synthetic demo history' if r.is_synthetic else 'live snapshot',
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_feed_metadata(session, feed_name, source, records_count, status='ok'):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(FeedMetadata).values(
        feed_name=feed_name,
        source=source,
        refreshed_at=now_str,
        records_count=int(records_count),
        status=status,
    ).on_conflict_do_update(
        index_elements=['feed_name'],
        set_=dict(source=source, refreshed_at=now_str, records_count=int(records_count), status=status),
    )
    session.execute(stmt)
    session.commit()


def list_feed_metadata(session):
    rows = session.scalars(select(FeedMetadata).order_by(FeedMetadata.feed_name.asc())).all()
    return [
        {
            'feed_name': r.feed_name,
            'source': r.source,
            'refreshed_at': r.refreshed_at,
            'records_count': r.records_count,
            'status': r.status,
        }
        for r in rows
    ]


def upsert_epss_batch(session, epss_dict):
    for cve_id, score in epss_dict.items():
        stmt = pg_insert(IntelEpss).values(cve_id=cve_id, score=float(score)).on_conflict_do_update(
            index_elements=['cve_id'],
            set_=dict(score=float(score)),
        )
        session.execute(stmt)
    session.commit()
    return len(epss_dict)


def mark_import_error_resolved(session, error_id):
    row = session.get(ImportErrorRow, error_id)
    if row:
        row.resolved = True
        session.commit()


def auto_verify_and_reopen_for_source(session, source_name, active_pairs, actor='system'):
    """Marks open findings from source_name absent in active_pairs as VERIFIED, and reopens returned findings."""
    now_str = str(dt.datetime.now())[:19]
    findings = session.scalars(select(Finding)).all()
    verified_ids = []
    reopened_ids = []

    for f in findings:
        sources = json.loads(f.sources_json)
        if source_name not in sources:
            continue
        pair = (f.cve_id, f.asset_id)
        task = session.scalar(select(Task).where(Task.finding_id == f.finding_id))
        if pair not in active_pairs:
            if f.status in ('OPEN', 'ASSIGNED', 'IN_PROGRESS'):
                f.status = 'VERIFIED'
                f.updated_at = now_str
                if task and task.status in ('OPEN', 'ASSIGNED', 'IN_PROGRESS'):
                    task.status = 'VERIFIED'
                    task.updated_at = now_str
                verified_ids.append(f.finding_id)
        else:
            if f.status in ('VERIFIED', 'CLOSED'):
                f.status = 'ASSIGNED'
                f.updated_at = now_str
                if task and task.status in ('VERIFIED', 'CLOSED'):
                    task.status = 'ASSIGNED'
                    task.closed_at = None
                    task.updated_at = now_str
                reopened_ids.append(f.finding_id)

    if verified_ids:
        log_audit(session, actor, 'auto_verified', f'{source_name}: verified {verified_ids}')
    if reopened_ids:
        log_audit(session, actor, 'reopened_on_rescan', f'{source_name}: reopened {reopened_ids}')
    session.commit()
    return verified_ids, reopened_ids


def get_relationships(session):
    rows = session.scalars(select(AssetRelationship)).all()
    return [
        {
            'source_asset_id': r.source_asset_id,
            'target_asset_id': r.target_asset_id,
            'edge_type': r.edge_type,
            'direction': r.direction,
            'protocol': r.protocol,
            'port': r.port,
            'source': r.source,
            'confidence': float(r.confidence),
            'created_at': r.created_at,
        }
        for r in rows
    ]


def get_ownership_rules(session):
    rows = session.scalars(select(OwnershipRule).order_by(OwnershipRule.priority.asc(), OwnershipRule.rule_id.asc())).all()
    return [
        {
            'rule_id': r.rule_id,
            'priority': r.priority,
            'asset_tag': r.asset_tag,
            'business_unit': r.business_unit,
            'asset_type': r.asset_type,
            'category': r.category,
            'environment': r.environment,
            'team': r.team,
            'individual': r.individual,
            'enabled': bool(r.enabled),
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_ownership_rule(session, rule):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(OwnershipRule).values(
        rule_id=rule['rule_id'],
        priority=int(rule.get('priority', 100)),
        asset_tag=rule.get('asset_tag'),
        business_unit=rule.get('business_unit'),
        asset_type=rule.get('asset_type'),
        category=rule.get('category'),
        environment=rule.get('environment'),
        team=rule['team'],
        individual=rule.get('individual'),
        enabled=bool(rule.get('enabled', True)),
        created_at=rule.get('created_at') or now_str,
    ).on_conflict_do_update(
        index_elements=['rule_id'],
        set_=dict(
            priority=int(rule.get('priority', 100)),
            asset_tag=rule.get('asset_tag'),
            business_unit=rule.get('business_unit'),
            asset_type=rule.get('asset_type'),
            category=rule.get('category'),
            environment=rule.get('environment'),
            team=rule['team'],
            individual=rule.get('individual'),
            enabled=bool(rule.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()


def delete_ownership_rule(session, rule_id):
    row = session.get(OwnershipRule, rule_id)
    if not row:
        return False
    session.delete(row)
    session.commit()
    return True


def get_reassignment_history(session, task_id=None):
    stmt = select(ReassignmentHistory).order_by(ReassignmentHistory.id.desc())
    if task_id:
        stmt = stmt.where(ReassignmentHistory.task_id == task_id)
    rows = session.scalars(stmt).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'old_team': r.old_team,
            'new_team': r.new_team,
            'old_owner': r.old_owner,
            'new_owner': r.new_owner,
            'reason': r.reason,
            'actor': r.actor,
            'ts': r.ts,
        }
        for r in rows
    ]


def add_task_note(session, task_id, finding_id, author, note, old_status=None, new_status=None, evidence_link=None, attachment_ref=None):
    now_str = str(dt.datetime.now())[:19]
    row = TaskNote(
        task_id=task_id,
        finding_id=finding_id,
        author=author or 'system',
        old_status=old_status,
        new_status=new_status,
        note=note,
        evidence_link=evidence_link,
        attachment_ref=attachment_ref,
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return {
        'id': row.id,
        'task_id': row.task_id,
        'finding_id': row.finding_id,
        'author': row.author,
        'old_status': row.old_status,
        'new_status': row.new_status,
        'note': row.note,
        'evidence_link': row.evidence_link,
        'attachment_ref': row.attachment_ref,
        'created_at': row.created_at,
    }


def get_task_notes(session, task_id):
    rows = session.scalars(select(TaskNote).where(TaskNote.task_id == task_id).order_by(TaskNote.id.asc())).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'author': r.author,
            'old_status': r.old_status,
            'new_status': r.new_status,
            'note': r.note,
            'evidence_link': r.evidence_link,
            'attachment_ref': r.attachment_ref,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def pause_sla_for_finding(session, finding_id, paused_at):
    t = session.scalar(select(Task).where(Task.finding_id == finding_id))
    if t and not t.sla_paused_at:
        t.sla_paused_at = paused_at
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def resume_paused_sla_task(session, task_id, paused_days, resumed_at):
    t = session.get(Task, task_id)
    if t and t.sla_paused_at:
        new_due = dt.date.fromisoformat(t.due_date) + dt.timedelta(days=max(0, int(paused_days)))
        t.due_date = str(new_due)
        t.sla_paused_days = int(t.sla_paused_days or 0) + max(0, int(paused_days))
        t.sla_paused_at = None
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def get_sla_escalation_rules(session):
    rows = session.scalars(select(SlaEscalationRule).order_by(SlaEscalationRule.delay_days.asc())).all()
    if not rows:
        return [
            {'level': 'due_date_passed', 'delay_days': 0, 'target_role': 'team-lead'},
            {'level': 'vulnerability_manager', 'delay_days': 3, 'target_role': 'vulnerability-manager'},
            {'level': 'ciso', 'delay_days': 7, 'target_role': 'ciso'},
        ]
    return [{'level': r.level, 'delay_days': r.delay_days, 'target_role': r.target_role} for r in rows]


def upsert_sla_escalation_rule(session, level, delay_days, target_role):
    stmt = pg_insert(SlaEscalationRule).values(
        level=level, delay_days=int(delay_days), target_role=target_role
    ).on_conflict_do_update(
        index_elements=['level'],
        set_=dict(delay_days=int(delay_days), target_role=target_role),
    )
    session.execute(stmt)
    session.commit()


def record_sla_breach_event(session, task_id, finding_id, fix_team, urgency, escalation_level, escalated_to, days_overdue):
    now_str = str(dt.datetime.now())[:19]
    session.add(SlaBreachEvent(
        task_id=task_id,
        finding_id=finding_id,
        fix_team=fix_team,
        urgency=urgency,
        escalation_level=escalation_level,
        escalated_to=escalated_to,
        days_overdue=int(days_overdue),
        created_at=now_str,
    ))
    session.commit()


def get_sla_breach_events(session, limit=100):
    rows = session.scalars(select(SlaBreachEvent).order_by(SlaBreachEvent.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'fix_team': r.fix_team,
            'urgency': r.urgency,
            'escalation_level': r.escalation_level,
            'escalated_to': r.escalated_to,
            'days_overdue': r.days_overdue,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def update_exception_reminder_stage(session, exception_id, stage):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.reminder_stage = int(stage)
        session.commit()


def update_exception_approvals(session, exception_id, approvals, reviewer_comment=None):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.approvals_json = json.dumps(approvals)
        if reviewer_comment is not None:
            exc.reviewer_comment = reviewer_comment
        session.commit()


def record_finding_timeline(session, finding_id, event_type, actor, reason=None, diff=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(FindingTimeline(
        finding_id=finding_id,
        event_type=event_type,
        actor=actor or 'system',
        reason=reason,
        diff_json=json.dumps(diff) if diff is not None else None,
        ts=now_str,
    ))
    session.commit()


def get_finding_timeline(session, finding_id):
    rows = session.scalars(
        select(FindingTimeline).where(FindingTimeline.finding_id == finding_id).order_by(FindingTimeline.id.asc())
    ).all()
    return [
        {
            'id': r.id,
            'finding_id': r.finding_id,
            'event_type': r.event_type,
            'actor': r.actor,
            'reason': r.reason,
            'diff': json.loads(r.diff_json) if r.diff_json else None,
            'ts': r.ts,
        }
        for r in rows
    ]


def create_api_key(session, name, scopes, created_by):
    now_str = str(dt.datetime.now())[:19]
    raw_key = 'ivmrp_' + secrets.token_urlsafe(24)
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    key_id = 'KEY-' + secrets.token_hex(4).upper()
    prefix = raw_key[:12]
    session.add(ApiKey(
        key_id=key_id,
        name=name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes_json=json.dumps(scopes or ['ingest:write']),
        created_by=created_by or 'system',
        created_at=now_str,
    ))
    session.commit()
    return {
        'key_id': key_id,
        'name': name,
        'key_prefix': prefix,
        'api_key': raw_key,
        'scopes': scopes or ['ingest:write'],
        'created_by': created_by or 'system',
        'created_at': now_str,
    }


def list_api_keys(session):
    rows = session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return [
        {
            'key_id': r.key_id,
            'name': r.name,
            'key_prefix': r.key_prefix,
            'scopes': json.loads(r.scopes_json),
            'created_by': r.created_by,
            'created_at': r.created_at,
            'last_used_at': r.last_used_at,
            'revoked_at': r.revoked_at,
        }
        for r in rows
    ]


def verify_api_key(session, raw_key, required_scope='ingest:write'):
    if not raw_key:
        return None
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
    if not row or row.revoked_at:
        return None
    scopes = json.loads(row.scopes_json)
    if required_scope and required_scope not in scopes and '*' not in scopes:
        return None
    row.last_used_at = str(dt.datetime.now())[:19]
    session.commit()
    return {'key_id': row.key_id, 'name': row.name, 'scopes': scopes, 'created_by': row.created_by}


def rotate_api_key(session, key_id, actor):
    old = session.get(ApiKey, key_id)
    if not old:
        return None
    old.revoked_at = str(dt.datetime.now())[:19]
    scopes = json.loads(old.scopes_json)
    session.commit()
    return create_api_key(session, old.name, scopes, actor or old.created_by)


def revoke_api_key(session, key_id):
    row = session.get(ApiKey, key_id)
    if not row:
        return False
    row.revoked_at = str(dt.datetime.now())[:19]
    session.commit()
    return True


def get_idempotent_ingest(session, idempotency_key):
    row = session.get(IngestIdempotency, idempotency_key)
    if not row:
        return None
    return json.loads(row.response_json)


def save_idempotent_ingest(session, idempotency_key, source_slug, job_id, response_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(IngestIdempotency).values(
        idempotency_key=idempotency_key,
        source_slug=source_slug,
        job_id=job_id,
        response_json=json.dumps(response_dict),
        created_at=now_str,
    ).on_conflict_do_nothing(index_elements=['idempotency_key'])
    session.execute(stmt)
    session.commit()


def _connector_public_dict(r):
    return {
        'connector_id': r.connector_id,
        'connector_type': r.connector_type,
        'name': r.name,
        'url': r.url,
        'auth_type': r.auth_type,
        'schedule': r.schedule,
        'mapping': json.loads(r.mapping_json) if r.mapping_json else {},
        'has_secret': bool(r.encrypted_secret),
        'secret_masked': '****' if r.encrypted_secret else None,
        'extra_config': json.loads(r.extra_config_json) if r.extra_config_json else {},
        'enabled': bool(r.enabled),
        'last_run_at': r.last_run_at,
        'last_status': r.last_status,
        'last_error': r.last_error,
        'created_at': r.created_at,
    }


def list_connectors(session):
    rows = session.scalars(select(ConnectorConfig).order_by(ConnectorConfig.created_at.desc())).all()
    return [_connector_public_dict(r) for r in rows]


def get_connector(session, connector_id, include_secret=False):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return None
    d = _connector_public_dict(r)
    if include_secret:
        d['secret'] = decrypt_secret(r.encrypted_secret) if r.encrypted_secret else ''
    return d


def upsert_connector(session, cfg):
    now_str = str(dt.datetime.now())[:19]
    existing = session.get(ConnectorConfig, cfg['connector_id'])
    enc_sec = existing.encrypted_secret if existing else None
    if cfg.get('secret'):
        enc_sec = encrypt_secret(cfg['secret'])
    stmt = pg_insert(ConnectorConfig).values(
        connector_id=cfg['connector_id'],
        connector_type=cfg['connector_type'],
        name=cfg['name'],
        url=cfg.get('url'),
        auth_type=cfg.get('auth_type') or 'token',
        schedule=cfg.get('schedule'),
        mapping_json=json.dumps(cfg.get('mapping') or {}),
        encrypted_secret=enc_sec,
        extra_config_json=json.dumps(cfg.get('extra_config') or {}),
        enabled=bool(cfg.get('enabled', True)),
        created_at=now_str,
    ).on_conflict_do_update(
        index_elements=['connector_id'],
        set_=dict(
            connector_type=cfg['connector_type'],
            name=cfg['name'],
            url=cfg.get('url'),
            auth_type=cfg.get('auth_type') or 'token',
            schedule=cfg.get('schedule'),
            mapping_json=json.dumps(cfg.get('mapping') or {}),
            encrypted_secret=enc_sec,
            extra_config_json=json.dumps(cfg.get('extra_config') or {}),
            enabled=bool(cfg.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()
    return get_connector(session, cfg['connector_id'], include_secret=False)


def update_connector_status(session, connector_id, status, error=None):
    r = session.get(ConnectorConfig, connector_id)
    if r:
        r.last_run_at = str(dt.datetime.now())[:19]
        r.last_status = status
        r.last_error = error
        session.commit()


def delete_connector(session, connector_id):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return False
    session.delete(r)
    session.commit()
    return True


def list_external_tickets(session):
    rows = session.scalars(select(ExternalTicket).order_by(ExternalTicket.updated_at.desc())).all()
    return [
        {
            'ticket_key': r.ticket_key,
            'key': r.ticket_key,
            'task_id': r.task_id,
            'provider': r.provider,
            'project_or_group': r.project_or_group,
            'summary': r.summary,
            'status': r.external_status,
            'external_status': r.external_status,
            'sync_status': r.sync_status,
            'retry_count': r.retry_count,
            'next_retry_at': r.next_retry_at,
            'last_error': r.last_error,
            'created_at': r.created_at,
            'updated_at': r.updated_at,
        }
        for r in rows
    ]


def get_external_ticket_by_key(session, ticket_key):
    return session.get(ExternalTicket, ticket_key)


def get_external_ticket_by_task(session, task_id):
    return session.scalar(select(ExternalTicket).where(ExternalTicket.task_id == task_id))


def upsert_external_ticket(session, t_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(ExternalTicket).values(
        ticket_key=t_dict['ticket_key'],
        task_id=t_dict['task_id'],
        provider=t_dict['provider'],
        project_or_group=t_dict.get('project_or_group'),
        summary=t_dict['summary'],
        external_status=t_dict['external_status'],
        sync_status=t_dict.get('sync_status', 'SYNCED'),
        retry_count=int(t_dict.get('retry_count', 0)),
        next_retry_at=t_dict.get('next_retry_at'),
        last_error=t_dict.get('last_error'),
        created_at=now_str,
        updated_at=now_str,
    ).on_conflict_do_update(
        index_elements=['task_id'],
        set_=dict(
            ticket_key=t_dict['ticket_key'],
            provider=t_dict['provider'],
            project_or_group=t_dict.get('project_or_group'),
            summary=t_dict['summary'],
            external_status=t_dict['external_status'],
            sync_status=t_dict.get('sync_status', 'SYNCED'),
            retry_count=int(t_dict.get('retry_count', 0)),
            next_retry_at=t_dict.get('next_retry_at'),
            last_error=t_dict.get('last_error'),
            updated_at=now_str,
        ),
    )
    session.execute(stmt)
    task = session.get(Task, t_dict['task_id'])
    if task:
        task.ticket_key = t_dict['ticket_key']
    session.commit()


def log_notification(session, channel_id, channel_type, event_type, recipient, payload, status, error=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(NotificationLog(
        channel_id=channel_id,
        channel_type=channel_type,
        event_type=event_type,
        recipient=recipient,
        payload_json=json.dumps(payload),
        status=status,
        error=error,
        created_at=now_str,
    ))
    session.commit()


def list_notification_logs(session, limit=100):
    rows = session.scalars(select(NotificationLog).order_by(NotificationLog.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'channel_id': r.channel_id,
            'channel_type': r.channel_type,
            'event_type': r.event_type,
            'recipient': r.recipient,
            'payload': json.loads(r.payload_json),
            'status': r.status,
            'error': r.error,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def save_risk_snapshot(session, snap):
    now_str = str(dt.datetime.now())[:19]
    row = RiskSnapshot(
        snapshot_date=snap['snapshot_date'],
        total_risk=float(snap['total_risk']),
        exposed_risk=float(snap['exposed_risk']),
        per_bu_json=json.dumps(snap['per_bu']),
        per_service_json=json.dumps(snap['per_service']),
        urgency_mix_json=json.dumps(snap['urgency_mix']),
        attack_paths_count=int(snap.get('attack_paths_count', 0)),
        is_synthetic=bool(snap.get('is_synthetic', False)),
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return row.id


def list_risk_snapshots(session, limit=60):
    rows = session.scalars(select(RiskSnapshot).order_by(RiskSnapshot.snapshot_date.asc(), RiskSnapshot.id.asc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'snapshot_date': r.snapshot_date,
            'total_risk': float(r.total_risk),
            'exposed_risk': float(r.exposed_risk),
            'per_bu': json.loads(r.per_bu_json),
            'per_service': json.loads(r.per_service_json),
            'urgency_mix': json.loads(r.urgency_mix_json),
            'attack_paths_count': r.attack_paths_count,
            'is_synthetic': bool(r.is_synthetic),
            'label': 'synthetic demo history' if r.is_synthetic else 'live snapshot',
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_feed_metadata(session, feed_name, source, records_count, status='ok'):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(FeedMetadata).values(
        feed_name=feed_name,
        source=source,
        refreshed_at=now_str,
        records_count=int(records_count),
        status=status,
    ).on_conflict_do_update(
        index_elements=['feed_name'],
        set_=dict(source=source, refreshed_at=now_str, records_count=int(records_count), status=status),
    )
    session.execute(stmt)
    session.commit()


def list_feed_metadata(session):
    rows = session.scalars(select(FeedMetadata).order_by(FeedMetadata.feed_name.asc())).all()
    return [
        {
            'feed_name': r.feed_name,
            'source': r.source,
            'refreshed_at': r.refreshed_at,
            'records_count': r.records_count,
            'status': r.status,
        }
        for r in rows
    ]


def upsert_epss_batch(session, epss_dict):
    for cve_id, score in epss_dict.items():
        stmt = pg_insert(IntelEpss).values(cve_id=cve_id, score=float(score)).on_conflict_do_update(
            index_elements=['cve_id'],
            set_=dict(score=float(score)),
        )
        session.execute(stmt)
    session.commit()
    return len(epss_dict)


def upsert_relationship(session, rel):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(AssetRelationship).values(
        source_asset_id=rel['source_asset_id'],
        target_asset_id=rel['target_asset_id'],
        edge_type=rel.get('edge_type') or 'network_reachable',
        direction=rel.get('direction') or 'directed',
        protocol=rel.get('protocol'),
        port=rel.get('port'),
        source=rel.get('source') or 'manual',
        confidence=float(rel.get('confidence', 1.0)),
        created_at=rel.get('created_at') or now_str,
    ).on_conflict_do_update(
        index_elements=['source_asset_id', 'target_asset_id'],
        set_=dict(
            edge_type=rel.get('edge_type') or 'network_reachable',
            direction=rel.get('direction') or 'directed',
            protocol=rel.get('protocol'),
            port=rel.get('port'),
            source=rel.get('source') or 'manual',
            confidence=float(rel.get('confidence', 1.0)),
        ),
    )
    session.execute(stmt)
    session.commit()


def delete_relationship(session, source_asset_id, target_asset_id):
    row = session.get(AssetRelationship, (source_asset_id, target_asset_id))
    if not row:
        return False
    session.delete(row)
    session.commit()
    return True


def get_arbac_rules(session):
    rows = session.scalars(select(ArbacRule)).all()
    return [
        {
            'rule_id': r.rule_id,
            'rule_type': r.rule_type,
            'admin_role': r.admin_role,
            'precondition': r.precondition,
            'target_role': r.target_role,
            'asset_id': r.asset_id,
            'required_finding_category': r.required_finding_category,
            'confidence': float(r.confidence),
        }
        for r in rows
    ]


def get_ownership_rules(session):
    rows = session.scalars(select(OwnershipRule).order_by(OwnershipRule.priority.asc(), OwnershipRule.rule_id.asc())).all()
    return [
        {
            'rule_id': r.rule_id,
            'priority': r.priority,
            'asset_tag': r.asset_tag,
            'business_unit': r.business_unit,
            'asset_type': r.asset_type,
            'category': r.category,
            'environment': r.environment,
            'team': r.team,
            'individual': r.individual,
            'enabled': bool(r.enabled),
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_ownership_rule(session, rule):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(OwnershipRule).values(
        rule_id=rule['rule_id'],
        priority=int(rule.get('priority', 100)),
        asset_tag=rule.get('asset_tag'),
        business_unit=rule.get('business_unit'),
        asset_type=rule.get('asset_type'),
        category=rule.get('category'),
        environment=rule.get('environment'),
        team=rule['team'],
        individual=rule.get('individual'),
        enabled=bool(rule.get('enabled', True)),
        created_at=rule.get('created_at') or now_str,
    ).on_conflict_do_update(
        index_elements=['rule_id'],
        set_=dict(
            priority=int(rule.get('priority', 100)),
            asset_tag=rule.get('asset_tag'),
            business_unit=rule.get('business_unit'),
            asset_type=rule.get('asset_type'),
            category=rule.get('category'),
            environment=rule.get('environment'),
            team=rule['team'],
            individual=rule.get('individual'),
            enabled=bool(rule.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()


def delete_ownership_rule(session, rule_id):
    row = session.get(OwnershipRule, rule_id)
    if not row:
        return False
    session.delete(row)
    session.commit()
    return True


def get_reassignment_history(session, task_id=None):
    stmt = select(ReassignmentHistory).order_by(ReassignmentHistory.id.desc())
    if task_id:
        stmt = stmt.where(ReassignmentHistory.task_id == task_id)
    rows = session.scalars(stmt).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'old_team': r.old_team,
            'new_team': r.new_team,
            'old_owner': r.old_owner,
            'new_owner': r.new_owner,
            'reason': r.reason,
            'actor': r.actor,
            'ts': r.ts,
        }
        for r in rows
    ]


def add_task_note(session, task_id, finding_id, author, note, old_status=None, new_status=None, evidence_link=None, attachment_ref=None):
    now_str = str(dt.datetime.now())[:19]
    row = TaskNote(
        task_id=task_id,
        finding_id=finding_id,
        author=author or 'system',
        old_status=old_status,
        new_status=new_status,
        note=note,
        evidence_link=evidence_link,
        attachment_ref=attachment_ref,
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return {
        'id': row.id,
        'task_id': row.task_id,
        'finding_id': row.finding_id,
        'author': row.author,
        'old_status': row.old_status,
        'new_status': row.new_status,
        'note': row.note,
        'evidence_link': row.evidence_link,
        'attachment_ref': row.attachment_ref,
        'created_at': row.created_at,
    }


def get_task_notes(session, task_id):
    rows = session.scalars(select(TaskNote).where(TaskNote.task_id == task_id).order_by(TaskNote.id.asc())).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'author': r.author,
            'old_status': r.old_status,
            'new_status': r.new_status,
            'note': r.note,
            'evidence_link': r.evidence_link,
            'attachment_ref': r.attachment_ref,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def pause_sla_for_finding(session, finding_id, paused_at):
    t = session.scalar(select(Task).where(Task.finding_id == finding_id))
    if t and not t.sla_paused_at:
        t.sla_paused_at = paused_at
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def resume_paused_sla_task(session, task_id, paused_days, resumed_at):
    t = session.get(Task, task_id)
    if t and t.sla_paused_at:
        new_due = dt.date.fromisoformat(t.due_date) + dt.timedelta(days=max(0, int(paused_days)))
        t.due_date = str(new_due)
        t.sla_paused_days = int(t.sla_paused_days or 0) + max(0, int(paused_days))
        t.sla_paused_at = None
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def get_sla_escalation_rules(session):
    rows = session.scalars(select(SlaEscalationRule).order_by(SlaEscalationRule.delay_days.asc())).all()
    if not rows:
        return [
            {'level': 'due_date_passed', 'delay_days': 0, 'target_role': 'team-lead'},
            {'level': 'vulnerability_manager', 'delay_days': 3, 'target_role': 'vulnerability-manager'},
            {'level': 'ciso', 'delay_days': 7, 'target_role': 'ciso'},
        ]
    return [{'level': r.level, 'delay_days': r.delay_days, 'target_role': r.target_role} for r in rows]


def upsert_sla_escalation_rule(session, level, delay_days, target_role):
    stmt = pg_insert(SlaEscalationRule).values(
        level=level, delay_days=int(delay_days), target_role=target_role
    ).on_conflict_do_update(
        index_elements=['level'],
        set_=dict(delay_days=int(delay_days), target_role=target_role),
    )
    session.execute(stmt)
    session.commit()


def record_sla_breach_event(session, task_id, finding_id, fix_team, urgency, escalation_level, escalated_to, days_overdue):
    now_str = str(dt.datetime.now())[:19]
    session.add(SlaBreachEvent(
        task_id=task_id,
        finding_id=finding_id,
        fix_team=fix_team,
        urgency=urgency,
        escalation_level=escalation_level,
        escalated_to=escalated_to,
        days_overdue=int(days_overdue),
        created_at=now_str,
    ))
    session.commit()


def get_sla_breach_events(session, limit=100):
    rows = session.scalars(select(SlaBreachEvent).order_by(SlaBreachEvent.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'fix_team': r.fix_team,
            'urgency': r.urgency,
            'escalation_level': r.escalation_level,
            'escalated_to': r.escalated_to,
            'days_overdue': r.days_overdue,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def update_exception_reminder_stage(session, exception_id, stage):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.reminder_stage = int(stage)
        session.commit()


def update_exception_approvals(session, exception_id, approvals, reviewer_comment=None):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.approvals_json = json.dumps(approvals)
        if reviewer_comment is not None:
            exc.reviewer_comment = reviewer_comment
        session.commit()


def record_finding_timeline(session, finding_id, event_type, actor, reason=None, diff=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(FindingTimeline(
        finding_id=finding_id,
        event_type=event_type,
        actor=actor or 'system',
        reason=reason,
        diff_json=json.dumps(diff) if diff is not None else None,
        ts=now_str,
    ))
    session.commit()


def get_finding_timeline(session, finding_id):
    rows = session.scalars(
        select(FindingTimeline).where(FindingTimeline.finding_id == finding_id).order_by(FindingTimeline.id.asc())
    ).all()
    return [
        {
            'id': r.id,
            'finding_id': r.finding_id,
            'event_type': r.event_type,
            'actor': r.actor,
            'reason': r.reason,
            'diff': json.loads(r.diff_json) if r.diff_json else None,
            'ts': r.ts,
        }
        for r in rows
    ]


def create_api_key(session, name, scopes, created_by):
    now_str = str(dt.datetime.now())[:19]
    raw_key = 'ivmrp_' + secrets.token_urlsafe(24)
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    key_id = 'KEY-' + secrets.token_hex(4).upper()
    prefix = raw_key[:12]
    session.add(ApiKey(
        key_id=key_id,
        name=name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes_json=json.dumps(scopes or ['ingest:write']),
        created_by=created_by or 'system',
        created_at=now_str,
    ))
    session.commit()
    return {
        'key_id': key_id,
        'name': name,
        'key_prefix': prefix,
        'api_key': raw_key,
        'scopes': scopes or ['ingest:write'],
        'created_by': created_by or 'system',
        'created_at': now_str,
    }


def list_api_keys(session):
    rows = session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return [
        {
            'key_id': r.key_id,
            'name': r.name,
            'key_prefix': r.key_prefix,
            'scopes': json.loads(r.scopes_json),
            'created_by': r.created_by,
            'created_at': r.created_at,
            'last_used_at': r.last_used_at,
            'revoked_at': r.revoked_at,
        }
        for r in rows
    ]


def verify_api_key(session, raw_key, required_scope='ingest:write'):
    if not raw_key:
        return None
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
    if not row or row.revoked_at:
        return None
    scopes = json.loads(row.scopes_json)
    if required_scope and required_scope not in scopes and '*' not in scopes:
        return None
    row.last_used_at = str(dt.datetime.now())[:19]
    session.commit()
    return {'key_id': row.key_id, 'name': row.name, 'scopes': scopes, 'created_by': row.created_by}


def rotate_api_key(session, key_id, actor):
    old = session.get(ApiKey, key_id)
    if not old:
        return None
    old.revoked_at = str(dt.datetime.now())[:19]
    scopes = json.loads(old.scopes_json)
    session.commit()
    return create_api_key(session, old.name, scopes, actor or old.created_by)


def revoke_api_key(session, key_id):
    row = session.get(ApiKey, key_id)
    if not row:
        return False
    row.revoked_at = str(dt.datetime.now())[:19]
    session.commit()
    return True


def get_idempotent_ingest(session, idempotency_key):
    row = session.get(IngestIdempotency, idempotency_key)
    if not row:
        return None
    return json.loads(row.response_json)


def save_idempotent_ingest(session, idempotency_key, source_slug, job_id, response_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(IngestIdempotency).values(
        idempotency_key=idempotency_key,
        source_slug=source_slug,
        job_id=job_id,
        response_json=json.dumps(response_dict),
        created_at=now_str,
    ).on_conflict_do_nothing(index_elements=['idempotency_key'])
    session.execute(stmt)
    session.commit()


def _connector_public_dict(r):
    return {
        'connector_id': r.connector_id,
        'connector_type': r.connector_type,
        'name': r.name,
        'url': r.url,
        'auth_type': r.auth_type,
        'schedule': r.schedule,
        'mapping': json.loads(r.mapping_json) if r.mapping_json else {},
        'has_secret': bool(r.encrypted_secret),
        'secret_masked': '****' if r.encrypted_secret else None,
        'extra_config': json.loads(r.extra_config_json) if r.extra_config_json else {},
        'enabled': bool(r.enabled),
        'last_run_at': r.last_run_at,
        'last_status': r.last_status,
        'last_error': r.last_error,
        'created_at': r.created_at,
    }


def list_connectors(session):
    rows = session.scalars(select(ConnectorConfig).order_by(ConnectorConfig.created_at.desc())).all()
    return [_connector_public_dict(r) for r in rows]


def get_connector(session, connector_id, include_secret=False):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return None
    d = _connector_public_dict(r)
    if include_secret:
        d['secret'] = decrypt_secret(r.encrypted_secret) if r.encrypted_secret else ''
    return d


def upsert_connector(session, cfg):
    now_str = str(dt.datetime.now())[:19]
    existing = session.get(ConnectorConfig, cfg['connector_id'])
    enc_sec = existing.encrypted_secret if existing else None
    if cfg.get('secret'):
        enc_sec = encrypt_secret(cfg['secret'])
    stmt = pg_insert(ConnectorConfig).values(
        connector_id=cfg['connector_id'],
        connector_type=cfg['connector_type'],
        name=cfg['name'],
        url=cfg.get('url'),
        auth_type=cfg.get('auth_type') or 'token',
        schedule=cfg.get('schedule'),
        mapping_json=json.dumps(cfg.get('mapping') or {}),
        encrypted_secret=enc_sec,
        extra_config_json=json.dumps(cfg.get('extra_config') or {}),
        enabled=bool(cfg.get('enabled', True)),
        created_at=now_str,
    ).on_conflict_do_update(
        index_elements=['connector_id'],
        set_=dict(
            connector_type=cfg['connector_type'],
            name=cfg['name'],
            url=cfg.get('url'),
            auth_type=cfg.get('auth_type') or 'token',
            schedule=cfg.get('schedule'),
            mapping_json=json.dumps(cfg.get('mapping') or {}),
            encrypted_secret=enc_sec,
            extra_config_json=json.dumps(cfg.get('extra_config') or {}),
            enabled=bool(cfg.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()
    return get_connector(session, cfg['connector_id'], include_secret=False)


def update_connector_status(session, connector_id, status, error=None):
    r = session.get(ConnectorConfig, connector_id)
    if r:
        r.last_run_at = str(dt.datetime.now())[:19]
        r.last_status = status
        r.last_error = error
        session.commit()


def delete_connector(session, connector_id):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return False
    session.delete(r)
    session.commit()
    return True


def list_external_tickets(session):
    rows = session.scalars(select(ExternalTicket).order_by(ExternalTicket.updated_at.desc())).all()
    return [
        {
            'ticket_key': r.ticket_key,
            'key': r.ticket_key,
            'task_id': r.task_id,
            'provider': r.provider,
            'project_or_group': r.project_or_group,
            'summary': r.summary,
            'status': r.external_status,
            'external_status': r.external_status,
            'sync_status': r.sync_status,
            'retry_count': r.retry_count,
            'next_retry_at': r.next_retry_at,
            'last_error': r.last_error,
            'created_at': r.created_at,
            'updated_at': r.updated_at,
        }
        for r in rows
    ]


def get_external_ticket_by_key(session, ticket_key):
    return session.get(ExternalTicket, ticket_key)


def get_external_ticket_by_task(session, task_id):
    return session.scalar(select(ExternalTicket).where(ExternalTicket.task_id == task_id))


def upsert_external_ticket(session, t_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(ExternalTicket).values(
        ticket_key=t_dict['ticket_key'],
        task_id=t_dict['task_id'],
        provider=t_dict['provider'],
        project_or_group=t_dict.get('project_or_group'),
        summary=t_dict['summary'],
        external_status=t_dict['external_status'],
        sync_status=t_dict.get('sync_status', 'SYNCED'),
        retry_count=int(t_dict.get('retry_count', 0)),
        next_retry_at=t_dict.get('next_retry_at'),
        last_error=t_dict.get('last_error'),
        created_at=now_str,
        updated_at=now_str,
    ).on_conflict_do_update(
        index_elements=['task_id'],
        set_=dict(
            ticket_key=t_dict['ticket_key'],
            provider=t_dict['provider'],
            project_or_group=t_dict.get('project_or_group'),
            summary=t_dict['summary'],
            external_status=t_dict['external_status'],
            sync_status=t_dict.get('sync_status', 'SYNCED'),
            retry_count=int(t_dict.get('retry_count', 0)),
            next_retry_at=t_dict.get('next_retry_at'),
            last_error=t_dict.get('last_error'),
            updated_at=now_str,
        ),
    )
    session.execute(stmt)
    task = session.get(Task, t_dict['task_id'])
    if task:
        task.ticket_key = t_dict['ticket_key']
    session.commit()


def log_notification(session, channel_id, channel_type, event_type, recipient, payload, status, error=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(NotificationLog(
        channel_id=channel_id,
        channel_type=channel_type,
        event_type=event_type,
        recipient=recipient,
        payload_json=json.dumps(payload),
        status=status,
        error=error,
        created_at=now_str,
    ))
    session.commit()


def list_notification_logs(session, limit=100):
    rows = session.scalars(select(NotificationLog).order_by(NotificationLog.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'channel_id': r.channel_id,
            'channel_type': r.channel_type,
            'event_type': r.event_type,
            'recipient': r.recipient,
            'payload': json.loads(r.payload_json),
            'status': r.status,
            'error': r.error,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def save_risk_snapshot(session, snap):
    now_str = str(dt.datetime.now())[:19]
    row = RiskSnapshot(
        snapshot_date=snap['snapshot_date'],
        total_risk=float(snap['total_risk']),
        exposed_risk=float(snap['exposed_risk']),
        per_bu_json=json.dumps(snap['per_bu']),
        per_service_json=json.dumps(snap['per_service']),
        urgency_mix_json=json.dumps(snap['urgency_mix']),
        attack_paths_count=int(snap.get('attack_paths_count', 0)),
        is_synthetic=bool(snap.get('is_synthetic', False)),
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return row.id


def list_risk_snapshots(session, limit=60):
    rows = session.scalars(select(RiskSnapshot).order_by(RiskSnapshot.snapshot_date.asc(), RiskSnapshot.id.asc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'snapshot_date': r.snapshot_date,
            'total_risk': float(r.total_risk),
            'exposed_risk': float(r.exposed_risk),
            'per_bu': json.loads(r.per_bu_json),
            'per_service': json.loads(r.per_service_json),
            'urgency_mix': json.loads(r.urgency_mix_json),
            'attack_paths_count': r.attack_paths_count,
            'is_synthetic': bool(r.is_synthetic),
            'label': 'synthetic demo history' if r.is_synthetic else 'live snapshot',
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_feed_metadata(session, feed_name, source, records_count, status='ok'):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(FeedMetadata).values(
        feed_name=feed_name,
        source=source,
        refreshed_at=now_str,
        records_count=int(records_count),
        status=status,
    ).on_conflict_do_update(
        index_elements=['feed_name'],
        set_=dict(source=source, refreshed_at=now_str, records_count=int(records_count), status=status),
    )
    session.execute(stmt)
    session.commit()


def list_feed_metadata(session):
    rows = session.scalars(select(FeedMetadata).order_by(FeedMetadata.feed_name.asc())).all()
    return [
        {
            'feed_name': r.feed_name,
            'source': r.source,
            'refreshed_at': r.refreshed_at,
            'records_count': r.records_count,
            'status': r.status,
        }
        for r in rows
    ]


def upsert_epss_batch(session, epss_dict):
    for cve_id, score in epss_dict.items():
        stmt = pg_insert(IntelEpss).values(cve_id=cve_id, score=float(score)).on_conflict_do_update(
            index_elements=['cve_id'],
            set_=dict(score=float(score)),
        )
        session.execute(stmt)
    session.commit()
    return len(epss_dict)


def upsert_arbac_rule(session, rule):
    stmt = pg_insert(ArbacRule).values(
        rule_id=rule['rule_id'],
        rule_type=rule['rule_type'],
        admin_role=rule.get('admin_role'),
        precondition=rule.get('precondition'),
        target_role=rule['target_role'],
        asset_id=rule.get('asset_id'),
        required_finding_category=rule.get('required_finding_category'),
        confidence=float(rule.get('confidence', 1.0)),
    ).on_conflict_do_update(
        index_elements=['rule_id'],
        set_=dict(
            rule_type=rule['rule_type'],
            admin_role=rule.get('admin_role'),
            precondition=rule.get('precondition'),
            target_role=rule['target_role'],
            asset_id=rule.get('asset_id'),
            required_finding_category=rule.get('required_finding_category'),
            confidence=float(rule.get('confidence', 1.0)),
        ),
    )
    session.execute(stmt)
    session.commit()


def delete_arbac_rule(session, rule_id):
    row = session.get(ArbacRule, rule_id)
    if not row:
        return False
    session.delete(row)
    session.commit()
    return True


def save_attack_path_snapshot(session, trigger, detailed_paths, choke_points, arbac_patterns):
    now_str = str(dt.datetime.now())[:19]
    snap = AttackPathSnapshot(
        computed_at=now_str,
        trigger=trigger,
        paths_count=len(detailed_paths),
        arbac_patterns_count=len(arbac_patterns),
        choke_points_json=json.dumps(choke_points),
        paths_json=json.dumps(detailed_paths),
        arbac_patterns_json=json.dumps(arbac_patterns),
    )
    session.add(snap)
    session.commit()
    return {
        'id': snap.id,
        'computed_at': snap.computed_at,
        'trigger': snap.trigger,
        'paths_count': snap.paths_count,
        'arbac_patterns_count': snap.arbac_patterns_count,
    }


def get_latest_attack_path_snapshot(session):
    row = session.scalar(select(AttackPathSnapshot).order_by(AttackPathSnapshot.id.desc()).limit(1))
    if not row:
        return None
    return {
        'id': row.id,
        'computed_at': row.computed_at,
        'trigger': row.trigger,
        'paths_count': row.paths_count,
        'arbac_patterns_count': row.arbac_patterns_count,
        'choke_points': json.loads(row.choke_points_json),
        'paths': json.loads(row.paths_json),
        'arbac_patterns': json.loads(row.arbac_patterns_json),
    }


def list_attack_path_snapshots(session, limit=20):
    rows = session.scalars(select(AttackPathSnapshot).order_by(AttackPathSnapshot.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'computed_at': r.computed_at,
            'trigger': r.trigger,
            'paths_count': r.paths_count,
            'arbac_patterns_count': r.arbac_patterns_count,
        }
        for r in rows
    ]


def get_ownership_rules(session):
    rows = session.scalars(select(OwnershipRule).order_by(OwnershipRule.priority.asc(), OwnershipRule.rule_id.asc())).all()
    return [
        {
            'rule_id': r.rule_id,
            'priority': r.priority,
            'asset_tag': r.asset_tag,
            'business_unit': r.business_unit,
            'asset_type': r.asset_type,
            'category': r.category,
            'environment': r.environment,
            'team': r.team,
            'individual': r.individual,
            'enabled': bool(r.enabled),
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_ownership_rule(session, rule):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(OwnershipRule).values(
        rule_id=rule['rule_id'],
        priority=int(rule.get('priority', 100)),
        asset_tag=rule.get('asset_tag'),
        business_unit=rule.get('business_unit'),
        asset_type=rule.get('asset_type'),
        category=rule.get('category'),
        environment=rule.get('environment'),
        team=rule['team'],
        individual=rule.get('individual'),
        enabled=bool(rule.get('enabled', True)),
        created_at=rule.get('created_at') or now_str,
    ).on_conflict_do_update(
        index_elements=['rule_id'],
        set_=dict(
            priority=int(rule.get('priority', 100)),
            asset_tag=rule.get('asset_tag'),
            business_unit=rule.get('business_unit'),
            asset_type=rule.get('asset_type'),
            category=rule.get('category'),
            environment=rule.get('environment'),
            team=rule['team'],
            individual=rule.get('individual'),
            enabled=bool(rule.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()


def delete_ownership_rule(session, rule_id):
    row = session.get(OwnershipRule, rule_id)
    if not row:
        return False
    session.delete(row)
    session.commit()
    return True


def get_reassignment_history(session, task_id=None):
    stmt = select(ReassignmentHistory).order_by(ReassignmentHistory.id.desc())
    if task_id:
        stmt = stmt.where(ReassignmentHistory.task_id == task_id)
    rows = session.scalars(stmt).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'old_team': r.old_team,
            'new_team': r.new_team,
            'old_owner': r.old_owner,
            'new_owner': r.new_owner,
            'reason': r.reason,
            'actor': r.actor,
            'ts': r.ts,
        }
        for r in rows
    ]


def add_task_note(session, task_id, finding_id, author, note, old_status=None, new_status=None, evidence_link=None, attachment_ref=None):
    now_str = str(dt.datetime.now())[:19]
    row = TaskNote(
        task_id=task_id,
        finding_id=finding_id,
        author=author or 'system',
        old_status=old_status,
        new_status=new_status,
        note=note,
        evidence_link=evidence_link,
        attachment_ref=attachment_ref,
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return {
        'id': row.id,
        'task_id': row.task_id,
        'finding_id': row.finding_id,
        'author': row.author,
        'old_status': row.old_status,
        'new_status': row.new_status,
        'note': row.note,
        'evidence_link': row.evidence_link,
        'attachment_ref': row.attachment_ref,
        'created_at': row.created_at,
    }


def get_task_notes(session, task_id):
    rows = session.scalars(select(TaskNote).where(TaskNote.task_id == task_id).order_by(TaskNote.id.asc())).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'author': r.author,
            'old_status': r.old_status,
            'new_status': r.new_status,
            'note': r.note,
            'evidence_link': r.evidence_link,
            'attachment_ref': r.attachment_ref,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def pause_sla_for_finding(session, finding_id, paused_at):
    t = session.scalar(select(Task).where(Task.finding_id == finding_id))
    if t and not t.sla_paused_at:
        t.sla_paused_at = paused_at
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def resume_paused_sla_task(session, task_id, paused_days, resumed_at):
    t = session.get(Task, task_id)
    if t and t.sla_paused_at:
        new_due = dt.date.fromisoformat(t.due_date) + dt.timedelta(days=max(0, int(paused_days)))
        t.due_date = str(new_due)
        t.sla_paused_days = int(t.sla_paused_days or 0) + max(0, int(paused_days))
        t.sla_paused_at = None
        t.updated_at = str(dt.datetime.now())[:19]
        session.commit()


def get_sla_escalation_rules(session):
    rows = session.scalars(select(SlaEscalationRule).order_by(SlaEscalationRule.delay_days.asc())).all()
    if not rows:
        return [
            {'level': 'due_date_passed', 'delay_days': 0, 'target_role': 'team-lead'},
            {'level': 'vulnerability_manager', 'delay_days': 3, 'target_role': 'vulnerability-manager'},
            {'level': 'ciso', 'delay_days': 7, 'target_role': 'ciso'},
        ]
    return [{'level': r.level, 'delay_days': r.delay_days, 'target_role': r.target_role} for r in rows]


def upsert_sla_escalation_rule(session, level, delay_days, target_role):
    stmt = pg_insert(SlaEscalationRule).values(
        level=level, delay_days=int(delay_days), target_role=target_role
    ).on_conflict_do_update(
        index_elements=['level'],
        set_=dict(delay_days=int(delay_days), target_role=target_role),
    )
    session.execute(stmt)
    session.commit()


def record_sla_breach_event(session, task_id, finding_id, fix_team, urgency, escalation_level, escalated_to, days_overdue):
    now_str = str(dt.datetime.now())[:19]
    session.add(SlaBreachEvent(
        task_id=task_id,
        finding_id=finding_id,
        fix_team=fix_team,
        urgency=urgency,
        escalation_level=escalation_level,
        escalated_to=escalated_to,
        days_overdue=int(days_overdue),
        created_at=now_str,
    ))
    session.commit()


def get_sla_breach_events(session, limit=100):
    rows = session.scalars(select(SlaBreachEvent).order_by(SlaBreachEvent.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'task_id': r.task_id,
            'finding_id': r.finding_id,
            'fix_team': r.fix_team,
            'urgency': r.urgency,
            'escalation_level': r.escalation_level,
            'escalated_to': r.escalated_to,
            'days_overdue': r.days_overdue,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def update_exception_reminder_stage(session, exception_id, stage):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.reminder_stage = int(stage)
        session.commit()


def update_exception_approvals(session, exception_id, approvals, reviewer_comment=None):
    exc = session.get(RiskException, exception_id)
    if exc:
        exc.approvals_json = json.dumps(approvals)
        if reviewer_comment is not None:
            exc.reviewer_comment = reviewer_comment
        session.commit()


def record_finding_timeline(session, finding_id, event_type, actor, reason=None, diff=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(FindingTimeline(
        finding_id=finding_id,
        event_type=event_type,
        actor=actor or 'system',
        reason=reason,
        diff_json=json.dumps(diff) if diff is not None else None,
        ts=now_str,
    ))
    session.commit()


def get_finding_timeline(session, finding_id):
    rows = session.scalars(
        select(FindingTimeline).where(FindingTimeline.finding_id == finding_id).order_by(FindingTimeline.id.asc())
    ).all()
    return [
        {
            'id': r.id,
            'finding_id': r.finding_id,
            'event_type': r.event_type,
            'actor': r.actor,
            'reason': r.reason,
            'diff': json.loads(r.diff_json) if r.diff_json else None,
            'ts': r.ts,
        }
        for r in rows
    ]


def create_api_key(session, name, scopes, created_by):
    now_str = str(dt.datetime.now())[:19]
    raw_key = 'ivmrp_' + secrets.token_urlsafe(24)
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    key_id = 'KEY-' + secrets.token_hex(4).upper()
    prefix = raw_key[:12]
    session.add(ApiKey(
        key_id=key_id,
        name=name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes_json=json.dumps(scopes or ['ingest:write']),
        created_by=created_by or 'system',
        created_at=now_str,
    ))
    session.commit()
    return {
        'key_id': key_id,
        'name': name,
        'key_prefix': prefix,
        'api_key': raw_key,
        'scopes': scopes or ['ingest:write'],
        'created_by': created_by or 'system',
        'created_at': now_str,
    }


def list_api_keys(session):
    rows = session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return [
        {
            'key_id': r.key_id,
            'name': r.name,
            'key_prefix': r.key_prefix,
            'scopes': json.loads(r.scopes_json),
            'created_by': r.created_by,
            'created_at': r.created_at,
            'last_used_at': r.last_used_at,
            'revoked_at': r.revoked_at,
        }
        for r in rows
    ]


def verify_api_key(session, raw_key, required_scope='ingest:write'):
    if not raw_key:
        return None
    key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
    if not row or row.revoked_at:
        return None
    scopes = json.loads(row.scopes_json)
    if required_scope and required_scope not in scopes and '*' not in scopes:
        return None
    row.last_used_at = str(dt.datetime.now())[:19]
    session.commit()
    return {'key_id': row.key_id, 'name': row.name, 'scopes': scopes, 'created_by': row.created_by}


def rotate_api_key(session, key_id, actor):
    old = session.get(ApiKey, key_id)
    if not old:
        return None
    old.revoked_at = str(dt.datetime.now())[:19]
    scopes = json.loads(old.scopes_json)
    session.commit()
    return create_api_key(session, old.name, scopes, actor or old.created_by)


def revoke_api_key(session, key_id):
    row = session.get(ApiKey, key_id)
    if not row:
        return False
    row.revoked_at = str(dt.datetime.now())[:19]
    session.commit()
    return True


def get_idempotent_ingest(session, idempotency_key):
    row = session.get(IngestIdempotency, idempotency_key)
    if not row:
        return None
    return json.loads(row.response_json)


def save_idempotent_ingest(session, idempotency_key, source_slug, job_id, response_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(IngestIdempotency).values(
        idempotency_key=idempotency_key,
        source_slug=source_slug,
        job_id=job_id,
        response_json=json.dumps(response_dict),
        created_at=now_str,
    ).on_conflict_do_nothing(index_elements=['idempotency_key'])
    session.execute(stmt)
    session.commit()


def _connector_public_dict(r):
    return {
        'connector_id': r.connector_id,
        'connector_type': r.connector_type,
        'name': r.name,
        'url': r.url,
        'auth_type': r.auth_type,
        'schedule': r.schedule,
        'mapping': json.loads(r.mapping_json) if r.mapping_json else {},
        'has_secret': bool(r.encrypted_secret),
        'secret_masked': '****' if r.encrypted_secret else None,
        'extra_config': json.loads(r.extra_config_json) if r.extra_config_json else {},
        'enabled': bool(r.enabled),
        'last_run_at': r.last_run_at,
        'last_status': r.last_status,
        'last_error': r.last_error,
        'created_at': r.created_at,
    }


def list_connectors(session):
    rows = session.scalars(select(ConnectorConfig).order_by(ConnectorConfig.created_at.desc())).all()
    return [_connector_public_dict(r) for r in rows]


def get_connector(session, connector_id, include_secret=False):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return None
    d = _connector_public_dict(r)
    if include_secret:
        d['secret'] = decrypt_secret(r.encrypted_secret) if r.encrypted_secret else ''
    return d


def upsert_connector(session, cfg):
    now_str = str(dt.datetime.now())[:19]
    existing = session.get(ConnectorConfig, cfg['connector_id'])
    enc_sec = existing.encrypted_secret if existing else None
    if cfg.get('secret'):
        enc_sec = encrypt_secret(cfg['secret'])
    stmt = pg_insert(ConnectorConfig).values(
        connector_id=cfg['connector_id'],
        connector_type=cfg['connector_type'],
        name=cfg['name'],
        url=cfg.get('url'),
        auth_type=cfg.get('auth_type') or 'token',
        schedule=cfg.get('schedule'),
        mapping_json=json.dumps(cfg.get('mapping') or {}),
        encrypted_secret=enc_sec,
        extra_config_json=json.dumps(cfg.get('extra_config') or {}),
        enabled=bool(cfg.get('enabled', True)),
        created_at=now_str,
    ).on_conflict_do_update(
        index_elements=['connector_id'],
        set_=dict(
            connector_type=cfg['connector_type'],
            name=cfg['name'],
            url=cfg.get('url'),
            auth_type=cfg.get('auth_type') or 'token',
            schedule=cfg.get('schedule'),
            mapping_json=json.dumps(cfg.get('mapping') or {}),
            encrypted_secret=enc_sec,
            extra_config_json=json.dumps(cfg.get('extra_config') or {}),
            enabled=bool(cfg.get('enabled', True)),
        ),
    )
    session.execute(stmt)
    session.commit()
    return get_connector(session, cfg['connector_id'], include_secret=False)


def update_connector_status(session, connector_id, status, error=None):
    r = session.get(ConnectorConfig, connector_id)
    if r:
        r.last_run_at = str(dt.datetime.now())[:19]
        r.last_status = status
        r.last_error = error
        session.commit()


def delete_connector(session, connector_id):
    r = session.get(ConnectorConfig, connector_id)
    if not r:
        return False
    session.delete(r)
    session.commit()
    return True


def list_external_tickets(session):
    rows = session.scalars(select(ExternalTicket).order_by(ExternalTicket.updated_at.desc())).all()
    return [
        {
            'ticket_key': r.ticket_key,
            'key': r.ticket_key,
            'task_id': r.task_id,
            'provider': r.provider,
            'project_or_group': r.project_or_group,
            'summary': r.summary,
            'status': r.external_status,
            'external_status': r.external_status,
            'sync_status': r.sync_status,
            'retry_count': r.retry_count,
            'next_retry_at': r.next_retry_at,
            'last_error': r.last_error,
            'created_at': r.created_at,
            'updated_at': r.updated_at,
        }
        for r in rows
    ]


def get_external_ticket_by_key(session, ticket_key):
    return session.get(ExternalTicket, ticket_key)


def get_external_ticket_by_task(session, task_id):
    return session.scalar(select(ExternalTicket).where(ExternalTicket.task_id == task_id))


def upsert_external_ticket(session, t_dict):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(ExternalTicket).values(
        ticket_key=t_dict['ticket_key'],
        task_id=t_dict['task_id'],
        provider=t_dict['provider'],
        project_or_group=t_dict.get('project_or_group'),
        summary=t_dict['summary'],
        external_status=t_dict['external_status'],
        sync_status=t_dict.get('sync_status', 'SYNCED'),
        retry_count=int(t_dict.get('retry_count', 0)),
        next_retry_at=t_dict.get('next_retry_at'),
        last_error=t_dict.get('last_error'),
        created_at=now_str,
        updated_at=now_str,
    ).on_conflict_do_update(
        index_elements=['task_id'],
        set_=dict(
            ticket_key=t_dict['ticket_key'],
            provider=t_dict['provider'],
            project_or_group=t_dict.get('project_or_group'),
            summary=t_dict['summary'],
            external_status=t_dict['external_status'],
            sync_status=t_dict.get('sync_status', 'SYNCED'),
            retry_count=int(t_dict.get('retry_count', 0)),
            next_retry_at=t_dict.get('next_retry_at'),
            last_error=t_dict.get('last_error'),
            updated_at=now_str,
        ),
    )
    session.execute(stmt)
    task = session.get(Task, t_dict['task_id'])
    if task:
        task.ticket_key = t_dict['ticket_key']
    session.commit()


def log_notification(session, channel_id, channel_type, event_type, recipient, payload, status, error=None):
    now_str = str(dt.datetime.now())[:19]
    session.add(NotificationLog(
        channel_id=channel_id,
        channel_type=channel_type,
        event_type=event_type,
        recipient=recipient,
        payload_json=json.dumps(payload),
        status=status,
        error=error,
        created_at=now_str,
    ))
    session.commit()


def list_notification_logs(session, limit=100):
    rows = session.scalars(select(NotificationLog).order_by(NotificationLog.id.desc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'channel_id': r.channel_id,
            'channel_type': r.channel_type,
            'event_type': r.event_type,
            'recipient': r.recipient,
            'payload': json.loads(r.payload_json),
            'status': r.status,
            'error': r.error,
            'created_at': r.created_at,
        }
        for r in rows
    ]


def save_risk_snapshot(session, snap):
    now_str = str(dt.datetime.now())[:19]
    row = RiskSnapshot(
        snapshot_date=snap['snapshot_date'],
        total_risk=float(snap['total_risk']),
        exposed_risk=float(snap['exposed_risk']),
        per_bu_json=json.dumps(snap['per_bu']),
        per_service_json=json.dumps(snap['per_service']),
        urgency_mix_json=json.dumps(snap['urgency_mix']),
        attack_paths_count=int(snap.get('attack_paths_count', 0)),
        is_synthetic=bool(snap.get('is_synthetic', False)),
        created_at=now_str,
    )
    session.add(row)
    session.commit()
    return row.id


def list_risk_snapshots(session, limit=60):
    rows = session.scalars(select(RiskSnapshot).order_by(RiskSnapshot.snapshot_date.asc(), RiskSnapshot.id.asc()).limit(limit)).all()
    return [
        {
            'id': r.id,
            'snapshot_date': r.snapshot_date,
            'total_risk': float(r.total_risk),
            'exposed_risk': float(r.exposed_risk),
            'per_bu': json.loads(r.per_bu_json),
            'per_service': json.loads(r.per_service_json),
            'urgency_mix': json.loads(r.urgency_mix_json),
            'attack_paths_count': r.attack_paths_count,
            'is_synthetic': bool(r.is_synthetic),
            'label': 'synthetic demo history' if r.is_synthetic else 'live snapshot',
            'created_at': r.created_at,
        }
        for r in rows
    ]


def upsert_feed_metadata(session, feed_name, source, records_count, status='ok'):
    now_str = str(dt.datetime.now())[:19]
    stmt = pg_insert(FeedMetadata).values(
        feed_name=feed_name,
        source=source,
        refreshed_at=now_str,
        records_count=int(records_count),
        status=status,
    ).on_conflict_do_update(
        index_elements=['feed_name'],
        set_=dict(source=source, refreshed_at=now_str, records_count=int(records_count), status=status),
    )
    session.execute(stmt)
    session.commit()


def list_feed_metadata(session):
    rows = session.scalars(select(FeedMetadata).order_by(FeedMetadata.feed_name.asc())).all()
    return [
        {
            'feed_name': r.feed_name,
            'source': r.source,
            'refreshed_at': r.refreshed_at,
            'records_count': r.records_count,
            'status': r.status,
        }
        for r in rows
    ]


def upsert_epss_batch(session, epss_dict):
    for cve_id, score in epss_dict.items():
        stmt = pg_insert(IntelEpss).values(cve_id=cve_id, score=float(score)).on_conflict_do_update(
            index_elements=['cve_id'],
            set_=dict(score=float(score)),
        )
        session.execute(stmt)
    session.commit()
    return len(epss_dict)
