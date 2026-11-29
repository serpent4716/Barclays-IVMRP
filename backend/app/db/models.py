"""SQLAlchemy 2.0 ORM models for IVMRP PostgreSQL database."""
from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Asset(Base):
    __tablename__ = 'assets'

    asset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    asset_type: Mapped[str | None] = mapped_column(String(100))
    business_service: Mapped[str | None] = mapped_column(String(255))
    business_unit: Mapped[str | None] = mapped_column(String(255))
    owner: Mapped[str | None] = mapped_column(String(255))
    criticality: Mapped[str | None] = mapped_column(String(32))
    internet_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    customer_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    crown_jewel: Mapped[bool] = mapped_column(Boolean, default=False)
    sensitive_data: Mapped[bool] = mapped_column(Boolean, default=False)
    regulatory_relevance: Mapped[bool] = mapped_column(Boolean, default=False)
    environment: Mapped[str] = mapped_column(String(32), default='prod', nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64))
    aliases: Mapped[str | None] = mapped_column(Text)


class AssetRelationship(Base):
    __tablename__ = 'asset_relationships'

    source_asset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    target_asset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    edge_type: Mapped[str] = mapped_column(String(64), default='network_reachable', nullable=False)
    direction: Mapped[str] = mapped_column(String(32), default='directed', nullable=False)
    protocol: Mapped[str | None] = mapped_column(String(32))
    port: Mapped[int | None] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(32), default='manual', nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    created_at: Mapped[str | None] = mapped_column(String(32))


class IntelNvd(Base):
    __tablename__ = 'intel_nvd'

    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False)
    cwe: Mapped[str | None] = mapped_column(String(64))
    category: Mapped[str | None] = mapped_column(String(64))
    real_cve: Mapped[bool] = mapped_column(Boolean, default=True)
    pending_enrichment: Mapped[bool] = mapped_column(Boolean, default=False)


class IntelKev(Base):
    __tablename__ = 'intel_kev'

    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    known_ransomware_campaign_use: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class IntelEpss(Base):
    __tablename__ = 'intel_epss'

    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    score: Mapped[float] = mapped_column(Float, nullable=False)


class IntelWeight(Base):
    __tablename__ = 'intel_weights'

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    weight: Mapped[float] = mapped_column(Float, nullable=False)


class TeamRouting(Base):
    __tablename__ = 'teams_routing'

    category: Mapped[str] = mapped_column(String(64), primary_key=True)
    team: Mapped[str] = mapped_column(String(128), nullable=False)


class TeamDescription(Base):
    __tablename__ = 'teams_description'

    team: Mapped[str] = mapped_column(String(128), primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)


class TeamUrgency(Base):
    __tablename__ = 'teams_urgency'

    urgency: Mapped[str] = mapped_column(String(32), primary_key=True)
    sla_days: Mapped[int] = mapped_column(Integer, nullable=False)
    label: Mapped[str] = mapped_column(String(255), nullable=False)


class CategoryGuidance(Base):
    __tablename__ = 'category_guidance'

    category: Mapped[str] = mapped_column(String(64), primary_key=True)
    what: Mapped[str] = mapped_column(Text, nullable=False)
    fix: Mapped[str] = mapped_column(Text, nullable=False)


class AiPrompt(Base):
    __tablename__ = 'ai_prompts'

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    template: Mapped[str] = mapped_column(Text, nullable=False)


class SourceConfig(Base):
    __tablename__ = 'sources_config'

    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[str] = mapped_column(String(128), nullable=False)
    field_mapping: Mapped[str] = mapped_column(Text, nullable=False)


class SourceRecord(Base):
    __tablename__ = 'source_records'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_type: Mapped[str] = mapped_column(String(128), nullable=False)
    payload: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class Finding(Base):
    __tablename__ = 'findings'
    __table_args__ = (
        Index('ix_findings_cve_asset', 'cve_id', 'asset_id'),
        Index('ix_findings_status', 'status'),
        Index('ix_findings_secret_fp', 'secret_fingerprint'),
    )

    finding_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    asset_id: Mapped[str] = mapped_column(String(64), ForeignKey('assets.asset_id'), nullable=False)
    asset_name: Mapped[str] = mapped_column(String(255), nullable=False)
    business_unit: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False)
    cwe: Mapped[str | None] = mapped_column(String(64))
    category: Mapped[str | None] = mapped_column(String(64))
    real_cve: Mapped[bool] = mapped_column(Boolean, default=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    urgency: Mapped[str] = mapped_column(String(32), nullable=False)
    urgency_label: Mapped[str] = mapped_column(String(255), nullable=False)
    fix_team: Mapped[str] = mapped_column(String(128), nullable=False)
    business_owner: Mapped[str] = mapped_column(String(255), nullable=False)
    fix_reason: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    epss: Mapped[float] = mapped_column(Float, default=0.0)
    sources_json: Mapped[str] = mapped_column(Text, nullable=False)
    risk_factors_json: Mapped[str] = mapped_column(Text, nullable=False)
    finding_type: Mapped[str] = mapped_column(String(32), default='cve', nullable=False)
    secret_fingerprint: Mapped[str | None] = mapped_column(String(128))
    secret_metadata_json: Mapped[str | None] = mapped_column(Text)
    assigned_user: Mapped[str | None] = mapped_column(String(128))
    matched_rule_id: Mapped[str | None] = mapped_column(String(64))
    unowned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)


class Task(Base):
    __tablename__ = 'tasks'
    __table_args__ = (
        Index('ix_tasks_due_date', 'due_date'),
    )

    task_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey('findings.finding_id'), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    asset_name: Mapped[str] = mapped_column(String(255), nullable=False)
    fix_team: Mapped[str] = mapped_column(String(128), nullable=False)
    business_owner: Mapped[str] = mapped_column(String(255), nullable=False)
    urgency: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    due_date: Mapped[str] = mapped_column(String(32), nullable=False)
    closed_at: Mapped[str | None] = mapped_column(String(32))
    sla_paused_at: Mapped[str | None] = mapped_column(String(32))
    sla_paused_days: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sla_category: Mapped[str | None] = mapped_column(String(64))
    ticket_key: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)


class RiskException(Base):
    __tablename__ = 'exceptions'

    exception_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey('findings.finding_id'), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    requested_by: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    days: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[str | None] = mapped_column(String(32))
    decided_by: Mapped[str | None] = mapped_column(String(128))
    exception_type: Mapped[str] = mapped_column(String(32), default='temporary', nullable=False)
    justification: Mapped[str | None] = mapped_column(Text)
    compensating_controls: Mapped[str | None] = mapped_column(Text)
    residual_risk: Mapped[str | None] = mapped_column(String(32))
    required_approvers_json: Mapped[str | None] = mapped_column(Text)
    approvals_json: Mapped[str | None] = mapped_column(Text)
    reviewer_comment: Mapped[str | None] = mapped_column(Text)
    reminder_stage: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class AuditLog(Base):
    __tablename__ = 'audit_log'
    __table_args__ = (
        Index('ix_audit_log_ts', 'ts'),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[str] = mapped_column(String(32), nullable=False)
    user: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    object_type: Mapped[str | None] = mapped_column(String(64))
    object_id: Mapped[str | None] = mapped_column(String(128))
    prev_hash: Mapped[str | None] = mapped_column(String(64))
    row_hash: Mapped[str | None] = mapped_column(String(64))


class PipelineRun(Base):
    __tablename__ = 'pipeline_runs'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[str] = mapped_column(String(32), nullable=False)
    sources_count: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_records: Mapped[int] = mapped_column(Integer, nullable=False)
    canonical_findings: Mapped[int] = mapped_column(Integer, nullable=False)
    duplicates_merged: Mapped[int] = mapped_column(Integer, nullable=False)
    errors_json: Mapped[str] = mapped_column(Text, nullable=False)


class User(Base):
    __tablename__ = 'users'

    user_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    team: Mapped[str | None] = mapped_column(String(128))
    full_name: Mapped[str | None] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class RevokedToken(Base):
    __tablename__ = 'revoked_tokens'

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    revoked_at: Mapped[str] = mapped_column(String(32), nullable=False)
    expires_at: Mapped[str | None] = mapped_column(String(32))


class LoginAttempt(Base):
    __tablename__ = 'login_attempts'

    username: Mapped[str] = mapped_column(String(128), primary_key=True)
    failed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[str | None] = mapped_column(String(32))
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)


class ImportJob(Base):
    __tablename__ = 'import_jobs'

    job_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    detected_format: Mapped[str] = mapped_column(String(64), nullable=False)
    uploader: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    parsed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    new_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rejected_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    raw_content: Mapped[str] = mapped_column(Text, nullable=False)
    field_mapping_json: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)
    completed_at: Mapped[str | None] = mapped_column(String(32))


class ImportErrorRow(Base):
    __tablename__ = 'import_errors'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(String(64), ForeignKey('import_jobs.job_id'), nullable=False)
    row_index: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_row_json: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class ArbacRule(Base):
    __tablename__ = 'arbac_rules'

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False)
    admin_role: Mapped[str | None] = mapped_column(String(128))
    precondition: Mapped[str | None] = mapped_column(Text)
    target_role: Mapped[str] = mapped_column(String(128), nullable=False)
    asset_id: Mapped[str | None] = mapped_column(String(64))
    required_finding_category: Mapped[str | None] = mapped_column(String(64))
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)


class AttackPathSnapshot(Base):
    __tablename__ = 'attack_path_snapshots'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    computed_at: Mapped[str] = mapped_column(String(32), nullable=False)
    trigger: Mapped[str] = mapped_column(String(64), nullable=False)
    paths_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    arbac_patterns_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    choke_points_json: Mapped[str] = mapped_column(Text, nullable=False)
    paths_json: Mapped[str] = mapped_column(Text, nullable=False)
    arbac_patterns_json: Mapped[str] = mapped_column(Text, nullable=False)


class OwnershipRule(Base):
    __tablename__ = 'ownership_rules'

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    asset_tag: Mapped[str | None] = mapped_column(String(128))
    business_unit: Mapped[str | None] = mapped_column(String(128))
    asset_type: Mapped[str | None] = mapped_column(String(128))
    category: Mapped[str | None] = mapped_column(String(64))
    environment: Mapped[str | None] = mapped_column(String(64))
    team: Mapped[str] = mapped_column(String(128), nullable=False)
    individual: Mapped[str | None] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class ReassignmentHistory(Base):
    __tablename__ = 'reassignment_history'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    old_team: Mapped[str | None] = mapped_column(String(128))
    new_team: Mapped[str] = mapped_column(String(128), nullable=False)
    old_owner: Mapped[str | None] = mapped_column(String(128))
    new_owner: Mapped[str | None] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    ts: Mapped[str] = mapped_column(String(32), nullable=False)


class TaskNote(Base):
    __tablename__ = 'task_notes'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    author: Mapped[str] = mapped_column(String(128), nullable=False)
    old_status: Mapped[str | None] = mapped_column(String(32))
    new_status: Mapped[str | None] = mapped_column(String(32))
    note: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_link: Mapped[str | None] = mapped_column(Text)
    attachment_ref: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class SlaBreachEvent(Base):
    __tablename__ = 'sla_breach_events'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    fix_team: Mapped[str] = mapped_column(String(128), nullable=False)
    urgency: Mapped[str] = mapped_column(String(32), nullable=False)
    escalation_level: Mapped[str] = mapped_column(String(64), nullable=False)
    escalated_to: Mapped[str] = mapped_column(String(128), nullable=False)
    days_overdue: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class SlaEscalationRule(Base):
    __tablename__ = 'sla_escalation_rules'

    level: Mapped[str] = mapped_column(String(64), primary_key=True)
    delay_days: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    target_role: Mapped[str] = mapped_column(String(128), nullable=False)


class FindingTimeline(Base):
    __tablename__ = 'finding_timeline'
    __table_args__ = (
        Index('ix_finding_timeline_fid', 'finding_id'),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    diff_json: Mapped[str | None] = mapped_column(Text)
    ts: Mapped[str] = mapped_column(String(32), nullable=False)


class ApiKey(Base):
    __tablename__ = 'api_keys'

    key_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    scopes_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)
    last_used_at: Mapped[str | None] = mapped_column(String(32))
    revoked_at: Mapped[str | None] = mapped_column(String(32))


class IngestIdempotency(Base):
    __tablename__ = 'ingest_idempotency'

    idempotency_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    source_slug: Mapped[str] = mapped_column(String(64), nullable=False)
    job_id: Mapped[str] = mapped_column(String(64), nullable=False)
    response_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class ConnectorConfig(Base):
    __tablename__ = 'connector_configs'

    connector_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connector_type: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    url: Mapped[str | None] = mapped_column(Text)
    auth_type: Mapped[str] = mapped_column(String(32), default='token', nullable=False)
    schedule: Mapped[str | None] = mapped_column(String(64))
    mapping_json: Mapped[str | None] = mapped_column(Text)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)
    extra_config_json: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[str | None] = mapped_column(String(32))
    last_status: Mapped[str | None] = mapped_column(String(32))
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class ExternalTicket(Base):
    __tablename__ = 'external_tickets'

    ticket_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    project_or_group: Mapped[str | None] = mapped_column(String(128))
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    external_status: Mapped[str] = mapped_column(String(64), nullable=False)
    sync_status: Mapped[str] = mapped_column(String(32), default='SYNCED', nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_retry_at: Mapped[str | None] = mapped_column(String(32))
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)


class NotificationLog(Base):
    __tablename__ = 'notification_logs'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel_id: Mapped[str] = mapped_column(String(64), nullable=False)
    channel_type: Mapped[str] = mapped_column(String(32), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    recipient: Mapped[str | None] = mapped_column(String(255))
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class RiskSnapshot(Base):
    __tablename__ = 'risk_snapshots'
    __table_args__ = (
        Index('ix_risk_snapshots_date', 'snapshot_date'),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_date: Mapped[str] = mapped_column(String(32), nullable=False)
    total_risk: Mapped[float] = mapped_column(Float, nullable=False)
    exposed_risk: Mapped[float] = mapped_column(Float, nullable=False)
    per_bu_json: Mapped[str] = mapped_column(Text, nullable=False)
    per_service_json: Mapped[str] = mapped_column(Text, nullable=False)
    urgency_mix_json: Mapped[str] = mapped_column(Text, nullable=False)
    attack_paths_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


class FeedMetadata(Base):
    __tablename__ = 'feed_metadata'

    feed_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    refreshed_at: Mapped[str] = mapped_column(String(32), nullable=False)
    records_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default='ok', nullable=False)
