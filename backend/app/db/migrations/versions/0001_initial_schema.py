"""Initial PostgreSQL schema with indexes.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-27
"""
from alembic import op
import sqlalchemy as sa

revision = '0001_initial_schema'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'assets',
        sa.Column('asset_id', sa.String(length=64), primary_key=True),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('asset_type', sa.String(length=100)),
        sa.Column('business_service', sa.String(length=255)),
        sa.Column('business_unit', sa.String(length=255)),
        sa.Column('owner', sa.String(length=255)),
        sa.Column('criticality', sa.String(length=32)),
        sa.Column('internet_exposed', sa.Boolean(), server_default=sa.false()),
        sa.Column('customer_facing', sa.Boolean(), server_default=sa.false()),
        sa.Column('crown_jewel', sa.Boolean(), server_default=sa.false()),
        sa.Column('sensitive_data', sa.Boolean(), server_default=sa.false()),
        sa.Column('regulatory_relevance', sa.Boolean(), server_default=sa.false()),
        sa.Column('ip', sa.String(length=64)),
        sa.Column('aliases', sa.Text()),
    )
    op.create_table(
        'asset_relationships',
        sa.Column('source_asset_id', sa.String(length=64), primary_key=True),
        sa.Column('target_asset_id', sa.String(length=64), primary_key=True),
    )
    op.create_table(
        'intel_nvd',
        sa.Column('cve_id', sa.String(length=64), primary_key=True),
        sa.Column('title', sa.Text(), nullable=False),
        sa.Column('cvss_score', sa.Float(), nullable=False),
        sa.Column('cwe', sa.String(length=64)),
        sa.Column('category', sa.String(length=64)),
        sa.Column('real_cve', sa.Boolean(), server_default=sa.true()),
    )
    op.create_table(
        'intel_kev',
        sa.Column('cve_id', sa.String(length=64), primary_key=True),
    )
    op.create_table(
        'intel_epss',
        sa.Column('cve_id', sa.String(length=64), primary_key=True),
        sa.Column('score', sa.Float(), nullable=False),
    )
    op.create_table(
        'intel_weights',
        sa.Column('name', sa.String(length=64), primary_key=True),
        sa.Column('weight', sa.Float(), nullable=False),
    )
    op.create_table(
        'teams_routing',
        sa.Column('category', sa.String(length=64), primary_key=True),
        sa.Column('team', sa.String(length=128), nullable=False),
    )
    op.create_table(
        'teams_description',
        sa.Column('team', sa.String(length=128), primary_key=True),
        sa.Column('description', sa.Text(), nullable=False),
    )
    op.create_table(
        'teams_urgency',
        sa.Column('urgency', sa.String(length=32), primary_key=True),
        sa.Column('sla_days', sa.Integer(), nullable=False),
        sa.Column('label', sa.String(length=255), nullable=False),
    )
    op.create_table(
        'category_guidance',
        sa.Column('category', sa.String(length=64), primary_key=True),
        sa.Column('what', sa.Text(), nullable=False),
        sa.Column('fix', sa.Text(), nullable=False),
    )
    op.create_table(
        'ai_prompts',
        sa.Column('name', sa.String(length=64), primary_key=True),
        sa.Column('template', sa.Text(), nullable=False),
    )
    op.create_table(
        'sources_config',
        sa.Column('source_id', sa.String(length=64), primary_key=True),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('type', sa.String(length=128), nullable=False),
        sa.Column('field_mapping', sa.Text(), nullable=False),
    )
    op.create_table(
        'source_records',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('source_id', sa.String(length=64), nullable=False),
        sa.Column('source_name', sa.String(length=255), nullable=False),
        sa.Column('source_type', sa.String(length=128), nullable=False),
        sa.Column('payload', sa.Text(), nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )
    op.create_table(
        'findings',
        sa.Column('finding_id', sa.String(length=64), primary_key=True),
        sa.Column('cve_id', sa.String(length=64), nullable=False),
        sa.Column('asset_id', sa.String(length=64), sa.ForeignKey('assets.asset_id'), nullable=False),
        sa.Column('asset_name', sa.String(length=255), nullable=False),
        sa.Column('business_unit', sa.String(length=255), nullable=False),
        sa.Column('title', sa.Text(), nullable=False),
        sa.Column('cvss_score', sa.Float(), nullable=False),
        sa.Column('cwe', sa.String(length=64)),
        sa.Column('category', sa.String(length=64)),
        sa.Column('real_cve', sa.Boolean(), server_default=sa.true()),
        sa.Column('risk_score', sa.Integer(), nullable=False),
        sa.Column('risk_level', sa.String(length=32), nullable=False),
        sa.Column('urgency', sa.String(length=32), nullable=False),
        sa.Column('urgency_label', sa.String(length=255), nullable=False),
        sa.Column('fix_team', sa.String(length=128), nullable=False),
        sa.Column('business_owner', sa.String(length=255), nullable=False),
        sa.Column('fix_reason', sa.Text()),
        sa.Column('first_seen', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('kev', sa.Boolean(), server_default=sa.false()),
        sa.Column('epss', sa.Float(), server_default='0.0'),
        sa.Column('sources_json', sa.Text(), nullable=False),
        sa.Column('risk_factors_json', sa.Text(), nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
        sa.Column('updated_at', sa.String(length=32), nullable=False),
    )
    op.create_index('ix_findings_cve_asset', 'findings', ['cve_id', 'asset_id'])
    op.create_index('ix_findings_status', 'findings', ['status'])

    op.create_table(
        'tasks',
        sa.Column('task_id', sa.String(length=64), primary_key=True),
        sa.Column('finding_id', sa.String(length=64), sa.ForeignKey('findings.finding_id'), nullable=False),
        sa.Column('cve_id', sa.String(length=64), nullable=False),
        sa.Column('title', sa.Text(), nullable=False),
        sa.Column('asset_name', sa.String(length=255), nullable=False),
        sa.Column('fix_team', sa.String(length=128), nullable=False),
        sa.Column('business_owner', sa.String(length=255), nullable=False),
        sa.Column('urgency', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('due_date', sa.String(length=32), nullable=False),
        sa.Column('closed_at', sa.String(length=32)),
        sa.Column('created_at', sa.String(length=32), nullable=False),
        sa.Column('updated_at', sa.String(length=32), nullable=False),
    )
    op.create_index('ix_tasks_due_date', 'tasks', ['due_date'])

    op.create_table(
        'exceptions',
        sa.Column('exception_id', sa.String(length=64), primary_key=True),
        sa.Column('finding_id', sa.String(length=64), sa.ForeignKey('findings.finding_id'), nullable=False),
        sa.Column('reason', sa.Text()),
        sa.Column('requested_by', sa.String(length=128)),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('days', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.String(length=32)),
        sa.Column('decided_by', sa.String(length=128)),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'audit_log',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.String(length=32), nullable=False),
        sa.Column('user', sa.String(length=128), nullable=False),
        sa.Column('action', sa.String(length=128), nullable=False),
        sa.Column('detail', sa.Text(), nullable=False),
    )
    op.create_index('ix_audit_log_ts', 'audit_log', ['ts'])

    op.create_table(
        'pipeline_runs',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.String(length=32), nullable=False),
        sa.Column('sources_count', sa.Integer(), nullable=False),
        sa.Column('raw_records', sa.Integer(), nullable=False),
        sa.Column('canonical_findings', sa.Integer(), nullable=False),
        sa.Column('duplicates_merged', sa.Integer(), nullable=False),
        sa.Column('errors_json', sa.Text(), nullable=False),
    )

    op.create_table(
        'users',
        sa.Column('user_id', sa.String(length=64), primary_key=True),
        sa.Column('username', sa.String(length=128), unique=True, nullable=False),
        sa.Column('password_hash', sa.Text(), nullable=False),
        sa.Column('role', sa.String(length=32), nullable=False),
        sa.Column('team', sa.String(length=128)),
        sa.Column('full_name', sa.String(length=255)),
        sa.Column('email', sa.String(length=255)),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )


def downgrade():
    op.drop_table('users')
    op.drop_table('pipeline_runs')
    op.drop_index('ix_audit_log_ts', table_name='audit_log')
    op.drop_table('audit_log')
    op.drop_table('exceptions')
    op.drop_index('ix_tasks_due_date', table_name='tasks')
    op.drop_table('tasks')
    op.drop_index('ix_findings_status', table_name='findings')
    op.drop_index('ix_findings_cve_asset', table_name='findings')
    op.drop_table('findings')
    op.drop_table('source_records')
    op.drop_table('sources_config')
    op.drop_table('ai_prompts')
    op.drop_table('category_guidance')
    op.drop_table('teams_urgency')
    op.drop_table('teams_description')
    op.drop_table('teams_routing')
    op.drop_table('intel_weights')
    op.drop_table('intel_epss')
    op.drop_table('intel_kev')
    op.drop_table('intel_nvd')
    op.drop_table('asset_relationships')
    op.drop_table('assets')
