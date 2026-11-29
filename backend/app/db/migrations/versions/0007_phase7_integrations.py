"""Phase 7 integrations: API keys, idempotent ingest, connectors, ticketing, and notifications.

Revision ID: 0007_phase7_integrations
Revises: 0006_phase6_workflows
Create Date: 2026-11-29
"""
from alembic import op
import sqlalchemy as sa

revision = '0007_phase7_integrations'
down_revision = '0006_phase6_workflows'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('tasks', sa.Column('ticket_key', sa.String(length=64)))

    op.create_table(
        'api_keys',
        sa.Column('key_id', sa.String(length=64), primary_key=True),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('key_prefix', sa.String(length=24), nullable=False),
        sa.Column('key_hash', sa.String(length=64), unique=True, nullable=False),
        sa.Column('scopes_json', sa.Text(), nullable=False),
        sa.Column('created_by', sa.String(length=128), nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
        sa.Column('last_used_at', sa.String(length=32)),
        sa.Column('revoked_at', sa.String(length=32)),
    )

    op.create_table(
        'ingest_idempotency',
        sa.Column('idempotency_key', sa.String(length=128), primary_key=True),
        sa.Column('source_slug', sa.String(length=64), nullable=False),
        sa.Column('job_id', sa.String(length=64), nullable=False),
        sa.Column('response_json', sa.Text(), nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'connector_configs',
        sa.Column('connector_id', sa.String(length=64), primary_key=True),
        sa.Column('connector_type', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('url', sa.Text()),
        sa.Column('auth_type', sa.String(length=32), server_default='token', nullable=False),
        sa.Column('schedule', sa.String(length=64)),
        sa.Column('mapping_json', sa.Text()),
        sa.Column('encrypted_secret', sa.Text()),
        sa.Column('extra_config_json', sa.Text()),
        sa.Column('enabled', sa.Boolean(), server_default='true', nullable=False),
        sa.Column('last_run_at', sa.String(length=32)),
        sa.Column('last_status', sa.String(length=32)),
        sa.Column('last_error', sa.Text()),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'external_tickets',
        sa.Column('ticket_key', sa.String(length=64), primary_key=True),
        sa.Column('task_id', sa.String(length=64), unique=True, nullable=False),
        sa.Column('provider', sa.String(length=32), nullable=False),
        sa.Column('project_or_group', sa.String(length=128)),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('external_status', sa.String(length=64), nullable=False),
        sa.Column('sync_status', sa.String(length=32), server_default='SYNCED', nullable=False),
        sa.Column('retry_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('next_retry_at', sa.String(length=32)),
        sa.Column('last_error', sa.Text()),
        sa.Column('created_at', sa.String(length=32), nullable=False),
        sa.Column('updated_at', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'notification_logs',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('channel_id', sa.String(length=64), nullable=False),
        sa.Column('channel_type', sa.String(length=32), nullable=False),
        sa.Column('event_type', sa.String(length=64), nullable=False),
        sa.Column('recipient', sa.String(length=255)),
        sa.Column('payload_json', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('error', sa.Text()),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )


def downgrade():
    op.drop_table('notification_logs')
    op.drop_table('external_tickets')
    op.drop_table('connector_configs')
    op.drop_table('ingest_idempotency')
    op.drop_table('api_keys')
    op.drop_column('tasks', 'ticket_key')
