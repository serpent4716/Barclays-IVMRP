"""Phase 8 metrics and risk_snapshots history table.

Revision ID: 0008_phase8_metrics
Revises: 0007_phase7_integrations
Create Date: 2026-11-29
"""
from alembic import op
import sqlalchemy as sa

revision = '0008_phase8_metrics'
down_revision = '0007_phase7_integrations'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'risk_snapshots',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('snapshot_date', sa.String(length=32), nullable=False),
        sa.Column('total_risk', sa.Float(), nullable=False),
        sa.Column('exposed_risk', sa.Float(), nullable=False),
        sa.Column('per_bu_json', sa.Text(), nullable=False),
        sa.Column('per_service_json', sa.Text(), nullable=False),
        sa.Column('urgency_mix_json', sa.Text(), nullable=False),
        sa.Column('attack_paths_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('is_synthetic', sa.Boolean(), server_default='false', nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )
    op.create_index('ix_risk_snapshots_date', 'risk_snapshots', ['snapshot_date'])


def downgrade():
    op.drop_index('ix_risk_snapshots_date', table_name='risk_snapshots')
    op.drop_table('risk_snapshots')
