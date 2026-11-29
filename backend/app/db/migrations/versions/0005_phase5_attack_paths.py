"""Phase 5 real attack path engine, relationship metadata, ARBAC rules, and path snapshots.

Revision ID: 0005_phase5_attack_paths
Revises: 0004_phase4_secrets
Create Date: 2026-11-29
"""
from alembic import op
import sqlalchemy as sa

revision = '0005_phase5_attack_paths'
down_revision = '0004_phase4_secrets'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('asset_relationships', sa.Column('edge_type', sa.String(length=64), server_default='network_reachable', nullable=False))
    op.add_column('asset_relationships', sa.Column('direction', sa.String(length=32), server_default='directed', nullable=False))
    op.add_column('asset_relationships', sa.Column('protocol', sa.String(length=32)))
    op.add_column('asset_relationships', sa.Column('port', sa.Integer()))
    op.add_column('asset_relationships', sa.Column('source', sa.String(length=32), server_default='manual', nullable=False))
    op.add_column('asset_relationships', sa.Column('confidence', sa.Float(), server_default='1.0', nullable=False))
    op.add_column('asset_relationships', sa.Column('created_at', sa.String(length=32)))

    op.create_table(
        'arbac_rules',
        sa.Column('rule_id', sa.String(length=64), primary_key=True),
        sa.Column('rule_type', sa.String(length=32), nullable=False),
        sa.Column('admin_role', sa.String(length=128)),
        sa.Column('precondition', sa.Text()),
        sa.Column('target_role', sa.String(length=128), nullable=False),
        sa.Column('asset_id', sa.String(length=64)),
        sa.Column('required_finding_category', sa.String(length=64)),
        sa.Column('confidence', sa.Float(), server_default='1.0', nullable=False),
    )

    op.create_table(
        'attack_path_snapshots',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('computed_at', sa.String(length=32), nullable=False),
        sa.Column('trigger', sa.String(length=64), nullable=False),
        sa.Column('paths_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('arbac_patterns_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('choke_points_json', sa.Text(), nullable=False),
        sa.Column('paths_json', sa.Text(), nullable=False),
        sa.Column('arbac_patterns_json', sa.Text(), nullable=False),
    )


def downgrade():
    op.drop_table('attack_path_snapshots')
    op.drop_table('arbac_rules')
    op.drop_column('asset_relationships', 'created_at')
    op.drop_column('asset_relationships', 'confidence')
    op.drop_column('asset_relationships', 'source')
    op.drop_column('asset_relationships', 'port')
    op.drop_column('asset_relationships', 'protocol')
    op.drop_column('asset_relationships', 'direction')
    op.drop_column('asset_relationships', 'edge_type')
