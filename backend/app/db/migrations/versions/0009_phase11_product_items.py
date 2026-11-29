"""Phase 11 remaining product items: asset environment, ransomware KEV flag, and feed metadata.

Revision ID: 0009_phase11_product_items
Revises: 0008_phase8_metrics
Create Date: 2026-11-29
"""
from alembic import op
import sqlalchemy as sa

revision = '0009_phase11_product_items'
down_revision = '0008_phase8_metrics'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('assets', sa.Column('environment', sa.String(length=32), server_default='prod', nullable=False))
    op.add_column('intel_kev', sa.Column('known_ransomware_campaign_use', sa.Boolean(), server_default='false', nullable=False))
    op.create_table(
        'feed_metadata',
        sa.Column('feed_name', sa.String(length=64), primary_key=True),
        sa.Column('source', sa.String(length=128), nullable=False),
        sa.Column('refreshed_at', sa.String(length=32), nullable=False),
        sa.Column('records_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('status', sa.String(length=32), server_default='ok', nullable=False),
    )


def downgrade():
    op.drop_table('feed_metadata')
    op.drop_column('intel_kev', 'known_ransomware_campaign_use')
    op.drop_column('assets', 'environment')
