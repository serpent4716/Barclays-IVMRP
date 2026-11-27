"""Phase 4 secret-leak findings and masking columns.

Revision ID: 0004_phase4_secrets
Revises: 0003_phase3_ingestion
Create Date: 2026-11-27
"""
from alembic import op
import sqlalchemy as sa

revision = '0004_phase4_secrets'
down_revision = '0003_phase3_ingestion'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('findings', sa.Column('finding_type', sa.String(length=32), server_default='cve', nullable=False))
    op.add_column('findings', sa.Column('secret_fingerprint', sa.String(length=128)))
    op.add_column('findings', sa.Column('secret_metadata_json', sa.Text()))
    op.create_index('ix_findings_secret_fp', 'findings', ['secret_fingerprint'])


def downgrade():
    op.drop_index('ix_findings_secret_fp', table_name='findings')
    op.drop_column('findings', 'secret_metadata_json')
    op.drop_column('findings', 'secret_fingerprint')
    op.drop_column('findings', 'finding_type')
