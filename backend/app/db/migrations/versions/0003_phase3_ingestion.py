"""Phase 3 ingestion framework: import_jobs, import_errors, and pending_enrichment.

Revision ID: 0003_phase3_ingestion
Revises: 0002_phase2_security
Create Date: 2026-11-27
"""
from alembic import op
import sqlalchemy as sa

revision = '0003_phase3_ingestion'
down_revision = '0002_phase2_security'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('intel_nvd', sa.Column('pending_enrichment', sa.Boolean(), server_default=sa.false(), nullable=False))
    op.create_table(
        'import_jobs',
        sa.Column('job_id', sa.String(length=64), primary_key=True),
        sa.Column('source_id', sa.String(length=64), nullable=False),
        sa.Column('filename', sa.String(length=255), nullable=False),
        sa.Column('detected_format', sa.String(length=64), nullable=False),
        sa.Column('uploader', sa.String(length=128), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('parsed_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('new_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('duplicate_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('rejected_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('duration_ms', sa.Integer(), server_default='0', nullable=False),
        sa.Column('raw_content', sa.Text(), nullable=False),
        sa.Column('field_mapping_json', sa.Text()),
        sa.Column('error_message', sa.Text()),
        sa.Column('created_at', sa.String(length=32), nullable=False),
        sa.Column('completed_at', sa.String(length=32)),
    )
    op.create_table(
        'import_errors',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('job_id', sa.String(length=64), sa.ForeignKey('import_jobs.job_id'), nullable=False),
        sa.Column('row_index', sa.Integer(), nullable=False),
        sa.Column('raw_row_json', sa.Text(), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('resolved', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )


def downgrade():
    op.drop_table('import_errors')
    op.drop_table('import_jobs')
    op.drop_column('intel_nvd', 'pending_enrichment')
