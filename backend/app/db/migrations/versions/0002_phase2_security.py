"""Phase 2 security tables: revoked_tokens and login_attempts.

Revision ID: 0002_phase2_security
Revises: 0001_initial_schema
Create Date: 2026-11-27
"""
from alembic import op
import sqlalchemy as sa

revision = '0002_phase2_security'
down_revision = '0001_initial_schema'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'revoked_tokens',
        sa.Column('jti', sa.String(length=64), primary_key=True),
        sa.Column('revoked_at', sa.String(length=32), nullable=False),
        sa.Column('expires_at', sa.String(length=32)),
    )
    op.create_table(
        'login_attempts',
        sa.Column('username', sa.String(length=128), primary_key=True),
        sa.Column('failed_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('locked_until', sa.String(length=32)),
        sa.Column('updated_at', sa.String(length=32), nullable=False),
    )


def downgrade():
    op.drop_table('login_attempts')
    op.drop_table('revoked_tokens')
