"""Phase 6 operational workflows, ownership rules, SLA breach events, exceptions, and hash-chained audit.

Revision ID: 0006_phase6_workflows
Revises: 0005_phase5_attack_paths
Create Date: 2026-11-29
"""
from alembic import op
import sqlalchemy as sa

revision = '0006_phase6_workflows'
down_revision = '0005_phase5_attack_paths'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('findings', sa.Column('assigned_user', sa.String(length=128)))
    op.add_column('findings', sa.Column('matched_rule_id', sa.String(length=64)))
    op.add_column('findings', sa.Column('unowned', sa.Boolean(), server_default='false', nullable=False))

    op.add_column('tasks', sa.Column('sla_paused_at', sa.String(length=32)))
    op.add_column('tasks', sa.Column('sla_paused_days', sa.Integer(), server_default='0', nullable=False))
    op.add_column('tasks', sa.Column('sla_category', sa.String(length=64)))

    op.add_column('exceptions', sa.Column('exception_type', sa.String(length=32), server_default='temporary', nullable=False))
    op.add_column('exceptions', sa.Column('justification', sa.Text()))
    op.add_column('exceptions', sa.Column('compensating_controls', sa.Text()))
    op.add_column('exceptions', sa.Column('residual_risk', sa.String(length=32)))
    op.add_column('exceptions', sa.Column('required_approvers_json', sa.Text()))
    op.add_column('exceptions', sa.Column('approvals_json', sa.Text()))
    op.add_column('exceptions', sa.Column('reviewer_comment', sa.Text()))
    op.add_column('exceptions', sa.Column('reminder_stage', sa.Integer(), server_default='0', nullable=False))

    op.add_column('audit_log', sa.Column('object_type', sa.String(length=64)))
    op.add_column('audit_log', sa.Column('object_id', sa.String(length=128)))
    op.add_column('audit_log', sa.Column('prev_hash', sa.String(length=64)))
    op.add_column('audit_log', sa.Column('row_hash', sa.String(length=64)))

    op.create_table(
        'ownership_rules',
        sa.Column('rule_id', sa.String(length=64), primary_key=True),
        sa.Column('priority', sa.Integer(), server_default='100', nullable=False),
        sa.Column('asset_tag', sa.String(length=128)),
        sa.Column('business_unit', sa.String(length=128)),
        sa.Column('asset_type', sa.String(length=128)),
        sa.Column('category', sa.String(length=64)),
        sa.Column('environment', sa.String(length=64)),
        sa.Column('team', sa.String(length=128), nullable=False),
        sa.Column('individual', sa.String(length=128)),
        sa.Column('enabled', sa.Boolean(), server_default='true', nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'reassignment_history',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('task_id', sa.String(length=64), nullable=False),
        sa.Column('finding_id', sa.String(length=64), nullable=False),
        sa.Column('old_team', sa.String(length=128)),
        sa.Column('new_team', sa.String(length=128), nullable=False),
        sa.Column('old_owner', sa.String(length=128)),
        sa.Column('new_owner', sa.String(length=128)),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('actor', sa.String(length=128), nullable=False),
        sa.Column('ts', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'task_notes',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('task_id', sa.String(length=64), nullable=False),
        sa.Column('finding_id', sa.String(length=64), nullable=False),
        sa.Column('author', sa.String(length=128), nullable=False),
        sa.Column('old_status', sa.String(length=32)),
        sa.Column('new_status', sa.String(length=32)),
        sa.Column('note', sa.Text(), nullable=False),
        sa.Column('evidence_link', sa.Text()),
        sa.Column('attachment_ref', sa.Text()),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'sla_breach_events',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('task_id', sa.String(length=64), nullable=False),
        sa.Column('finding_id', sa.String(length=64), nullable=False),
        sa.Column('fix_team', sa.String(length=128), nullable=False),
        sa.Column('urgency', sa.String(length=32), nullable=False),
        sa.Column('escalation_level', sa.String(length=64), nullable=False),
        sa.Column('escalated_to', sa.String(length=128), nullable=False),
        sa.Column('days_overdue', sa.Integer(), server_default='0', nullable=False),
        sa.Column('created_at', sa.String(length=32), nullable=False),
    )

    op.create_table(
        'sla_escalation_rules',
        sa.Column('level', sa.String(length=64), primary_key=True),
        sa.Column('delay_days', sa.Integer(), server_default='0', nullable=False),
        sa.Column('target_role', sa.String(length=128), nullable=False),
    )

    op.create_table(
        'finding_timeline',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('finding_id', sa.String(length=64), nullable=False),
        sa.Column('event_type', sa.String(length=64), nullable=False),
        sa.Column('actor', sa.String(length=128), nullable=False),
        sa.Column('reason', sa.Text()),
        sa.Column('diff_json', sa.Text()),
        sa.Column('ts', sa.String(length=32), nullable=False),
    )
    op.create_index('ix_finding_timeline_fid', 'finding_timeline', ['finding_id'])


def downgrade():
    op.drop_index('ix_finding_timeline_fid', table_name='finding_timeline')
    op.drop_table('finding_timeline')
    op.drop_table('sla_escalation_rules')
    op.drop_table('sla_breach_events')
    op.drop_table('task_notes')
    op.drop_table('reassignment_history')
    op.drop_table('ownership_rules')

    op.drop_column('audit_log', 'row_hash')
    op.drop_column('audit_log', 'prev_hash')
    op.drop_column('audit_log', 'object_id')
    op.drop_column('audit_log', 'object_type')

    op.drop_column('exceptions', 'reminder_stage')
    op.drop_column('exceptions', 'reviewer_comment')
    op.drop_column('exceptions', 'approvals_json')
    op.drop_column('exceptions', 'required_approvers_json')
    op.drop_column('exceptions', 'residual_risk')
    op.drop_column('exceptions', 'compensating_controls')
    op.drop_column('exceptions', 'justification')
    op.drop_column('exceptions', 'exception_type')

    op.drop_column('tasks', 'sla_category')
    op.drop_column('tasks', 'sla_paused_days')
    op.drop_column('tasks', 'sla_paused_at')

    op.drop_column('findings', 'unowned')
    op.drop_column('findings', 'matched_rule_id')
    op.drop_column('findings', 'assigned_user')
