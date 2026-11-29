"""Stateless ingestion, normalization, scoring, and non-destructive DB pipeline."""
import datetime as dt
from ..auth.rbac import current_user
from ..db.session import get_session
from ..db.repository import (
    get_assets, get_intel, get_ownership_rules, get_teams, get_sources, get_findings,
    get_or_create_finding_id, get_or_create_task_id,
    upsert_canonical_finding_and_task, log_pipeline_run, log_audit,
    save_attack_path_snapshot, save_risk_snapshot,
)
from ..graph.path_engine import compute_choke_points, compute_detailed_paths, compute_paths
from ..scoring.score import score_finding, risk_level
from ..scoring.urgency import compute_urgency
from ..workflow.metrics import build_risk_snapshot_payload
from ..workflow.ownership import evaluate_ownership
from ..workflow.sla import compute_sla_category
from .normalize import normalize_record
from .dedup import deduplicate_records


def run_pipeline(database_url=None, actor=None):
    """Normalizes scanner feeds, deduplicates, scores, and non-destructively upserts findings and tasks."""
    session = get_session(database_url)
    try:
        assets = get_assets(session)
        intel = get_intel(session)
        teams = get_teams(session)
        sources = get_sources(session)
        ownership_rules = get_ownership_rules(session)

        rels = intel.get('relationships_detailed', intel['relationships'])
        attack_paths = compute_paths(assets, rels)
        idx = {}
        for a in assets.values():
            for k in [a['name'], a['ip']] + a['aliases']:
                if k:
                    idx[str(k).lower()] = a['asset_id']

        dedup, errors, raw_count, src_counts = deduplicate_records(
            sources, idx, intel['nvd'], normalize_record
        )

        for _, f in dedup.items():
            a = assets[f['asset_id']]
            fid = get_or_create_finding_id(session, f['cve_id'], f['asset_id'], f.get('secret_fingerprint'))
            f['finding_id'] = fid
            f['asset_name'] = a['name']
            f['business_unit'] = a['business_unit']
            f['risk_score'], f['kev'], f['epss'], f['risk_factors'] = score_finding(f, assets, intel, attack_paths)
            f['risk_level'] = risk_level(f['risk_score'])
            f['urgency'] = compute_urgency(f['risk_score'], f['kev'], a['internet_exposed'])
            U = teams['urgency'][f['urgency']]
            f['urgency_label'] = U['label']
            fix_team, assigned_user, matched_rule_id, fix_reason, is_unowned = evaluate_ownership(
                a, f['category'], ownership_rules, fallback_routing=teams['routing']
            )
            f['fix_team'] = fix_team
            f['assigned_user'] = assigned_user
            f['matched_rule_id'] = matched_rule_id
            f['fix_reason'] = fix_reason
            f['unowned'] = is_unowned
            f['business_owner'] = assigned_user or a['owner']
            f['status'] = 'ASSIGNED'

            tid = get_or_create_task_id(session, fid)
            t_default = dict(
                task_id=tid,
                finding_id=fid,
                cve_id=f['cve_id'],
                title=f['title'],
                asset_name=f['asset_name'],
                fix_team=f['fix_team'],
                business_owner=f['business_owner'],
                urgency=f['urgency'],
                status='ASSIGNED',
                due_date=str(dt.date.fromisoformat(f['first_seen']) + dt.timedelta(days=U['sla_days'])),
                closed_at=None,
                sla_category=compute_sla_category(f['urgency'], a['criticality']),
            )
            upsert_canonical_finding_and_task(session, f, t_default)

        findings = get_findings(session)
        detailed_res = compute_detailed_paths(
            assets, rels, findings=findings, intel=intel,
            arbac_rules=intel.get('arbac_rules', []),
        )
        choke_pts = compute_choke_points(detailed_res['detailed_paths'], findings, assets)
        save_attack_path_snapshot(
            session, 'pipeline', detailed_res['detailed_paths'],
            choke_pts, detailed_res['arbac']['role_patterns'],
        )
        save_risk_snapshot(
            session,
            build_risk_snapshot_payload(assets, findings, len(detailed_res['detailed_paths'])),
        )
        duplicates_merged = raw_count - len(errors) - len(findings)
        log_pipeline_run(session, len(sources), raw_count, len(findings), duplicates_merged, errors)
        u = current_user()
        actor_name = actor or (u['username'] if u else 'system')
        log_audit(session, actor_name, 'pipeline_run',
                  f"sources={len(sources)} raw={raw_count} canonical={len(findings)} errors={len(errors)}")

        return dict(
            sources=len(sources),
            raw_records=raw_count,
            canonical_findings=len(findings),
            duplicates_merged=duplicates_merged,
            import_errors=errors,
        )
    finally:
        session.close()
