"""AI prompt loading (from DB with config fallback), context builder, and deterministic rule answers."""
import json
from ..core.config import DEFAULT_PROMPTS
from ..db.repository import get_prompts, get_findings
from ..workflow.metrics import compute_stats


def load_prompts(conn):
    prompts = dict(DEFAULT_PROMPTS)
    try:
        db_prompts = get_prompts(conn)
        prompts.update(db_prompts)
    except Exception:
        pass
    return prompts


def build_context(conn, extra=None):
    findings = get_findings(conn)
    F = sorted(findings.values(), key=lambda f: -f['risk_score'])[:15]
    rows = [
        {k: f[k] for k in ('finding_id', 'cve_id', 'title', 'asset_name', 'business_unit', 'risk_score', 'urgency', 'fix_team', 'status', 'kev', 'epss')}
        for f in F
    ]
    return json.dumps(dict(stats=compute_stats(conn), top_findings=rows, selected=extra), default=str)


def why_finding(f):
    return (
        f"{f['finding_id']} ({f['cve_id']} on {f['asset_name']}) scores {f['risk_score']}/100 [{f['risk_level']}], "
        f"urgency {f['urgency']} ({f['urgency_label']}); fix owner: {f['fix_team']}. Main drivers: "
        + ', '.join(f"{x['factor']}={x['value']} (+{x['points']})" for x in sorted(f['risk_factors'], key=lambda x: -x['points'])[:4])
    )
