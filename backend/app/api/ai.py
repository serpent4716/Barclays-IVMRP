"""AI assistant, finding explanation, and executive summary API routes."""
from flask import Blueprint, jsonify
from ..ai.prompts import load_prompts, build_context, why_finding
from ..ai.providers import ollama_available, ollama_host, query_ai
from ..auth.rbac import need
from ..core.config import get_gemini_key, get_gemini_model
from ..core.security import rjson
from ..db.session import get_connection
from ..db.repository import get_assets, get_intel, get_teams, get_findings, get_tasks
from ..graph.path_engine import compute_paths
from ..workflow.metrics import compute_stats
from ..workflow.sla import is_overdue

bp = Blueprint('ai_api', __name__)


@bp.get('/api/ai/status')
@need()
def ai_status():
    g_ok = bool(get_gemini_key())
    o_ok, o_model = ollama_available()
    active = 'gemini' if g_ok else ('ollama' if o_ok else 'rules')
    active_model = get_gemini_model() if active == 'gemini' else (o_model if active == 'ollama' else 'rule-engine')
    return jsonify(
        gemini_configured=g_ok,
        gemini_model=get_gemini_model(),
        ollama_configured=o_ok,
        ollama_model=o_model if o_ok else None,
        ollama_host=ollama_host(),
        active_backend=active,
        model=active_model,
        mode=active
    )


@bp.post('/api/ask')
@need()
def ask():
    q = (rjson().get('question') or '').strip()
    conn = get_connection()
    try:
        findings = get_findings(conn)
        F = sorted(findings.values(), key=lambda f: -f['risk_score'])
        sel = next((f for f in F if f['finding_id'].lower() in q.lower()), None)
        prompts = load_prompts(conn)
        context_json = build_context(conn, sel)
        prompt_text = prompts['ask'].format(context=context_json, question=q)

        ans, source, model, note = query_ai(prompt_text, prompts['system'])
        if ans:
            return jsonify(answer=ans, source=source, model=model, note=note)

        r_ans = None
        q_low = q.lower()
        if sel:
            r_ans = why_finding(sel)
        elif 'overdue' in q_low:
            tasks = get_tasks(conn)
            o = [t for t in tasks.values() if is_overdue(t, findings)]
            r_ans = f'{len(o)} overdue: ' + ', '.join(f"{t['task_id']} ({t['fix_team']})" for t in o)
        elif 'internet' in q_low:
            assets = get_assets(conn)
            r_ans = 'Internet-facing: ' + ', '.join(
                f"{f['finding_id']} {f['asset_name']} ({f['risk_score']})"
                for f in F if assets[f['asset_id']]['internet_exposed']
            )
        elif 'path' in q_low:
            assets = get_assets(conn)
            intel = get_intel(conn)
            ps = compute_paths(assets, intel['relationships'])
            r_ans = 'Attack paths: ' + '; '.join(' > '.join(assets[x]['name'] for x in p) for p in ps)
        else:
            t_data = get_teams(conn)
            for tm in t_data['description']:
                if tm in q_low or tm.split('-')[0] in q_low:
                    r_ans = f'{tm} must fix: ' + ', '.join(
                        f"{f['finding_id']} {f['cve_id']} [{f['urgency']}]"
                        for f in F if f['fix_team'] == tm
                    )
                    break
        if not r_ans and F and any(w in q_low for w in ('top', 'highest', 'priorit', 'first', 'emergency', 'urgent')):
            r_ans = 'Top priority -> ' + why_finding(F[0])
        if not r_ans:
            for bu in {x['business_unit'] for x in F}:
                if bu.lower() in q_low:
                    r_ans = f'{bu}: ' + ', '.join(f"{f['finding_id']}={f['risk_score']}" for f in F if f['business_unit'] == bu)
                    break
        return jsonify(
            answer=r_ans or "Try: 'top risk', 'why is FND-000001 urgent', 'overdue', 'internet facing', 'attack paths', 'what must frontend team fix', 'Finance risk'.",
            source='rules',
            model='rule-engine',
            note=note
        )
    finally:
        conn.close()


@bp.post('/api/findings/<fid>/explain')
@need()
def explain(fid):
    conn = get_connection()
    try:
        f = get_findings(conn).get(fid)
        if not f:
            return jsonify(error='not found'), 404
        prompts = load_prompts(conn)
        context_json = build_context(conn, f)
        prompt_text = prompts['explain'].format(context=context_json, urgency=f['urgency'], fix_team=f['fix_team'])
        ans, source, model, note = query_ai(prompt_text, prompts['system'])
        if ans:
            return jsonify(answer=ans, source=source, model=model, note=note)
        return jsonify(
            answer=why_finding(f) + ' Recommended: apply the vendor patch/fix, verify, then close the task.',
            source='rules',
            model='rule-engine',
            note=note
        )
    finally:
        conn.close()


@bp.post('/api/ai/executive-summary')
@need()
def exec_summary():
    conn = get_connection()
    try:
        prompts = load_prompts(conn)
        context_json = build_context(conn)
        prompt_text = prompts['executive_summary'].format(context=context_json)
        ans, source, model, note = query_ai(prompt_text, prompts['system'])
        if ans:
            return jsonify(answer=ans, source=source, model=model, note=note)
        s = compute_stats(conn)
        return jsonify(
            answer=f"{s['total_findings']} findings across {s['assets']} assets from {s['sources']} sources; {s['emergency_findings']} need emergency action; {s['overdue_findings']} overdue; SLA compliance {s['sla_compliance']}%.",
            source='rules',
            model='rule-engine',
            note=note
        )
    finally:
        conn.close()
