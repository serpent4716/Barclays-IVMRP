"""AI assistant, finding explanation, and outcome-based executive summary API routes."""
from flask import Blueprint, jsonify
from ..ai.prompts import answer_with_rules, build_context, load_prompts, why_finding
from ..ai.providers import ollama_available, ollama_host, query_ai
from ..auth.rbac import need
from ..core.config import get_gemini_key, get_gemini_model
from ..core.security import rjson
from ..db.session import get_connection
from ..db.repository import get_findings
from ..workflow.metrics import compute_executive_metrics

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
        context_json, used_ids = build_context(conn, sel, question=q)
        prompt_text = prompts['ask'].format(context=context_json, question=q)

        ans, source, model, note = query_ai(prompt_text, prompts['system'])
        if ans:
            return jsonify(answer=ans, source=source, model=model, note=note, records_used=used_ids)

        r_ans, rule_ids = answer_with_rules(conn, q, selected=sel)
        return jsonify(
            answer=r_ans,
            source='rules',
            model='rule-engine',
            note=note,
            records_used=rule_ids or used_ids,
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
        context_json, _ = build_context(conn, f, question=fid)
        prompt_text = prompts['explain'].format(context=context_json, urgency=f['urgency'], fix_team=f['fix_team'])
        ans, source, model, note = query_ai(prompt_text, prompts['system'])
        if ans:
            return jsonify(answer=ans, source=source, model=model, note=note, records_used=[fid])
        return jsonify(
            answer=why_finding(f) + ' Recommended: apply the vendor patch/fix, verify, then close the task.',
            source='rules',
            model='rule-engine',
            note=note,
            records_used=[fid],
        )
    finally:
        conn.close()


@bp.post('/api/ai/executive-summary')
@need()
def exec_summary():
    conn = get_connection()
    try:
        prompts = load_prompts(conn)
        exec_m = compute_executive_metrics(conn)
        context_json, used_ids = build_context(conn, question='executive posture risk reduction sla mttr crown jewel')
        prompt_text = prompts['executive_summary'].format(context=context_json)
        ans, source, model, note = query_ai(prompt_text, prompts['system'])
        top_asset_ids = [a['asset_id'] for a in exec_m['top_risky_assets'][:5]]
        if ans:
            return jsonify(answer=ans, source=source, model=model, note=note, records_used=top_asset_ids or used_ids)

        top_svc = exec_m['top_risky_business_services'][0]['business_service'] if exec_m['top_risky_business_services'] else 'N/A'
        ap_cnt = exec_m['attack_paths_to_crown_jewels']['count']
        emg_mttr = exec_m['mttr_by_urgency'].get('EMERGENCY', 0)
        summary = (
            f"Current aggregate risk is {exec_m['current_risk']} ({exec_m['risk_reduction_pct']}% vs baseline {exec_m['baseline_risk']}), "
            f"with {exec_m['sla_compliance_pct']}% SLA compliance and {emg_mttr}d Emergency MTTR. "
            f"Highest-exposure business service is {top_svc}, with {ap_cnt} active attack path(s) to crown jewels and "
            f"{exec_m['risk_accepted']['count']} accepted risk exception(s). "
            f"Recommended action: remediate the top choke-point asset to cut crown-jewel exposure."
        )
        return jsonify(
            answer=summary,
            source='rules',
            model='rule-engine',
            note=note,
            records_used=top_asset_ids,
        )
    finally:
        conn.close()
