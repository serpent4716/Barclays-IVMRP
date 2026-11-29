"""ARBAC97 (Administrative Role-Based Access Control) role-based attack pattern analyzer."""
from collections import deque

FOOTHOLD_CATS = {
    'rce', 'auth_bypass', 'injection', 'command_injection', 'deserialization',
    'privilege_escalation', 'credential_exposure', 'secret_exposure', 'ssrf',
    'path_traversal', 'remote_code_execution',
}


def _finding_matches_category(f: dict, req_cat: str | None) -> bool:
    if not req_cat:
        return True
    req = req_cat.lower().strip()
    cat = (f.get('category') or '').lower()
    ftype = (f.get('finding_type') or '').lower()
    cwe = (f.get('cwe') or '').upper()
    if req == 'secret_exposure' and ftype == 'secret_exposure':
        return True
    if cat == req:
        return True
    if req == 'auth_bypass' and (cat == 'identity' or cwe in ('CWE-287', 'CWE-306', 'CWE-862', 'CWE-863')):
        return True
    if req == 'rce' and (
        cwe in ('CWE-78', 'CWE-77', 'CWE-94', 'CWE-502', 'CWE-917')
        or (f.get('kev') and float(f.get('cvss_score') or 0) >= 9.0)
    ):
        return True
    if req == 'privilege_escalation' and cwe in ('CWE-269', 'CWE-250', 'CWE-732'):
        return True
    return False


def analyze_arbac_attack_patterns(
    assets: dict,
    findings: dict,
    arbac_rules: list[dict],
    relationships: list | None = None,
    excluded_finding_ids: set[str] | None = None,
    max_role_hops: int = 6,
) -> dict:
    """
    Evaluates ARBAC97 user-role (UA), can_assign (CR), and permission-assignment (PA)
    reachability to uncover role-based privilege-escalation attack patterns.
    """
    excluded = excluded_finding_ids or set()
    active_findings = [
        f for f in (findings or {}).values()
        if f.get('finding_id') not in excluded
        and f.get('status') not in ('VERIFIED', 'CLOSED')
    ]
    by_asset = {}
    for f in active_findings:
        by_asset.setdefault(f['asset_id'], []).append(f)

    ua_rules = [r for r in arbac_rules if r.get('rule_type') == 'user_role']
    cr_rules = [r for r in arbac_rules if r.get('rule_type') == 'can_assign']
    pa_rules = [r for r in arbac_rules if r.get('rule_type') == 'permission_assignment']

    # Seed initial roles from UA rules + implicit internet-exposed exploitable foothold roles
    initial_states = []
    for r in ua_rules:
        aid = r.get('asset_id')
        req_cat = r.get('required_finding_category')
        enabling = None
        if aid and aid in assets:
            cand = [f for f in by_asset.get(aid, []) if _finding_matches_category(f, req_cat)]
            if req_cat and not cand:
                continue
            if cand:
                enabling = max(cand, key=lambda x: x.get('risk_score', 0))
        elif req_cat:
            cand = [f for f in active_findings if _finding_matches_category(f, req_cat)]
            if not cand:
                continue
            enabling = max(cand, key=lambda x: x.get('risk_score', 0))
        initial_states.append({
            'role': r['target_role'],
            'start_role': r['target_role'],
            'start_asset_id': aid or (enabling['asset_id'] if enabling else None),
            'enabling_finding': enabling,
            'rule_id': r['rule_id'],
        })

    # Implicit ingress role if an internet-exposed asset has an active exploitable finding
    for aid, a in assets.items():
        if a.get('internet_exposed'):
            af = [
                f for f in by_asset.get(aid, [])
                if f.get('kev') or f.get('cvss_score', 0) >= 7.0 or (f.get('category') or '').lower() in FOOTHOLD_CATS
                or f.get('finding_type') == 'secret_exposure'
            ]
            if af:
                top_f = max(af, key=lambda x: x.get('risk_score', 0))
                if not any(s['role'] == 'public_ingress' and s['start_asset_id'] == aid for s in initial_states):
                    initial_states.append({
                        'role': 'public_ingress',
                        'start_role': 'public_ingress',
                        'start_asset_id': aid,
                        'enabling_finding': top_f,
                        'rule_id': f'UA-INGRESS-{aid}',
                    })

    pa_by_role = {}
    for pa in pa_rules:
        pa_by_role.setdefault(pa['target_role'], []).append(pa)

    role_patterns = []
    derived_edges = []
    seen_derived = set()
    all_reachable_roles = set()

    for init in initial_states:
        start_role = init['role']
        start_aid = init['start_asset_id']
        all_reachable_roles.add(start_role)

        # BFS over (current_role, frozenset_of_roles, steps_tuple)
        q = deque([(start_role, frozenset([start_role]), ())])
        visited_roles = {start_role}

        while q:
            curr_role, held_roles, steps = q.popleft()

            # Check if curr_role grants permission on a target asset (PA)
            for pa in pa_by_role.get(curr_role, []):
                target_aid = pa.get('asset_id')
                if not target_aid or target_aid not in assets:
                    continue
                target_asset = assets[target_aid]
                if not steps and start_aid == target_aid:
                    continue
                f_scores = [
                    s['finding_score'] for s in steps if s.get('finding_score') is not None
                ]
                if init['enabling_finding']:
                    f_scores.append(init['enabling_finding'].get('risk_score', 50))
                avg_f = sum(f_scores) / len(f_scores) if f_scores else 50.0
                target_bonus = 20.0 if target_asset.get('crown_jewel') else (10.0 if target_asset.get('sensitive_data') else 0.0)
                pattern_risk = min(100, round(avg_f * 0.75 + target_bonus + min(15.0, len(steps) * 3.0)))

                role_chain = [start_role] + [s['target_role'] for s in steps]
                role_patterns.append({
                    'pattern_id': f"ARBAC-{len(role_patterns) + 1:03d}",
                    'start_asset_id': start_aid,
                    'start_asset_name': assets[start_aid]['name'] if start_aid in assets else 'external',
                    'target_asset_id': target_aid,
                    'target_asset_name': target_asset['name'],
                    'start_role': start_role,
                    'target_role': curr_role,
                    'role_chain': role_chain,
                    'hops': len(steps),
                    'risk_score': pattern_risk,
                    'steps': list(steps),
                })

                if start_aid and start_aid != target_aid:
                    ek = (start_aid, target_aid, curr_role)
                    if ek not in seen_derived:
                        seen_derived.add(ek)
                        enabling_fid = next((s['enabling_finding_id'] for s in steps if s.get('enabling_finding_id')), None)
                        if not enabling_fid and init['enabling_finding']:
                            enabling_fid = init['enabling_finding'].get('finding_id')
                        derived_edges.append({
                            'source_asset_id': start_aid,
                            'target_asset_id': target_aid,
                            'edge_type': 'cloud_trust',
                            'direction': 'directed',
                            'protocol': 'ARBAC',
                            'port': None,
                            'source': 'derived',
                            'confidence': float(pa.get('confidence', 0.9)),
                            'rule_id': pa['rule_id'],
                            'role_chain': role_chain,
                            'enabling_finding_id': enabling_fid,
                        })

            if len(steps) >= max_role_hops:
                continue

            # Evaluate CR (can_assign) transitions
            for cr in cr_rules:
                admin = cr.get('admin_role')
                if admin and admin not in held_roles:
                    continue
                pre_raw = (cr.get('precondition') or '').strip()
                if pre_raw and pre_raw.upper() != 'TRUE':
                    req_pre = {p.strip() for p in pre_raw.split(',') if p.strip()}
                    if not req_pre.issubset(held_roles):
                        continue

                next_role = cr['target_role']
                if next_role in visited_roles:
                    continue

                req_cat = cr.get('required_finding_category')
                rule_aid = cr.get('asset_id')
                enabling = None
                if req_cat:
                    pool = by_asset.get(rule_aid, []) if rule_aid else active_findings
                    cand = [f for f in pool if _finding_matches_category(f, req_cat)]
                    if not cand:
                        continue
                    enabling = max(cand, key=lambda x: x.get('risk_score', 0))

                visited_roles.add(next_role)
                all_reachable_roles.add(next_role)
                step_rec = {
                    'rule_id': cr['rule_id'],
                    'admin_role': admin or '*',
                    'precondition': pre_raw or 'TRUE',
                    'target_role': next_role,
                    'asset_id': rule_aid or (enabling['asset_id'] if enabling else None),
                    'enabling_finding_id': enabling['finding_id'] if enabling else None,
                    'enabling_cve': enabling['cve_id'] if enabling else None,
                    'finding_score': enabling['risk_score'] if enabling else None,
                    'required_category': req_cat,
                }
                q.append((next_role, held_roles | {next_role}, steps + (step_rec,)))

    role_patterns.sort(key=lambda p: (-p['risk_score'], p['hops']))
    return {
        'role_patterns': role_patterns,
        'derived_edges': derived_edges,
        'reachable_roles': sorted(all_reachable_roles),
    }
