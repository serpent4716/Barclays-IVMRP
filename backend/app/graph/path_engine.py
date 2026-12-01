"""NetworkX-based real attack path engine, choke-point analyzer, and what-if simulator."""
from itertools import islice
import networkx as nx
from ..core.config import CRIT_MAP
from .arbac import analyze_arbac_attack_patterns

EDGE_TYPES = {
    'network_reachable',
    'calls_service',
    'shares_credential',
    'cloud_trust',
    'container_to_host',
    'depends_on',
}

FOOTHOLD_CATEGORIES = {
    'rce', 'auth_bypass', 'injection', 'command_injection', 'deserialization',
    'privilege_escalation', 'credential_exposure', 'secret_exposure', 'ssrf',
    'path_traversal', 'remote_code_execution',
}

FOOTHOLD_CWES = {
    'CWE-78', 'CWE-77', 'CWE-89', 'CWE-94', 'CWE-287', 'CWE-306',
    'CWE-502', 'CWE-798', 'CWE-269', 'CWE-918', 'CWE-22',
}


def normalize_relationship(r) -> dict:
    if isinstance(r, (list, tuple)):
        return {
            'source_asset_id': r[0],
            'target_asset_id': r[1],
            'edge_type': 'network_reachable',
            'direction': 'directed',
            'protocol': None,
            'port': None,
            'source': 'manual',
            'confidence': 1.0,
        }
    return {
        'source_asset_id': r['source_asset_id'],
        'target_asset_id': r['target_asset_id'],
        'edge_type': r.get('edge_type') or 'network_reachable',
        'direction': r.get('direction') or 'directed',
        'protocol': r.get('protocol'),
        'port': r.get('port'),
        'source': r.get('source') or 'manual',
        'confidence': float(r.get('confidence', 1.0)),
        'enabling_finding_id': r.get('enabling_finding_id'),
        'rule_id': r.get('rule_id'),
    }


def foothold_findings_for_asset(aid: str, active_by_asset: dict) -> list[dict]:
    """Returns active findings on asset `aid` that give an attacker a lateral/foothold capability."""
    out = []
    for f in active_by_asset.get(aid, []):
        cat = (f.get('category') or '').lower()
        cwe = (f.get('cwe') or '').upper()
        if (
            f.get('finding_type') == 'secret_exposure'
            or cat in FOOTHOLD_CATEGORIES
            or cwe in FOOTHOLD_CWES
            or f.get('kev')
            or float(f.get('cvss_score') or 0) >= 7.0
        ):
            out.append(f)
    out.sort(key=lambda x: -float(x.get('risk_score') or 0))
    return out


def is_entry_point(asset: dict, active_by_asset: dict | None = None) -> bool:
    if not asset.get('internet_exposed'):
        return False
    if active_by_asset is None:
        return True
    for f in active_by_asset.get(asset['asset_id'], []):
        cat = (f.get('category') or '').lower()
        if (
            f.get('kev')
            or float(f.get('epss') or 0) >= 0.3
            or float(f.get('cvss_score') or 0) >= 7.0
            or cat in FOOTHOLD_CATEGORIES
            or f.get('finding_type') == 'secret_exposure'
        ):
            return True
    return False


def is_target_asset(asset: dict) -> bool:
    return bool(asset.get('crown_jewel') or asset.get('sensitive_data'))


def _build_active_findings_index(findings: dict | None, excluded_finding_ids: set[str] | None = None) -> dict | None:
    if findings is None:
        return None
    excluded = excluded_finding_ids or set()
    idx = {}
    for f in findings.values():
        if f.get('finding_id') in excluded:
            continue
        if f.get('status') in ('VERIFIED', 'CLOSED'):
            continue
        idx.setdefault(f['asset_id'], []).append(f)
    return idx


def compute_detailed_paths(
    assets: dict,
    relationships: list,
    findings: dict | None = None,
    intel: dict | None = None,
    max_hops: int = 6,
    excluded_finding_ids: set[str] | None = None,
    arbac_rules: list[dict] | None = None,
    max_paths_per_pair: int = 8,
    max_total_paths: int = 200,
) -> dict:
    """
    Computes ranked NetworkX attack paths from entry points to targets, enforcing hop feasibility
    when findings are provided and optionally folding in ARBAC-derived role-escalation edges.
    """
    active_by_asset = _build_active_findings_index(findings, excluded_finding_ids)
    rels = [normalize_relationship(r) for r in relationships]

    arbac_res = {'role_patterns': [], 'derived_edges': [], 'reachable_roles': []}
    if findings is not None and arbac_rules and len(assets) <= 500:
        arbac_res = analyze_arbac_attack_patterns(
            assets, findings, arbac_rules, rels, excluded_finding_ids=excluded_finding_ids
        )
        rels = rels + [normalize_relationship(e) for e in arbac_res['derived_edges']]

    G = nx.DiGraph()
    for aid in assets:
        G.add_node(aid)

    for rel in rels:
        u, v = rel['source_asset_id'], rel['target_asset_id']
        if u not in assets or v not in assets or u == v:
            continue

        def _maybe_add(src, dst, r_meta):
            enabling_id = r_meta.get('enabling_finding_id')
            enabling_cve = None
            enabling_score = 50.0
            if active_by_asset is not None:
                if r_meta.get('source') == 'derived' and enabling_id:
                    f_obj = findings.get(enabling_id) if findings else None
                    if f_obj:
                        enabling_cve = f_obj.get('cve_id')
                        enabling_score = float(f_obj.get('risk_score') or 50.0)
                else:
                    fh = foothold_findings_for_asset(src, active_by_asset)
                    if not fh:
                        return
                    enabling_id = fh[0]['finding_id']
                    enabling_cve = fh[0]['cve_id']
                    enabling_score = float(fh[0].get('risk_score') or 50.0)
            G.add_edge(
                src, dst,
                edge_type=r_meta['edge_type'],
                protocol=r_meta.get('protocol'),
                port=r_meta.get('port'),
                source=r_meta['source'],
                confidence=r_meta['confidence'],
                enabling_finding_id=enabling_id,
                enabling_cve=enabling_cve,
                enabling_score=enabling_score,
            )

        _maybe_add(u, v, rel)
        if rel['direction'] == 'bidirectional':
            _maybe_add(v, u, rel)

    entries = [aid for aid, a in assets.items() if is_entry_point(a, active_by_asset)]
    targets = {aid for aid, a in assets.items() if is_target_asset(a)}

    detailed_paths = []
    for s in entries:
        if len(detailed_paths) >= max_total_paths:
            break
        # O(V+E) reachability pre-filter avoids expensive simple-path enumeration on disconnected/large graphs
        lengths = nx.single_source_shortest_path_length(G, s, cutoff=max_hops)
        reachable_targets = [t for t in targets if t != s and t in lengths]
        for t in reachable_targets:
            if len(detailed_paths) >= max_total_paths:
                break
            for p in islice(nx.all_simple_paths(G, s, t, cutoff=max_hops), max_paths_per_pair):
                hops = []
                hop_scores = []
                confs = []
                for i in range(len(p) - 1):
                    edata = G[p[i]][p[i + 1]]
                    hops.append({
                        'source': p[i],
                        'target': p[i + 1],
                        'edge_type': edata.get('edge_type', 'network_reachable'),
                        'protocol': edata.get('protocol'),
                        'port': edata.get('port'),
                        'source_origin': edata.get('source', 'manual'),
                        'enabling_finding_id': edata.get('enabling_finding_id'),
                        'enabling_cve': edata.get('enabling_cve'),
                    })
                    hop_scores.append(float(edata.get('enabling_score', 50.0)))
                    confs.append(float(edata.get('confidence', 1.0)))

                tgt = assets[t]
                tgt_crit = CRIT_MAP.get(tgt.get('criticality', 'low'), 4) * 10.0
                tgt_val = min(100.0, tgt_crit + (15.0 if tgt.get('crown_jewel') else 0.0) + (10.0 if tgt.get('sensitive_data') else 0.0))
                avg_hop = sum(hop_scores) / len(hop_scores) if hop_scores else 50.0
                avg_conf = sum(confs) / len(confs) if confs else 1.0
                hop_penalty = max(0.0, (len(p) - 2) * 3.0)
                path_risk = max(1, min(100, round((0.55 * avg_hop + 0.45 * tgt_val) * avg_conf - hop_penalty)))

                detailed_paths.append({
                    'path': p,
                    'names': [assets[x]['name'] for x in p],
                    'target': tgt['name'],
                    'target_id': t,
                    'hops': len(p) - 1,
                    'path_risk': path_risk,
                    'hop_details': hops,
                })

    detailed_paths.sort(key=lambda x: (-x['path_risk'], x['hops']))
    return {
        'detailed_paths': detailed_paths,
        'graph': G,
        'arbac': arbac_res,
        'relationships': rels,
    }


def compute_paths(
    assets: dict,
    relationships: list,
    findings: dict | None = None,
    intel: dict | None = None,
    max_hops: int = 6,
    excluded_finding_ids: set[str] | None = None,
    arbac_rules: list[dict] | None = None,
) -> list[list[str]]:
    """Returns attack path node-ID lists ordered by path risk."""
    res = compute_detailed_paths(
        assets, relationships, findings=findings, intel=intel,
        max_hops=max_hops, excluded_finding_ids=excluded_finding_ids,
        arbac_rules=arbac_rules,
    )
    return [p['path'] for p in res['detailed_paths']]


def compute_choke_points(detailed_paths: list[dict], findings: dict, assets: dict) -> list[dict]:
    """Identifies assets and enabling findings whose remediation breaks the most attack paths."""
    total_paths = len(detailed_paths)
    if total_paths == 0:
        return []

    by_finding = {}
    by_asset = {}
    for idx, p in enumerate(detailed_paths):
        seen_f = set()
        seen_a = set()
        for h in p.get('hop_details', []):
            fid = h.get('enabling_finding_id')
            if fid and fid not in seen_f:
                seen_f.add(fid)
                by_finding.setdefault(fid, set()).add(idx)
            src = h.get('source')
            if src and src not in seen_a:
                seen_a.add(src)
                by_asset.setdefault(src, set()).add(idx)

    choke_points = []
    for fid, pidxs in by_finding.items():
        f = findings.get(fid, {})
        aid = f.get('asset_id', '')
        aname = assets.get(aid, {}).get('name', aid)
        cuts = len(pidxs)
        asset_enablers = [
            af['finding_id'] for af in foothold_findings_for_asset(aid, {aid: [x for x in findings.values() if x.get('asset_id') == aid and x.get('status') not in ('VERIFIED', 'CLOSED')]})
        ]
        choke_points.append({
            'kind': 'finding',
            'finding_id': fid,
            'enabling_finding_ids': asset_enablers or [fid],
            'cve_id': f.get('cve_id', fid),
            'title': f.get('title', fid),
            'asset_id': aid,
            'asset_name': aname,
            'paths_cut': cuts,
            'total_paths': total_paths,
            'recommendation': f"Fix {f.get('cve_id', fid)} on {aname} first to cut {cuts} path(s)",
        })

    for aid, pidxs in by_asset.items():
        if any(c['asset_id'] == aid for c in choke_points):
            continue
        aname = assets.get(aid, {}).get('name', aid)
        cuts = len(pidxs)
        choke_points.append({
            'kind': 'asset',
            'finding_id': None,
            'enabling_finding_ids': [],
            'cve_id': None,
            'title': aname,
            'asset_id': aid,
            'asset_name': aname,
            'paths_cut': cuts,
            'total_paths': total_paths,
            'recommendation': f"Isolate or patch {aname} first to cut {cuts} path(s)",
        })

    choke_points.sort(key=lambda x: (bool(assets.get(x['asset_id'], {}).get('crown_jewel')), -x['paths_cut'], x['asset_name']))
    return choke_points


def simulate_what_if(
    assets: dict,
    relationships: list,
    findings: dict,
    intel: dict,
    fixed_finding_ids: list[str],
    max_hops: int = 6,
    arbac_rules: list[dict] | None = None,
) -> dict:
    """Non-destructive what-if simulation: marks findings as fixed in-memory and recomputes paths."""
    before = compute_detailed_paths(
        assets, relationships, findings=findings, intel=intel,
        max_hops=max_hops, arbac_rules=arbac_rules,
    )
    after = compute_detailed_paths(
        assets, relationships, findings=findings, intel=intel,
        max_hops=max_hops, excluded_finding_ids=set(fixed_finding_ids or []),
        arbac_rules=arbac_rules,
    )
    after_keys = {tuple(p['path']) for p in after['detailed_paths']}
    eliminated = [p for p in before['detailed_paths'] if tuple(p['path']) not in after_keys]
    return {
        'fixed_finding_ids': list(fixed_finding_ids or []),
        'before_count': len(before['detailed_paths']),
        'after_count': len(after['detailed_paths']),
        'paths_eliminated': len(eliminated),
        'remaining_paths': after['detailed_paths'],
        'eliminated_paths': eliminated,
        'arbac_before_count': len(before['arbac']['role_patterns']),
        'arbac_after_count': len(after['arbac']['role_patterns']),
    }


def build_topology_graph(
    assets: dict,
    findings: dict,
    relationships: list,
    attack_paths: list,
    detailed_paths: list[dict] | None = None,
    choke_points: list[dict] | None = None,
    arbac_patterns: list[dict] | None = None,
    snapshot_ts: str | None = None,
) -> dict:
    nodes = []
    findings_list = list(findings.values())
    for aid, a in assets.items():
        asset_findings = [f for f in findings_list if f['asset_id'] == aid]
        vulns_count = len(asset_findings)
        max_risk = max([f['risk_score'] for f in asset_findings], default=0)
        on_path = any(aid in p for p in attack_paths)
        nodes.append({
            'id': aid,
            'name': a['name'],
            'asset_type': a.get('asset_type', ''),
            'business_service': a.get('business_service', ''),
            'business_unit': a.get('business_unit', ''),
            'owner': a.get('owner', ''),
            'criticality': a.get('criticality', 'low'),
            'internet_exposed': bool(a.get('internet_exposed', 0)),
            'customer_facing': bool(a.get('customer_facing', 0)),
            'crown_jewel': bool(a.get('crown_jewel', 0)),
            'sensitive_data': bool(a.get('sensitive_data', 0)),
            'regulatory_relevance': bool(a.get('regulatory_relevance', 0)),
            'ip': a.get('ip', ''),
            'vulns_count': vulns_count,
            'max_risk': max_risk,
            'on_attack_path': on_path,
        })

    edges = []
    for raw_r in relationships:
        r = normalize_relationship(raw_r)
        s, t = r['source_asset_id'], r['target_asset_id']
        on_path_edge = any(
            (s in p and t in p and p.index(t) == p.index(s) + 1)
            or (r['direction'] == 'bidirectional' and t in p and s in p and p.index(s) == p.index(t) + 1)
            for p in attack_paths
        )
        edges.append({
            'source': s,
            'target': t,
            'edge_type': r['edge_type'],
            'direction': r['direction'],
            'protocol': r.get('protocol'),
            'port': r.get('port'),
            'source_origin': r.get('source', 'manual'),
            'confidence': r.get('confidence', 1.0),
            'on_attack_path': on_path_edge,
        })

    if detailed_paths is not None:
        paths_data = detailed_paths
    else:
        paths_data = [
            {
                'path': p,
                'names': [assets[x]['name'] for x in p],
                'target': assets[p[-1]]['name'],
                'hops': len(p) - 1,
            }
            for p in attack_paths
        ]

    return {
        'nodes': nodes,
        'edges': edges,
        'paths': paths_data,
        'choke_points': choke_points or [],
        'arbac_patterns': arbac_patterns or [],
        'snapshot_ts': snapshot_ts,
    }
