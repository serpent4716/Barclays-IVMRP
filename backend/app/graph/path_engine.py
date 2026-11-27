"""Attack path BFS traversal and topology graph builder."""
from collections import deque


def compute_paths(assets, relationships):
    """BFS from internet-exposed assets to crown jewels."""
    adj = {}
    for a, b in relationships:
        adj.setdefault(a, []).append(b)
    out = []
    for s in [a for a in assets.values() if a['internet_exposed']]:
        q = deque([[s['asset_id']]])
        while q:
            p = q.popleft()
            if len(p) > 1 and assets[p[-1]]['crown_jewel']:
                out.append(p)
            for n in adj.get(p[-1], []):
                if n not in p:
                    q.append(p + [n])
    return out


def build_topology_graph(assets, findings, relationships, attack_paths):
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
            'on_attack_path': on_path
        })

    edges = []
    for s, t in relationships:
        on_path_edge = any(s in p and t in p and p.index(t) == p.index(s) + 1 for p in attack_paths)
        edges.append({
            'source': s,
            'target': t,
            'on_attack_path': on_path_edge
        })

    paths_data = [
        {
            'path': p,
            'names': [assets[x]['name'] for x in p],
            'target': assets[p[-1]]['name'],
            'hops': len(p) - 1
        }
        for p in attack_paths
    ]
    return dict(nodes=nodes, edges=edges, paths=paths_data)
