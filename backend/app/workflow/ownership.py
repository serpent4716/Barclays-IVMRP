"""Priority-ordered ownership rule evaluation and unowned queue support."""


def _asset_env(asset: dict) -> str:
    if asset.get('environment'):
        return str(asset['environment']).lower()
    name = (asset.get('name') or '').lower()
    if 'prod' in name or 'core-db' in name or 'gateway' in name or 'lb-' in name:
        return 'prod'
    if 'dev' in name or 'laptop' in name or 'staging' in name or 'test' in name:
        return 'non-prod'
    return 'prod'


def evaluate_ownership(asset: dict, category: str, rules: list[dict], fallback_routing: dict | None = None):
    """
    Evaluates ownership rules in priority order (lowest priority number first).
    Returns (team, individual, matched_rule_id, reason, unowned).
    """
    ordered = sorted([r for r in rules if r.get('enabled', True)], key=lambda x: (int(x.get('priority', 100)), x['rule_id']))
    asset_tags = {str(t).lower() for t in (asset.get('aliases') or [])}
    asset_tags.add((asset.get('name') or '').lower())
    env = _asset_env(asset)

    for r in ordered:
        reasons = []
        if r.get('asset_tag'):
            if r['asset_tag'].lower() not in asset_tags:
                continue
            reasons.append(f"asset_tag={r['asset_tag']}")
        if r.get('business_unit'):
            if (asset.get('business_unit') or '').lower() != r['business_unit'].lower():
                continue
            reasons.append(f"business_unit={r['business_unit']}")
        if r.get('asset_type'):
            if (asset.get('asset_type') or '').lower() != r['asset_type'].lower():
                continue
            reasons.append(f"asset_type={r['asset_type']}")
        if r.get('category'):
            if (category or '').lower() != r['category'].lower():
                continue
            reasons.append(f"category={r['category']}")
        if r.get('environment'):
            if env != r['environment'].lower():
                continue
            reasons.append(f"environment={r['environment']}")

        why = f"Matched rule {r['rule_id']} (priority {r.get('priority', 100)}): " + (', '.join(reasons) or 'catch-all')
        return r['team'], r.get('individual'), r['rule_id'], why, False

    if fallback_routing and category in fallback_routing:
        tm = fallback_routing[category]
        return tm, asset.get('owner'), None, f"Fallback category routing: {category} -> {tm}", False

    return 'unassigned', None, None, 'No matching ownership rule (placed in unowned queue)', True
