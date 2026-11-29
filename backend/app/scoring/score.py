"""Deterministic 0-100 risk scoring engine for CVEs and secret_exposure findings."""
from ..core.config import CRIT_MAP
from .factors import format_factors


def risk_level(score_val):
    if score_val >= 80:
        return 'CRITICAL'
    if score_val >= 60:
        return 'HIGH'
    if score_val >= 40:
        return 'MEDIUM'
    return 'LOW'


def _score_secret_exposure(f, a, w, on_path):
    meta = f.get('secret_metadata') or {}
    validity = meta.get('validity', 'unknown')
    exposure = meta.get('exposure', 'private repo')
    secret_type = meta.get('secret_type', 'API key')

    val_pts = {'active': 25.0, 'unknown': 15.0, 'revoked': 0.0}.get(validity, 15.0)
    exp_pts = {'public repo': 25.0, 'artifact': 15.0, 'private repo': 10.0}.get(exposure, 10.0)
    type_pts = {'private key': 20.0, 'API key': 15.0, 'token': 15.0, 'password': 15.0}.get(secret_type, 15.0)

    fx = [
        ('Secret Validity', validity.upper(), val_pts, 25.0),
        ('Secret Exposure', exposure.upper(), exp_pts, 25.0),
        ('Secret Type', secret_type.upper(), type_pts, 20.0),
        ('Internet Exposure', a['internet_exposed'], w['internet'] * a['internet_exposed'], w['internet']),
        ('Asset Criticality', a['criticality'].upper(), CRIT_MAP[a['criticality']] / 10 * w['criticality'], w['criticality']),
        ('Sensitive / Crown Jewel', bool(a['sensitive_data'] or a['crown_jewel']), w['sensitive'] if (a['sensitive_data'] or a['crown_jewel']) else 0.0, w['sensitive']),
        ('Attack Path Influence', on_path, w['attack_path'] * on_path, w['attack_path']),
    ]
    sc = min(100, round(sum(x[2] for x in fx)))
    return sc, False, 0.0, format_factors(fx)


def _path_influence_points(asset_id, attack_paths, weight):
    matched = []
    for p in attack_paths:
        nodes = p['path'] if isinstance(p, dict) else p
        if asset_id in nodes:
            matched.append(max(1, len(nodes) - 1))
    if not matched:
        return False, 0.0
    path_count = len(matched)
    min_hops = min(matched)
    factor = min(1.0, 0.5 + 0.25 * min(path_count, 2) + 0.25 / min_hops)
    return True, round(weight * factor, 2)


def score_finding(f, assets, intel, attack_paths):
    a = assets[f['asset_id']]
    w = intel['weights']
    on_path, ap_pts = _path_influence_points(f['asset_id'], attack_paths, w['attack_path'])

    if f.get('finding_type') == 'secret_exposure':
        return _score_secret_exposure(f, a, w, on_path)

    kev = f['cve_id'] in intel['kev']
    rw = f['cve_id'] in intel.get('kev_ransomware', set())
    ep = intel['epss'].get(f['cve_id'], 0)
    env = (a.get('environment') or 'prod').lower()
    env_mult = {'prod': 1.0, 'test': 0.4, 'dev': 0.0}.get(env, 1.0)
    w_rw = float(w.get('ransomware', 5.0))
    w_env = float(w.get('environment', 5.0))
    fx = [
        ('CVSS', f['cvss_score'], f['cvss_score'] / 10 * w['cvss'], w['cvss']),
        ('Known Exploited (KEV)', kev, w['kev'] * kev, w['kev']),
        ('Ransomware Campaign', rw, w_rw * rw, w_rw),
        ('EPSS', ep, ep * w['epss'], w['epss']),
        ('Internet Exposure', a['internet_exposed'], w['internet'] * a['internet_exposed'], w['internet']),
        ('Asset Criticality', a['criticality'].upper(), CRIT_MAP[a['criticality']] / 10 * w['criticality'], w['criticality']),
        ('Environment', env.upper(), round(w_env * env_mult, 2), w_env),
        ('Sensitive Data', a['sensitive_data'], w['sensitive'] * a['sensitive_data'], w['sensitive']),
        ('Regulatory Impact', a['regulatory_relevance'], w['regulatory'] * a['regulatory_relevance'], w['regulatory']),
        ('Attack Path Influence', on_path, ap_pts, w['attack_path']),
    ]
    sc = min(100, round(sum(x[2] for x in fx)))
    return sc, kev, ep, format_factors(fx)
