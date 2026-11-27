"""Deterministic 0-100 risk scoring engine."""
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


def score_finding(f, assets, intel, attack_paths):
    a = assets[f['asset_id']]
    w = intel['weights']
    kev = f['cve_id'] in intel['kev']
    ep = intel['epss'].get(f['cve_id'], 0)
    on_path = any(f['asset_id'] in p for p in attack_paths)
    fx = [
        ('CVSS', f['cvss_score'], f['cvss_score'] / 10 * w['cvss'], w['cvss']),
        ('Known Exploited (KEV)', kev, w['kev'] * kev, w['kev']),
        ('EPSS', ep, ep * w['epss'], w['epss']),
        ('Internet Exposure', a['internet_exposed'], w['internet'] * a['internet_exposed'], w['internet']),
        ('Asset Criticality', a['criticality'].upper(), CRIT_MAP[a['criticality']] / 10 * w['criticality'], w['criticality']),
        ('Sensitive Data', a['sensitive_data'], w['sensitive'] * a['sensitive_data'], w['sensitive']),
        ('Regulatory Impact', a['regulatory_relevance'], w['regulatory'] * a['regulatory_relevance'], w['regulatory']),
        ('Attack Path Influence', on_path, w['attack_path'] * on_path, w['attack_path']),
    ]
    sc = round(sum(x[2] for x in fx))
    return sc, kev, ep, format_factors(fx)
