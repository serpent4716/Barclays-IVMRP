"""Field-mapping normalization for heterogeneous scanner feeds."""


def normalize_record(cfg, record):
    m = cfg.get('map', {})
    g = lambda k: record.get(m[k]) if k in m else record.get(k)
    return dict(
        cve_id=g('cve_id'),
        host=g('host'),
        first_seen=g('first_seen') or '2026-11-08',
        source=cfg['name'],
        source_type=cfg['type'],
    )
