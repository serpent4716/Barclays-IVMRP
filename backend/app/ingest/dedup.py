"""Deduplication helpers supporting both CVE and fingerprinted secret_exposure findings."""


def deduplicate_records(sources, assets_idx, intel_nvd, normalize_fn):
    dedup = {}
    errors = []
    raw_count = 0
    src_counts = {}

    for sid, cfg in sources.items():
        src_counts[cfg['name']] = dict(type=cfg['type'], records=len(cfg['records']))
        for r in cfg['records']:
            raw_count += 1
            n = normalize_fn(cfg, r)
            aid = assets_idx.get(str(n['host']).lower())
            if not aid or n['cve_id'] not in intel_nvd:
                errors.append({'source': n['source'], 'record': r, 'error': 'unmapped asset or unknown vulnerability id'})
                continue

            fp = r.get('secret_fingerprint')
            if fp:
                k = ('secret', fp, aid)
            else:
                k = (n['cve_id'], aid)

            if k in dedup:
                if n['source'] not in dedup[k]['sources']:
                    dedup[k]['sources'].append(n['source'])
                dedup[k]['first_seen'] = min(dedup[k]['first_seen'], n['first_seen'])
            else:
                v = intel_nvd[n['cve_id']]
                dedup[k] = dict(
                    cve_id=n['cve_id'],
                    real_cve=n['cve_id'].startswith('CVE-'),
                    asset_id=aid,
                    title=v['title'],
                    cvss_score=v['cvss_score'],
                    cwe=v['cwe'],
                    category=v['category'],
                    first_seen=n['first_seen'],
                    sources=[n['source']],
                    status='OPEN',
                    finding_type=r.get('finding_type', 'cve'),
                    secret_fingerprint=fp,
                    secret_metadata=r.get('secret_metadata'),
                )

    return dedup, errors, raw_count, src_counts
