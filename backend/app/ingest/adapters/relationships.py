"""Relationship / CMDB / Cloud inventory import adapter (JSON and CSV)."""
import csv
import io
import json
from ...graph.path_engine import EDGE_TYPES


def parse_relationships_payload(content: bytes, filename: str = 'relationships.json') -> list[dict]:
    """Parses CMDB / cloud inventory relationship exports (JSON or CSV) into normalized edge dicts."""
    text = content.decode('utf-8', errors='ignore').strip()
    if not text:
        raise ValueError('empty relationship payload')

    rows = []
    if filename.lower().endswith('.csv') or (not text.startswith('[') and not text.startswith('{')):
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
    else:
        data = json.loads(text)
        if isinstance(data, dict):
            rows = data.get('relationships') or data.get('edges') or data.get('records') or []
        elif isinstance(data, list):
            rows = data
        else:
            raise ValueError('unsupported relationship JSON structure')

    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        src = (r.get('source_asset_id') or r.get('source') or r.get('from') or '').strip()
        dst = (r.get('target_asset_id') or r.get('target') or r.get('to') or '').strip()
        if not src or not dst:
            continue
        etype = (r.get('edge_type') or r.get('type') or 'network_reachable').strip()
        if etype not in EDGE_TYPES:
            etype = 'network_reachable'
        direction = (r.get('direction') or 'directed').strip().lower()
        if direction not in ('directed', 'bidirectional'):
            direction = 'directed'
        port_raw = r.get('port')
        port = int(port_raw) if str(port_raw or '').strip().isdigit() else None
        conf_raw = r.get('confidence')
        conf = float(conf_raw) if str(conf_raw or '').strip() else 1.0
        out.append({
            'source_asset_id': src,
            'target_asset_id': dst,
            'edge_type': etype,
            'direction': direction,
            'protocol': (r.get('protocol') or None),
            'port': port,
            'source': (r.get('origin') or r.get('source_type') or 'imported').strip(),
            'confidence': max(0.0, min(1.0, conf)),
        })

    if not out:
        raise ValueError('no valid relationship rows found')
    return out
