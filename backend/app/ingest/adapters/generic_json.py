"""Generic JSON scanner adapter with optional custom field mapping."""
import json
from .base import ScannerAdapter, default_today


class GenericJsonAdapter(ScannerAdapter):
    name = 'generic_json'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            data = json.loads(content.decode('utf-8', errors='ignore'))
            return isinstance(data, list) or (isinstance(data, dict) and isinstance(data.get('records'), list))
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        data = json.loads(content.decode('utf-8'))
        rows = data if isinstance(data, list) else data.get('records', [])
        m = mapping or {}
        records = []
        for r in rows:
            if not isinstance(r, dict):
                continue
            cve_key = m.get('cve_id', 'cve_id')
            host_key = m.get('host', 'host')
            date_key = m.get('first_seen', 'first_seen')
            records.append({
                'cve_id': r.get(cve_key) or r.get('cve_id') or r.get('cve') or r.get('vulnerability'),
                'host': r.get(host_key) or r.get('host') or r.get('asset') or r.get('ip'),
                'first_seen': r.get(date_key) or r.get('first_seen') or default_today(),
                'title': r.get('title'),
                'cvss_score': r.get('cvss_score'),
                'cwe': r.get('cwe'),
                'category': r.get('category'),
            })
        return records
