"""Generic CSV scanner adapter with user-defined column mapping."""
import csv
import io
from .base import ScannerAdapter, default_today


class GenericCsvAdapter(ScannerAdapter):
    name = 'generic_csv'

    def detect(self, filename: str, content: bytes) -> bool:
        text = content.decode('utf-8', errors='ignore').strip()
        if not text:
            return False
        first_line = text.splitlines()[0]
        return ',' in first_line and not first_line.lstrip().startswith(('{', '[', '<'))

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        text = content.decode('utf-8', errors='ignore')
        reader = csv.DictReader(io.StringIO(text))
        m = mapping or {}
        records = []
        for r in reader:
            cve_key = m.get('cve_id', 'cve_id')
            host_key = m.get('host', 'host')
            date_key = m.get('first_seen', 'first_seen')
            records.append({
                'cve_id': r.get(cve_key) or r.get('cve_id') or r.get('cve'),
                'host': r.get(host_key) or r.get('host') or r.get('asset') or r.get('ip'),
                'first_seen': r.get(date_key) or r.get('first_seen') or default_today(),
                'title': r.get('title'),
                'cvss_score': float(r['cvss_score']) if r.get('cvss_score') else None,
                'cwe': r.get('cwe'),
                'category': r.get('category'),
            })
        return records
