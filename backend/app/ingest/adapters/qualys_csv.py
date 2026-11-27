"""Qualys CSV scanner adapter."""
import csv
import io
from .base import ScannerAdapter, default_today


class QualysCsvAdapter(ScannerAdapter):
    name = 'qualys_csv'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            text = content.decode('utf-8', errors='ignore')
            first_line = text.splitlines()[0] if text.splitlines() else ''
            return 'QID' in first_line and ('IP' in first_line or 'DNS' in first_line)
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        text = content.decode('utf-8', errors='ignore')
        reader = csv.DictReader(io.StringIO(text))
        records = []
        for row in reader:
            host = row.get('DNS') or row.get('IP') or row.get('NetBIOS') or ''
            cve = (row.get('CVE ID') or '').split(',')[0].strip()
            qid = row.get('QID', '').strip()
            vuln_id = cve if cve else (f'QID-{qid}' if qid else None)
            sev = int(row.get('Severity') or 3)
            first_seen = (row.get('First Detected') or '')[:10] or default_today()
            records.append({
                'cve_id': vuln_id,
                'host': host,
                'first_seen': first_seen,
                'title': row.get('Title') or vuln_id,
                'cvss_score': min(10.0, sev * 2.0),
                'cwe': 'CWE-Other',
                'category': 'os',
            })
        return records
