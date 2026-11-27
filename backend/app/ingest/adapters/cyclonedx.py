"""CycloneDX SBOM JSON adapter (stretch)."""
import json
from .base import ScannerAdapter, SEVERITY_CVSS, default_today


class CycloneDxAdapter(ScannerAdapter):
    name = 'cyclonedx'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            data = json.loads(content.decode('utf-8', errors='ignore'))
            return isinstance(data, dict) and data.get('bomFormat') == 'CycloneDX'
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        data = json.loads(content.decode('utf-8'))
        default_host = data.get('metadata', {}).get('component', {}).get('name', '')
        records = []
        for v in data.get('vulnerabilities', []):
            affects = v.get('affects', [])
            host = (affects[0].get('ref') if affects else None) or default_host
            ratings = v.get('ratings', [])
            sev = str(ratings[0].get('severity', 'MEDIUM')).upper() if ratings else 'MEDIUM'
            cvss = float(ratings[0].get('score') or SEVERITY_CVSS.get(sev, 5.3)) if ratings else 5.3
            records.append({
                'cve_id': v.get('id'),
                'host': host,
                'first_seen': str(v.get('published', ''))[:10] or default_today(),
                'title': v.get('description') or v.get('id'),
                'cvss_score': cvss,
                'cwe': 'CWE-Other',
                'category': 'java-library',
            })
        return records
