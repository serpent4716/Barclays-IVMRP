"""SonarQube issues/hotspots JSON adapter."""
import json
from .base import ScannerAdapter, SEVERITY_CVSS, default_today


class SonarQubeAdapter(ScannerAdapter):
    name = 'sonarqube'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            data = json.loads(content.decode('utf-8', errors='ignore'))
            return isinstance(data, dict) and ('issues' in data or 'hotspots' in data)
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        data = json.loads(content.decode('utf-8'))
        records = []
        for item in data.get('issues', []) + data.get('hotspots', []):
            comp = str(item.get('component', '') or item.get('project', ''))
            host = comp.split(':')[0] if ':' in comp else comp
            sev = str(item.get('severity') or item.get('vulnerabilityProbability') or 'MEDIUM').upper()
            created = str(item.get('creationDate', ''))[:10] or default_today()
            rule = item.get('rule') or item.get('securityCategory') or item.get('key')
            records.append({
                'cve_id': rule,
                'host': host,
                'first_seen': created,
                'title': item.get('message') or rule,
                'cvss_score': SEVERITY_CVSS.get(sev, 5.3),
                'cwe': 'CWE-Other',
                'category': 'web-app',
            })
        return records
