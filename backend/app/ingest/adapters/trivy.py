"""Trivy JSON scanner adapter."""
import json
from .base import ScannerAdapter, SEVERITY_CVSS, default_today


class TrivyAdapter(ScannerAdapter):
    name = 'trivy'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            data = json.loads(content.decode('utf-8', errors='ignore'))
            return isinstance(data, dict) and 'Results' in data and isinstance(data['Results'], list)
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        data = json.loads(content.decode('utf-8'))
        artifact = data.get('ArtifactName', '')
        records = []
        for res in data.get('Results', []):
            target = res.get('Target') or artifact
            host = artifact or target
            res_type = str(res.get('Type', '')).lower()
            cat = 'container' if res_type in ('alpine', 'debian', 'ubuntu', 'gobinary', 'npm', 'pip') else 'os'
            for v in res.get('Vulnerabilities', []) or []:
                sev = str(v.get('Severity', 'MEDIUM')).upper()
                cvss = SEVERITY_CVSS.get(sev, 5.3)
                for src_cvss in (v.get('CVSS') or {}).values():
                    if isinstance(src_cvss, dict) and 'V3Score' in src_cvss:
                        cvss = float(src_cvss['V3Score'])
                        break
                cwes = v.get('CweIDs') or []
                records.append({
                    'cve_id': v.get('VulnerabilityID'),
                    'host': host,
                    'first_seen': str(v.get('PublishedDate', ''))[:10] or default_today(),
                    'title': v.get('Title') or v.get('VulnerabilityID'),
                    'cvss_score': cvss,
                    'cwe': cwes[0] if cwes else 'CWE-Other',
                    'category': cat,
                })
        return records
