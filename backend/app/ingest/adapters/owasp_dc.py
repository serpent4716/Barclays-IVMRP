"""OWASP Dependency-Check JSON adapter."""
import json
from .base import ScannerAdapter, SEVERITY_CVSS, default_today


class OwaspDependencyCheckAdapter(ScannerAdapter):
    name = 'owasp_dc'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            data = json.loads(content.decode('utf-8', errors='ignore'))
            return isinstance(data, dict) and 'dependencies' in data and ('reportSchema' in data or 'projectInfo' in data)
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        data = json.loads(content.decode('utf-8'))
        proj_name = data.get('projectInfo', {}).get('name', '')
        records = []
        for dep in data.get('dependencies', []):
            host = dep.get('host') or proj_name or dep.get('fileName')
            for v in dep.get('vulnerabilities', []) or []:
                sev = str(v.get('severity', 'MEDIUM')).upper()
                cvss = float(
                    (v.get('cvssv3') or {}).get('baseScore')
                    or (v.get('cvssv2') or {}).get('score')
                    or SEVERITY_CVSS.get(sev, 5.3)
                )
                cwes = v.get('cwes') or []
                records.append({
                    'cve_id': v.get('name'),
                    'host': host,
                    'first_seen': default_today(),
                    'title': v.get('description') or v.get('name'),
                    'cvss_score': cvss,
                    'cwe': cwes[0] if cwes else 'CWE-Other',
                    'category': 'java-library',
                })
        return records
