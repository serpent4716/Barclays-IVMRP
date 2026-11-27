"""SARIF 2.1.0 scanner adapter."""
import json
from .base import ScannerAdapter, SEVERITY_CVSS, default_today


class SarifAdapter(ScannerAdapter):
    name = 'sarif'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            data = json.loads(content.decode('utf-8', errors='ignore'))
            if not isinstance(data, dict):
                return False
            schema = str(data.get('$schema', '')).lower()
            return 'sarif' in schema or ('runs' in data and isinstance(data['runs'], list) and data.get('version', '').startswith('2.'))
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        data = json.loads(content.decode('utf-8'))
        records = []
        for run in data.get('runs', []):
            rules = {
                r.get('id'): r
                for r in run.get('tool', {}).get('driver', {}).get('rules', [])
                if r.get('id')
            }
            default_host = run.get('properties', {}).get('host')
            for res in run.get('results', []):
                rule_id = res.get('ruleId')
                rule_meta = rules.get(rule_id, {})
                props = res.get('properties', {})
                locs = res.get('locations', [])
                uri = ''
                if locs:
                    uri = locs[0].get('physicalLocation', {}).get('artifactLocation', {}).get('uri', '')
                host = props.get('host') or default_host or uri
                lvl = str(res.get('level', 'warning')).upper()
                sev_map = {'ERROR': 8.0, 'WARNING': 5.5, 'NOTE': 3.0}
                cvss = float(props.get('cvss_score') or sev_map.get(lvl, 5.0))
                records.append({
                    'cve_id': props.get('cve_id') or rule_id,
                    'host': host,
                    'first_seen': props.get('first_seen') or default_today(),
                    'title': res.get('message', {}).get('text') or rule_meta.get('name') or rule_id,
                    'cvss_score': cvss,
                    'cwe': props.get('cwe') or 'CWE-Other',
                    'category': props.get('category') or 'web-app',
                })
        return records
