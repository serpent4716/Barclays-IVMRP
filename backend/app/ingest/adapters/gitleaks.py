"""Gitleaks / TruffleHog secret-leak JSON adapter (ready for Phase 4)."""
import json
from .base import ScannerAdapter, default_today


class GitleaksAdapter(ScannerAdapter):
    name = 'gitleaks'

    def detect(self, filename: str, content: bytes) -> bool:
        try:
            data = json.loads(content.decode('utf-8', errors='ignore'))
            if isinstance(data, list) and data:
                first = data[0]
                return isinstance(first, dict) and (
                    ('RuleID' in first and 'File' in first)
                    or ('DetectorName' in first and 'SourceMetadata' in first)
                )
            return False
        except Exception:
            return False

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        data = json.loads(content.decode('utf-8'))
        records = []
        for item in data:
            rule = item.get('RuleID') or item.get('DetectorName') or 'secret-leak'
            host = item.get('host') or item.get('Repo') or item.get('Repository') or ''
            date_val = str(item.get('Date') or '')[:10] or default_today()
            records.append({
                'cve_id': f'SECRET-{rule}',
                'host': host,
                'first_seen': date_val,
                'title': item.get('Description') or f'Leaked secret detected ({rule})',
                'cvss_score': 8.5,
                'cwe': 'CWE-798',
                'category': 'identity',
                'finding_type': 'secret_exposure',
                'secret_type': rule,
                'file': item.get('File', ''),
                'line': item.get('StartLine', 0),
                'commit': item.get('Commit', ''),
                'secret_value': item.get('Secret') or item.get('Raw') or '',
            })
        return records
