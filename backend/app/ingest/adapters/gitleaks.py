"""Gitleaks / TruffleHog secret-leak JSON adapter with boundary masking."""
import json
from ..masking import sanitize_secret_record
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
            detector = 'trufflehog' if 'DetectorName' in item else 'gitleaks'
            rule = item.get('RuleID') or item.get('DetectorName') or 'secret-leak'
            host = item.get('host') or item.get('Repo') or item.get('Repository') or ''
            date_val = str(item.get('Date') or '')[:10] or default_today()
            raw_rec = {
                'cve_id': f'SECRET-{rule}',
                'host': host,
                'first_seen': date_val,
                'title': item.get('Description') or f'Leaked secret detected ({rule})',
                'cvss_score': 8.5,
                'cwe': 'CWE-798',
                'category': 'secret_exposure',
                'finding_type': 'secret_exposure',
                'secret_type': rule,
                'repo': item.get('Repo') or item.get('Repository') or host,
                'file': item.get('File', ''),
                'line': item.get('StartLine', 0),
                'commit': item.get('Commit', ''),
                'validity': item.get('Validity') or item.get('validity') or 'unknown',
                'exposure': item.get('Exposure') or item.get('exposure') or 'private repo',
                'fingerprint': item.get('fingerprint') or item.get('secret_fingerprint'),
                'secret_value': item.get('Secret') or item.get('Raw') or '',
            }
            sanitized = sanitize_secret_record(raw_rec, detector=detector)
            records.append(sanitized)
        return records
