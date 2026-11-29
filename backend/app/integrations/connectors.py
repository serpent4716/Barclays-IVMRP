"""Generic pull connector framework, SonarQube connector, and GitHub Code Scanning connector."""
import base64
import json
import urllib.request


class PullConnector:
    connector_type = 'generic'

    def health_check(self, cfg: dict, secret: str) -> dict:
        raise NotImplementedError

    def pull(self, cfg: dict, secret: str) -> list[dict]:
        raise NotImplementedError


def _http_get_json(url: str, headers: dict, timeout: int = 10) -> dict | list:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


class SonarQubeConnector(PullConnector):
    connector_type = 'sonarqube'

    def _headers(self, secret: str) -> dict:
        if not secret:
            return {'Accept': 'application/json'}
        tok = base64.b64encode(f'{secret}:'.encode('utf-8')).decode('ascii')
        return {'Authorization': f'Basic {tok}', 'Accept': 'application/json'}

    def health_check(self, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        data = _http_get_json(f'{base}/api/system/status', self._headers(secret))
        return {'ok': True, 'status': data.get('status', 'UP'), 'connector': 'sonarqube'}

    def pull(self, cfg: dict, secret: str) -> list[dict]:
        base = (cfg.get('url') or '').rstrip('/')
        hdrs = self._headers(secret)
        mapping = cfg.get('mapping') or {}
        default_host = mapping.get('default_host') or 'payment-api-prod'
        records = []

        issues_data = _http_get_json(f'{base}/api/issues/search?ps=100', hdrs)
        for iss in issues_data.get('issues', []):
            comp = iss.get('component', '')
            host = mapping.get(comp.split(':')[0], default_host)
            rule = iss.get('rule', 'SONAR-ISSUE')
            sev = (iss.get('severity') or 'MAJOR').upper()
            cvss = {'BLOCKER': 9.0, 'CRITICAL': 8.2, 'MAJOR': 6.5, 'MINOR': 4.0, 'INFO': 2.0}.get(sev, 5.5)
            records.append({
                'cve_id': iss.get('cve_id') or f'SONAR-{rule}',
                'host': host,
                'title': iss.get('message') or f'SonarQube issue {rule}',
                'cvss_score': cvss,
                'cwe': iss.get('cwe') or 'CWE-703',
                'category': 'web-app',
                'first_seen': str(iss.get('creationDate') or '')[:10] or None,
            })

        try:
            hotspots_data = _http_get_json(f'{base}/api/hotspots/search?ps=100', hdrs)
            for hs in hotspots_data.get('hotspots', []):
                comp = hs.get('component', '')
                host = mapping.get(comp.split(':')[0], default_host)
                records.append({
                    'cve_id': f"SONAR-HOTSPOT-{hs.get('key', 'HS')}",
                    'host': host,
                    'title': hs.get('message') or 'SonarQube security hotspot',
                    'cvss_score': 7.0 if hs.get('vulnerabilityProbability') == 'HIGH' else 5.0,
                    'cwe': 'CWE-284',
                    'category': 'web-app',
                    'first_seen': str(hs.get('creationDate') or '')[:10] or None,
                })
        except Exception:
            pass
        return records


class GitHubCodeScanningConnector(PullConnector):
    connector_type = 'github_code_scanning'

    def _headers(self, secret: str) -> dict:
        h = {'Accept': 'application/vnd.github+json', 'User-Agent': 'IVMRP-Connector'}
        if secret:
            h['Authorization'] = f'Bearer {secret}'
        return h

    def health_check(self, cfg: dict, secret: str) -> dict:
        url = (cfg.get('url') or '').rstrip('/')
        data = _http_get_json(url, self._headers(secret))
        cnt = len(data) if isinstance(data, list) else 1
        return {'ok': True, 'alerts_visible': cnt, 'connector': 'github_code_scanning'}

    def pull(self, cfg: dict, secret: str) -> list[dict]:
        url = (cfg.get('url') or '').rstrip('/')
        mapping = cfg.get('mapping') or {}
        default_host = mapping.get('default_host') or 'payment-api-prod'
        alerts = _http_get_json(url, self._headers(secret))
        if isinstance(alerts, dict):
            alerts = alerts.get('alerts', [])
        records = []
        for al in alerts:
            rule = al.get('rule') or {}
            sev = (rule.get('security_severity_level') or rule.get('severity') or 'medium').lower()
            cvss = {'critical': 9.2, 'high': 7.8, 'medium': 5.5, 'low': 3.2}.get(sev, 5.5)
            repo = (al.get('repository') or {}).get('name') or ''
            host = mapping.get(repo, default_host)
            records.append({
                'cve_id': rule.get('id') or f"GH-ALERT-{al.get('number', 0)}",
                'host': host,
                'title': rule.get('description') or 'GitHub Code Scanning Alert',
                'cvss_score': cvss,
                'cwe': 'CWE-703',
                'category': 'web-app',
                'first_seen': str(al.get('created_at') or '')[:10] or None,
            })
        return records


CONNECTOR_REGISTRY = {
    'sonarqube': SonarQubeConnector(),
    'github_code_scanning': GitHubCodeScanningConnector(),
}
