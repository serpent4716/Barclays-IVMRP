"""Ticketing adapter interface (JIRA REST v3 & ServiceNow Table API) with two-way sync and retry."""
import base64
import datetime as dt
import json
import urllib.request


class TicketingAdapter:
    provider = 'base'

    def test_connection(self, cfg: dict, secret: str) -> dict:
        raise NotImplementedError

    def create(self, task: dict, cfg: dict, secret: str) -> dict:
        raise NotImplementedError

    def update(self, ticket_key: str, task: dict, cfg: dict, secret: str) -> dict:
        raise NotImplementedError

    def get_status(self, ticket_key: str, cfg: dict, secret: str) -> str:
        raise NotImplementedError

    def close(self, ticket_key: str, cfg: dict, secret: str) -> dict:
        raise NotImplementedError


def _http_json(url: str, method: str = 'GET', payload: dict | None = None, headers: dict | None = None, timeout: int = 10) -> dict:
    body = json.dumps(payload).encode('utf-8') if payload is not None else None
    hdrs = dict(headers or {})
    if body is not None:
        hdrs.setdefault('Content-Type', 'application/json')
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode('utf-8')
        return json.loads(raw) if raw.strip() else {}


class JiraAdapter(TicketingAdapter):
    provider = 'jira'

    def _headers(self, cfg: dict, secret: str) -> dict:
        extra = cfg.get('extra_config') or {}
        email = extra.get('email') or 'ivmrp-bot@example.com'
        tok = base64.b64encode(f'{email}:{secret}'.encode('utf-8')).decode('ascii')
        return {'Authorization': f'Basic {tok}', 'Accept': 'application/json'}

    def test_connection(self, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        data = _http_json(f'{base}/rest/api/3/myself', headers=self._headers(cfg, secret))
        return {'ok': True, 'provider': 'jira', 'account': data.get('displayName', 'connected')}

    def create(self, task: dict, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        mapping = cfg.get('mapping') or {}
        team_map = mapping.get('team_projects') or {}
        project_key = team_map.get(task['fix_team'], mapping.get('default_project', 'SEC'))
        payload = {
            'fields': {
                'project': {'key': project_key},
                'summary': f"[{task['urgency']}] {task['cve_id']} on {task['asset_name']}: {task['title']}",
                'issuetype': {'name': mapping.get('issue_type', 'Bug')},
                'labels': ['ivmrp', task['fix_team'], task['urgency'].lower()],
            }
        }
        res = _http_json(f'{base}/rest/api/3/issue', method='POST', payload=payload, headers=self._headers(cfg, secret))
        return {'ticket_key': res.get('key') or f"{project_key}-{task['task_id'][-4:]}", 'project_or_group': project_key, 'external_status': 'To Do'}

    def update(self, ticket_key: str, task: dict, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        hdrs = self._headers(cfg, secret)
        _http_json(f'{base}/rest/api/3/issue/{ticket_key}/comment', method='POST', payload={'body': f"IVMRP task {task['task_id']} status -> {task['status']}"}, headers=hdrs)
        return {'ticket_key': ticket_key, 'external_status': task['status']}

    def get_status(self, ticket_key: str, cfg: dict, secret: str) -> str:
        base = (cfg.get('url') or '').rstrip('/')
        res = _http_json(f'{base}/rest/api/3/issue/{ticket_key}', headers=self._headers(cfg, secret))
        return ((res.get('fields') or {}).get('status') or {}).get('name', 'Open')

    def close(self, ticket_key: str, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        _http_json(f'{base}/rest/api/3/issue/{ticket_key}/transitions', method='POST', payload={'transition': {'name': 'Done'}}, headers=self._headers(cfg, secret))
        return {'ticket_key': ticket_key, 'external_status': 'Done'}


class ServiceNowAdapter(TicketingAdapter):
    provider = 'servicenow'

    def _headers(self, cfg: dict, secret: str) -> dict:
        return {'Authorization': f'Bearer {secret}', 'Accept': 'application/json'}

    def test_connection(self, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        _http_json(f'{base}/api/now/table/incident?sysparm_limit=1', headers=self._headers(cfg, secret))
        return {'ok': True, 'provider': 'servicenow'}

    def create(self, task: dict, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        mapping = cfg.get('mapping') or {}
        grp_map = mapping.get('team_groups') or {}
        grp = grp_map.get(task['fix_team'], mapping.get('default_group', 'Security Operations'))
        payload = {
            'short_description': f"[{task['urgency']}] {task['cve_id']} on {task['asset_name']}",
            'assignment_group': grp,
            'urgency': '1' if task['urgency'] in ('EMERGENCY', 'HIGH') else '2',
        }
        res = _http_json(f'{base}/api/now/table/incident', method='POST', payload=payload, headers=self._headers(cfg, secret))
        result = res.get('result') or {}
        return {'ticket_key': result.get('number') or f"INC{task['task_id'][-4:]}", 'project_or_group': grp, 'external_status': 'New'}

    def update(self, ticket_key: str, task: dict, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        _http_json(f'{base}/api/now/table/incident/{ticket_key}', method='PATCH', payload={'work_notes': f"IVMRP status -> {task['status']}"}, headers=self._headers(cfg, secret))
        return {'ticket_key': ticket_key, 'external_status': task['status']}

    def get_status(self, ticket_key: str, cfg: dict, secret: str) -> str:
        base = (cfg.get('url') or '').rstrip('/')
        res = _http_json(f'{base}/api/now/table/incident/{ticket_key}', headers=self._headers(cfg, secret))
        return (res.get('result') or {}).get('state', 'Open')

    def close(self, ticket_key: str, cfg: dict, secret: str) -> dict:
        base = (cfg.get('url') or '').rstrip('/')
        _http_json(f'{base}/api/now/table/incident/{ticket_key}', method='PATCH', payload={'state': '7', 'close_notes': 'Verified in IVMRP'}, headers=self._headers(cfg, secret))
        return {'ticket_key': ticket_key, 'external_status': 'Closed'}


TICKETING_ADAPTERS = {
    'jira': JiraAdapter(),
    'servicenow': ServiceNowAdapter(),
}


def compute_next_retry(retry_count: int) -> str:
    backoff_minutes = min(60, 2 ** max(0, retry_count))
    return str(dt.datetime.now() + dt.timedelta(minutes=backoff_minutes))[:19]
