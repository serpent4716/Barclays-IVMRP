"""OpenAPI 3.0.3 specification endpoint generated from registered Flask routes."""
from flask import Blueprint, current_app, jsonify

bp = Blueprint('openapi_api', __name__)


@bp.get('/api/v1/openapi.json')
def openapi_spec():
    paths = {}
    for rule in sorted(current_app.url_map.iter_rules(), key=lambda r: r.rule):
        if not rule.rule.startswith('/api'):
            continue
        oapi_path = rule.rule.replace('<', '{').replace('>', '}')
        methods = [m for m in sorted(rule.methods or []) if m in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')]
        entry = paths.setdefault(oapi_path, {})
        for m in methods:
            tag = 'v1' if '/api/v1/' in rule.rule else 'core'
            entry[m.lower()] = {
                'summary': rule.endpoint.replace('_', ' '),
                'tags': [tag],
                'responses': {
                    '200': {'description': 'Successful response'},
                    '401': {'description': 'Unauthorized'},
                    '403': {'description': 'Forbidden'},
                },
            }

    return jsonify({
        'openapi': '3.0.3',
        'info': {
            'title': 'Barclays-IVMRP Enterprise Risk Platform API',
            'version': '2.0.0',
            'description': 'Intelligent Vulnerability Management & Remediation Platform API.',
        },
        'servers': [{'url': '/'}],
        'paths': paths,
    })
