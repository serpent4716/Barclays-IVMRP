"""Blueprint registration for IVMRP API."""
from .auth import bp as auth_bp
from .admin import bp as admin_bp
from .assets import bp as assets_bp
from .findings import bp as findings_bp
from .imports import bp as imports_bp
from .integrations import bp as integrations_bp
from .attack_paths import bp as attack_paths_bp
from .tasks import bp as tasks_bp
from .exceptions import bp as exceptions_bp
from .metrics import bp as metrics_bp
from .ai import bp as ai_bp
from .openapi import bp as openapi_bp


def register_blueprints(app):
    for bp in (
        auth_bp,
        admin_bp,
        assets_bp,
        findings_bp,
        imports_bp,
        integrations_bp,
        attack_paths_bp,
        tasks_bp,
        exceptions_bp,
        metrics_bp,
        ai_bp,
        openapi_bp,
    ):
        app.register_blueprint(bp)
