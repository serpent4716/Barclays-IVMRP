"""Flask application factory for Intelligent Vulnerability Management Platform."""
from flask import Flask
from sqlalchemy import func, select
from .api import register_blueprints
from .core.config import STATIC_DIR, get_secret_key
from .core.errors import register_error_handlers
from .db.models import Finding
from .db.session import get_session, init_db
from .ingest.pipeline import run_pipeline


def create_app(test_config=None):
    # Fail fast if SECRET_KEY is missing and DEMO_MODE is not enabled
    get_secret_key()

    app = Flask(__name__, static_folder=STATIC_DIR, static_url_path='')
    if test_config:
        app.config.update(test_config)

    register_blueprints(app)
    register_error_handlers(app)

    @app.get('/')
    def home():
        return app.send_static_file('index.html')

    @app.get('/<path:path>')
    def spa_fallback(path):
        import os
        from flask import abort
        if path.startswith('api/'):
            abort(404)
        full = os.path.join(app.static_folder, path)
        if os.path.isfile(full):
            return app.send_static_file(path)
        return app.send_static_file('index.html')

    if not app.config.get('SKIP_DB_INIT'):
        init_db()
        session = get_session()
        try:
            findings_cnt = session.scalar(select(func.count()).select_from(Finding))
        finally:
            session.close()
        if findings_cnt == 0:
            run_pipeline()

    return app
