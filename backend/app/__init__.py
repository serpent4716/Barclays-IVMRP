"""Flask application factory for Intelligent Vulnerability Management Platform."""
import os
from flask import Flask
from .api import register_blueprints
from .core.config import STATIC_DIR
from .core.errors import register_error_handlers
from .db.session import get_connection, init_db
from .ingest.pipeline import run_pipeline


def create_app(test_config=None):
    app = Flask(__name__, static_folder=STATIC_DIR, static_url_path='')
    if test_config:
        app.config.update(test_config)

    register_blueprints(app)
    register_error_handlers(app)

    @app.get('/')
    def home():
        return app.send_static_file('index.html')

    if not app.config.get('SKIP_DB_INIT'):
        init_db()
        conn = get_connection()
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM findings")
            if cur.fetchone()[0] == 0:
                conn.close()
                run_pipeline()
                conn = None
        finally:
            if conn is not None:
                conn.close()

    return app
