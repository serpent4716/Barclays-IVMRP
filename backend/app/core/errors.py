"""Error handlers for Flask application."""
from flask import jsonify, request


def register_error_handlers(app):
    @app.errorhandler(404)
    def not_found(err):
        if request.path.startswith('/api/'):
            return jsonify(error='not found'), 404
        return err

    @app.errorhandler(405)
    def method_not_allowed(err):
        if request.path.startswith('/api/'):
            return jsonify(error='method not allowed'), 405
        return err
