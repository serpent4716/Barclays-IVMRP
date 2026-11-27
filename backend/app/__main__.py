"""Entrypoint for running the backend directly (`PYTHONPATH=backend python -m app`)."""
import os
from . import create_app

app = create_app()

if __name__ == '__main__':
    app.run(port=int(os.environ.get('PORT', 5000)))
