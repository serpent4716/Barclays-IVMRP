"""PostgreSQL SQLAlchemy session, engine management, and Alembic initialization."""
import os
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from ..core.config import BACKEND_DIR, get_database_url
from .models import Asset, Base, User

_ENGINES = {}
_SESSION_FACTORIES = {}


def get_engine(database_url=None):
    url = get_database_url(database_url)
    if url not in _ENGINES:
        _ENGINES[url] = create_engine(url, pool_pre_ping=True, future=True)
        _SESSION_FACTORIES[url] = sessionmaker(bind=_ENGINES[url], autoflush=False, expire_on_commit=False)
    return _ENGINES[url]


def get_session(database_url=None):
    url = get_database_url(database_url)
    get_engine(url)
    return _SESSION_FACTORIES[url]()


# Alias for backward compatibility across modules
get_connection = get_session


def dispose_engines():
    for eng in _ENGINES.values():
        eng.dispose()
    _ENGINES.clear()
    _SESSION_FACTORIES.clear()


def run_migrations(database_url=None):
    url = get_database_url(database_url)
    alembic_ini = os.path.join(BACKEND_DIR, 'alembic.ini')
    cfg = Config(alembic_ini)
    cfg.set_main_option('script_location', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'migrations'))
    cfg.set_main_option('sqlalchemy.url', url)
    command.upgrade(cfg, 'head')


def init_db(database_url=None, seed_if_empty=True):
    """Runs Alembic migrations (or creates tables) and idempotently seeds empty database."""
    url = get_database_url(database_url)
    engine = get_engine(url)
    alembic_ini = os.path.join(BACKEND_DIR, 'alembic.ini')
    if os.path.exists(alembic_ini):
        run_migrations(url)
    else:
        Base.metadata.create_all(engine)

    if seed_if_empty:
        from .seed.seed_db import seed_all
        session = get_session(url)
        try:
            asset_cnt = session.scalar(select(func.count()).select_from(Asset))
            user_cnt = session.scalar(select(func.count()).select_from(User))
            if asset_cnt == 0 or user_cnt == 0:
                seed_all(session)
        finally:
            session.close()
