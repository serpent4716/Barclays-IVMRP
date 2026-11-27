"""Core configuration and environment loading for IVMRP."""
import datetime as dt
import os

# backend/app/core/config.py -> repo root is 3 levels up from backend/app/core
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.dirname(APP_DIR)
ROOT_DIR = os.path.dirname(BACKEND_DIR)

DATA_DIR = os.path.join(ROOT_DIR, 'data')
SEED_DIR = os.path.join(DATA_DIR, 'seed')
STATIC_DIR = os.path.join(ROOT_DIR, 'static')
DEFAULT_DB_PATH = os.path.join(DATA_DIR, 'ivmrp.db')


def load_env():
    """Tiny .env reader with no external dependency."""
    env_path = os.path.join(ROOT_DIR, '.env')
    if os.path.exists(env_path):
        with open(env_path, 'r', encoding='utf-8') as f:
            for ln in f:
                ln = ln.strip()
                if ln and not ln.startswith('#') and '=' in ln:
                    k, v = ln.split('=', 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"\''))


load_env()

ROLES = ['admin', 'analyst', 'manager', 'executive', 'auditor', 'owner']
CRIT_MAP = {'critical': 10, 'high': 6, 'medium': 3, 'low': 0}

DEFAULT_PROMPTS = {
    'system': (
        "You are the AI assistant of a vulnerability management platform. Answer ONLY from the JSON data provided. "
        "Risk score, urgency and fix team were computed by the platform's deterministic engine: explain them, "
        "never recalculate or change them. If the data lacks the answer, say so. "
        "Be concise (max 150 words) and do not invent CVE facts."
    ),
    'ask': "DATA: {context}\n\nQUESTION: {question}",
    'explain': (
        "DATA: {context}\n\nFor the selected finding give: (1) why it has urgency {urgency}, "
        "(2) 3 concrete remediation steps for {fix_team}, (3) whether it can wait and why."
    ),
    'executive_summary': (
        "DATA: {context}\n\nWrite a 5-sentence board-style executive summary: overall posture, "
        "what is most urgent, which teams are loaded, SLA status, one recommended action."
    ),
}


def get_secret_key():
    return os.environ.get('SECRET_KEY', 'ivmrp-secret-key-enterprise-2026')


def get_gemini_key():
    k = os.environ.get('GEMINI_API_KEY', '').strip()
    return '' if (not k or k.startswith('your_')) else k


def get_gemini_model():
    return os.environ.get('GEMINI_MODEL', 'gemini-2.5-flash')


def get_today():
    return dt.date.fromisoformat(os.environ.get('DEMO_TODAY', '2026-11-11'))


def get_db_path(db_path=None):
    return db_path or os.environ.get('IVMRP_DB_PATH', DEFAULT_DB_PATH)
