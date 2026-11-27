"""Core configuration and environment loading for IVMRP."""
import datetime as dt
import os

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.dirname(APP_DIR)
ROOT_DIR = os.path.dirname(BACKEND_DIR)

DATA_DIR = os.path.join(ROOT_DIR, 'data')
SEED_DIR = os.path.join(DATA_DIR, 'seed')
STATIC_DIR = os.path.join(ROOT_DIR, 'static')

DEFAULT_DATABASE_URL = 'postgresql+psycopg://ivmrp:ivmrp_dev_pass@localhost:5433/ivmrp'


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


def is_demo_mode():
    return os.environ.get('DEMO_MODE', '').strip().lower() in ('1', 'true', 'yes')


def allow_public_signup():
    return os.environ.get('ALLOW_PUBLIC_SIGNUP', '1').strip().lower() in ('1', 'true', 'yes')


def get_token_ttl():
    return int(os.environ.get('TOKEN_TTL_SECONDS', str(86400 * 7)))


def get_login_max_attempts():
    return int(os.environ.get('LOGIN_MAX_ATTEMPTS', '5'))


def get_login_lockout_seconds():
    return int(os.environ.get('LOGIN_LOCKOUT_SECONDS', '300'))


def get_secret_key():
    key = os.environ.get('SECRET_KEY', '').strip()
    if key:
        return key
    if is_demo_mode():
        return 'ivmrp-demo-secret-key-2026'
    raise RuntimeError('SECRET_KEY environment variable must be set unless DEMO_MODE=1')


def get_gemini_key():
    k = os.environ.get('GEMINI_API_KEY', '').strip()
    return '' if (not k or k.startswith('your_')) else k


def get_gemini_model():
    return os.environ.get('GEMINI_MODEL', 'gemini-2.5-flash')


def get_today():
    return dt.date.fromisoformat(os.environ.get('DEMO_TODAY', '2026-11-11'))


def normalize_database_url(url):
    if url.startswith('postgres://'):
        return 'postgresql+psycopg://' + url[len('postgres://'):]
    if url.startswith('postgresql://'):
        return 'postgresql+psycopg://' + url[len('postgresql://'):]
    return url


def get_database_url(database_url=None):
    raw = database_url or os.environ.get('DATABASE_URL', DEFAULT_DATABASE_URL)
    return normalize_database_url(raw)
