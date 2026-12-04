import os
import re
import secrets


def _env(name, default):
    value = os.environ.get(name)
    return value if value not in (None, "") else default


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = _env("FL_DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.path.join(DATA_DIR, "fastlink.sqlite3")
CAMPAIGNS_PATH = _env("FL_CAMPAIGNS", os.path.join(BASE_DIR, "campaigns.json"))
SCANNER_CIDRS_PATH = os.path.join(BASE_DIR, "data", "scanner_ranges.txt")

SECRET_KEY = _env("FL_SECRET", "")

BOT_THRESHOLD = int(_env("FL_BOT_THRESHOLD", "55"))
STRONG_BOT_MARK_DB = 70
CIDR_WEIGHT = int(_env("FL_CIDR_WEIGHT", "40"))
DATACENTER_WEIGHT = int(_env("FL_DATACENTER_WEIGHT", "25"))

POW_DEFAULT_DIFFICULTY = int(_env("FL_POW_BITS", "19"))
POW_MAX_DIFFICULTY = int(_env("FL_POW_MAX_BITS", "23"))
POW_TTL = int(_env("FL_POW_TTL", "300"))

COOKIE_NAME = _env("FL_COOKIE", "fl_pass")
COOKIE_MAX_AGE = int(_env("FL_COOKIE_MAX_AGE", "86400"))
COOKIE_SECURE = _env("FL_COOKIE_SECURE", "auto")
BIND_COOKIE_IP24 = _env("FL_BIND_COOKIE_IP", "1") == "1"

TRUST_PROXY = _env("FL_TRUST_PROXY", "1") == "1"
ENABLE_IP_INTEL = _env("FL_IP_INTEL", "1") == "1"
IP_INTEL_CACHE_TTL = 86400 * 7
IP_BOT_MARK_TTL = 86400 * 7
MARK_LOOPBACK = _env("FL_MARK_LOOPBACK", "0") == "1"

RATE_WINDOW = 60
RATE_BOT_LIMIT = 25
RATE_MAX_ROWS = 250000

LINK_MIN_AGE = int(_env("FL_MIN_AGE", "0"))
DEFAULT_THEME = _env("FL_DEFAULT_THEME", "document")

NOINDEX = "noindex, nofollow, noarchive, nosnippet"

ADMIN_USER = _env("FL_ADMIN_USER", "admin")
ADMIN_PASS = _env("FL_ADMIN_PASS", "")

CONFIG_ERRORS = []

if not SECRET_KEY:
    _generated = os.path.join(DATA_DIR, "secret.key")
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        if os.path.exists(_generated):
            with open(_generated, "r", encoding="utf-8") as fh:
                SECRET_KEY = fh.read().strip()
        if not SECRET_KEY:
            SECRET_KEY = secrets.token_urlsafe(48)
            with open(_generated, "w", encoding="utf-8") as fh:
                fh.write(SECRET_KEY)
    except OSError:
        SECRET_KEY = secrets.token_urlsafe(48)
        CONFIG_ERRORS.append("Could not persist secret key; cookies reset on restart.")

os.makedirs(DATA_DIR, exist_ok=True)


def _sanitize_path(value, fallback="admin"):
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "-", (value or "").strip().strip("/")).strip("-")
    return cleaned or fallback


ADMIN_PATH = _env("FL_ADMIN_PATH", "").strip().strip("/")


def _load_admin_path():
    global ADMIN_PATH
    if ADMIN_PATH:
        ADMIN_PATH = _sanitize_path(ADMIN_PATH)
        return
    stored_file = os.path.join(DATA_DIR, "admin_path.txt")
    try:
        if os.path.exists(stored_file):
            with open(stored_file, "r", encoding="utf-8") as fh:
                stored = fh.read().strip()
            if stored:
                ADMIN_PATH = _sanitize_path(stored)
                return
        generated = "admin-" + secrets.token_urlsafe(12).replace("_", "").replace("-", "")
        ADMIN_PATH = _sanitize_path(generated)
        with open(stored_file, "w", encoding="utf-8") as fh:
            fh.write(ADMIN_PATH)
    except OSError:
        ADMIN_PATH = _sanitize_path("admin-" + secrets.token_urlsafe(9))
        CONFIG_ERRORS.append("Could not persist admin path; it changes on restart.")


_load_admin_path()
