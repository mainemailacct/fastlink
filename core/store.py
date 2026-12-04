import sqlite3
import threading
import time

import config

LOOPBACK = {"127.0.0.1", "::1"}

_tls = threading.local()
DB_PATH = None


def configure(path):
    global DB_PATH
    DB_PATH = path


def conn():
    c = getattr(_tls, "conn", None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA busy_timeout=15000")
        _tls.conn = c
    return c


SCHEMA = """
CREATE TABLE IF NOT EXISTS hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    ip TEXT,
    slug TEXT,
    path TEXT,
    ua TEXT,
    score INTEGER,
    verdict TEXT,
    reasons TEXT,
    country TEXT,
    asn TEXT,
    referer TEXT,
    host TEXT
);
CREATE INDEX IF NOT EXISTS idx_hits_ts ON hits(ts);
CREATE INDEX IF NOT EXISTS idx_hits_ip_ts ON hits(ip, ts);
CREATE INDEX IF NOT EXISTS idx_hits_slug ON hits(slug, ts);

CREATE TABLE IF NOT EXISTS bot_marks (
    ip TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    reason TEXT
);

CREATE TABLE IF NOT EXISTS ip_intel (
    ip TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    asn TEXT,
    org TEXT,
    hosting INTEGER,
    country TEXT
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS pow_used (
    challenge TEXT NOT NULL,
    nonce TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY (challenge, nonce)
);
CREATE INDEX IF NOT EXISTS idx_pow_used_ts ON pow_used(ts);

CREATE TABLE IF NOT EXISTS pow_fail (
    ip TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pow_fail_ip ON pow_fail(ip, ts);
"""


def init(path):
    configure(path)
    c = conn()
    c.executescript(SCHEMA)
    c.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('created', ?)", (str(time.time()),))


def record_hit(ip, slug, path, ua, score, verdict, reasons, country, asn, referer, host):
    conn().execute(
        "INSERT INTO hits(ts, ip, slug, path, ua, score, verdict, reasons, country, asn, referer, host)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (time.time(), ip, slug, path, (ua or "")[:400], score, verdict, ",".join(reasons)[:600],
         country, asn, (referer or "")[:400], host),
    )


def _exempt(ip):
    return ip in LOOPBACK and not config.MARK_LOOPBACK


def mark_bot(ip, reason, ttl):
    if not ip or _exempt(ip):
        return
    now = time.time()
    conn().execute(
        "INSERT INTO bot_marks(ip, ts, reason) VALUES(?,?,?)"
        " ON CONFLICT(ip) DO UPDATE SET ts=excluded.ts, reason=excluded.reason",
        (ip, now, reason[:200]),
    )
    conn().execute("DELETE FROM bot_marks WHERE ts < ?", (now - ttl,))


def is_marked_bot(ip, ttl):
    if not ip or _exempt(ip):
        return None
    row = conn().execute("SELECT ts, reason FROM bot_marks WHERE ip=?", (ip,)).fetchone()
    if not row:
        return None
    if row["ts"] < time.time() - ttl:
        return None
    return row["reason"]


def unmark_bot(ip):
    conn().execute("DELETE FROM bot_marks WHERE ip=?", (ip,))


def intel_get(ip, ttl):
    row = conn().execute("SELECT * FROM ip_intel WHERE ip=?", (ip,)).fetchone()
    if not row or row["ts"] < time.time() - ttl:
        return None
    return dict(row)


def intel_put(ip, asn, org, hosting, country):
    conn().execute(
        "INSERT INTO ip_intel(ip, ts, asn, org, hosting, country) VALUES(?,?,?,?,?,?)"
        " ON CONFLICT(ip) DO UPDATE SET ts=excluded.ts, asn=excluded.asn, org=excluded.org,"
        " hosting=excluded.hosting, country=excluded.country",
        (ip, time.time(), asn, (org or "")[:200], int(bool(hosting)), country),
    )


def count_hits(ip, window):
    row = conn().execute(
        "SELECT COUNT(*) AS n FROM hits WHERE ip=? AND ts > ?", (ip, time.time() - window)
    ).fetchone()
    return row["n"] if row else 0


def consume_pow(challenge, nonce, ttl):
    now = time.time()
    cur = conn().execute(
        "INSERT OR IGNORE INTO pow_used(challenge, nonce, ts) VALUES(?,?,?)",
        (challenge, nonce, now),
    )
    conn().execute("DELETE FROM pow_used WHERE ts < ?", (now - ttl - 60,))
    return cur.rowcount == 1


def record_pow_fail(ip, window):
    if not ip:
        return 0
    now = time.time()
    c = conn()
    c.execute("INSERT INTO pow_fail(ip, ts) VALUES(?,?)", (ip, now))
    c.execute("DELETE FROM pow_fail WHERE ts < ?", (now - window,))
    row = c.execute("SELECT COUNT(*) n FROM pow_fail WHERE ip=? AND ts > ?",
                    (ip, now - window)).fetchone()
    return row["n"] if row else 0


def first_seen(ip):
    row = conn().execute("SELECT MIN(ts) AS t FROM hits WHERE ip=?", (ip,)).fetchone()
    return row["t"] if row else None


def stats():
    c = conn()
    day = time.time() - 86400
    out = {
        "hits_24h": c.execute("SELECT COUNT(*) n FROM hits WHERE ts > ?", (day,)).fetchone()["n"],
        "bots_24h": c.execute(
            "SELECT COUNT(*) n FROM hits WHERE ts > ? AND verdict='bot'", (day,)
        ).fetchone()["n"],
        "humans_24h": c.execute(
            "SELECT COUNT(*) n FROM hits WHERE ts > ? AND verdict IN ('human','challenge','decoy')", (day,)
        ).fetchone()["n"],
        "marked_ips": c.execute("SELECT COUNT(*) n FROM bot_marks").fetchone()["n"],
        "total_hits": c.execute("SELECT COUNT(*) n FROM hits").fetchone()["n"],
    }
    out["bot_ratio"] = round(out["bots_24h"] / out["hits_24h"] * 100, 1) if out["hits_24h"] else 0.0
    return out


def recent(limit=100, verdict=None):
    if verdict:
        rows = conn().execute(
            "SELECT * FROM hits WHERE verdict=? ORDER BY id DESC LIMIT ?", (verdict, limit)
        ).fetchall()
    else:
        rows = conn().execute("SELECT * FROM hits ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def per_slug(days=7):
    rows = conn().execute(
        "SELECT slug,"
        " SUM(CASE WHEN verdict='bot' THEN 1 ELSE 0 END) bots,"
        " SUM(CASE WHEN verdict!='bot' THEN 1 ELSE 0 END) humans,"
        " COUNT(*) total"
        " FROM hits WHERE ts > ? GROUP BY slug ORDER BY total DESC",
        (time.time() - days * 86400,),
    ).fetchall()
    return [dict(r) for r in rows]


def prune(max_rows, keep_days=30):
    c = conn()
    c.execute(
        "DELETE FROM hits WHERE id NOT IN (SELECT id FROM hits ORDER BY id DESC LIMIT ?)",
        (max_rows,),
    )
    c.execute("DELETE FROM ip_intel WHERE ts < ?", (time.time() - keep_days * 86400,))
