import threading
import time

import requests

import config
import core.store as store

FIELDS = "status,message,country,asn,org,isp,hosting,proxy,mobile"
FLAG_HOSTING = 1
FLAG_PROXY = 2
FLAG_MOBILE = 4

SCANNER_ASN_KEYWORDS = {
    "proofpoint": "proofpoint",
    "mimecast": "mimecast",
    "barracuda": "barracuda",
    "ironport": "ironport",
    "cisco": "cisco",
    "symantec": "symantec",
    "messagelabs": "messagelabs",
    "broadcom": "symantec",
    "forcepoint": "forcepoint",
    "websense": "forcepoint",
    "zscaler": "zscaler",
    "microsoft": "microsoft",
    "azure": "azure",
    "amazon": "aws",
    "aws": "aws",
    "google": "google",
    "cloudflare": "cloudflare",
    "digitalocean": "digitalocean",
    "linode": "linode",
    "akamai": "akamai",
    "ovh": "ovh",
    "hetzner": "hetzner",
    "vultr": "vultr",
    "contabo": "contabo",
    "leaseweb": "leaseweb",
    "oracle": "oracle",
    "alibaba": "alibaba",
    "tencent": "tencent",
    "scaleway": "scaleway",
    "m247": "m247",
    "choopa": "choopa",
    "urlscan": "urlscan",
    "virustotal": "virustotal",
    "datacenter": "datacenter",
    "data center": "datacenter",
    "hosting": "hosting",
    "colo": "colo",
}

_pending = set()
_lock = threading.Lock()
_cooldown_until = 0.0
RATE_LIMIT_COOLDOWN = 60


def classify(org):
    if not org:
        return None
    lowered = org.lower()
    for keyword, label in SCANNER_ASN_KEYWORDS.items():
        if keyword in lowered:
            return label
    return None


def cached(ip):
    row = store.intel_get(ip, config.IP_INTEL_CACHE_TTL)
    if not row:
        return None
    flags = int(row.get("hosting") or 0)
    row["hosting"] = bool(flags & FLAG_HOSTING)
    row["proxy"] = bool(flags & FLAG_PROXY)
    row["mobile"] = bool(flags & FLAG_MOBILE)
    row["scanner_org"] = classify(row.get("org"))
    return row


def _rate_limited(resp):
    if resp.status_code == 429:
        return True
    try:
        body = resp.json()
    except ValueError:
        return False
    return body.get("status") == "fail" and "rate" in (body.get("message") or "").lower()


def _set_cooldown(resp):
    global _cooldown_until
    delay = RATE_LIMIT_COOLDOWN
    header = resp.headers.get("X-Ttl") or resp.headers.get("Retry-After") or ""
    try:
        delay = max(int(header), 5)
    except ValueError:
        pass
    with _lock:
        _cooldown_until = max(_cooldown_until, time.time() + delay)


def _fetch(ip):
    try:
        if time.time() < _cooldown_until:
            return
        resp = requests.get(f"http://ip-api.com/json/{ip}", params={"fields": FIELDS}, timeout=2.5)
        if _rate_limited(resp):
            _set_cooldown(resp)
            return
        data = resp.json()
        if data.get("status") != "success":
            return
        flags = 0
        if data.get("hosting"):
            flags |= FLAG_HOSTING
        if data.get("proxy"):
            flags |= FLAG_PROXY
        if data.get("mobile"):
            flags |= FLAG_MOBILE
        asn = (data.get("asn") or "").replace("AS", "")
        store.conn().execute(
            "INSERT INTO ip_intel(ip, ts, asn, org, hosting, country) VALUES(?,?,?,?,?,?)"
            " ON CONFLICT(ip) DO UPDATE SET ts=excluded.ts, asn=excluded.asn, org=excluded.org,"
            " hosting=excluded.hosting, country=excluded.country",
            (ip, time.time(), asn, (data.get("org") or data.get("isp") or "")[:200],
             flags, data.get("country") or ""),
        )
    except (requests.RequestException, ValueError):
        pass
    finally:
        with _lock:
            _pending.discard(ip)


def warm(ip):
    if not config.ENABLE_IP_INTEL or not ip:
        return
    if cached(ip):
        return
    if time.time() < _cooldown_until:
        return
    with _lock:
        if ip in _pending:
            return
        _pending.add(ip)
    threading.Thread(target=_fetch, args=(ip,), daemon=True).start()
