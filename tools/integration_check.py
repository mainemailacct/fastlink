"""End-to-end check. Run the server with FL_MARK_LOOPBACK=1 so the honeypot
case exercises marking even from 127.0.0.1."""

import base64
import hashlib
import os
import re
import sys

import requests

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8013").rstrip("/")
S = requests.Session()
RESULTS = []


def admin_path():
    override = os.environ.get("FL_ADMIN_PATH", "").strip("/")
    if override:
        return "/" + override
    data_dir = os.environ.get("FL_DATA_DIR") or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    try:
        with open(os.path.join(data_dir, "admin_path.txt"), "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
        if stored:
            return "/" + stored.strip("/")
    except OSError:
        pass
    return "/admin"


ADMIN = admin_path()


def rec(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ": " + detail)


def zero_bits(b):
    n = 0
    for byte in b:
        if byte == 0:
            n += 8
            continue
        for s in range(7, -1, -1):
            if byte & (1 << s):
                return n
            n += 1
        return n
    return n


def human(referer=True):
    h = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Sec-Fetch-Site": "none", "Sec-Fetch-User": "?1", "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document", "Upgrade-Insecure-Requests": "1",
        "Sec-CH-UA": '"Chromium";v="126", "Not-A.Brand";v="99"',
        "Sec-CH-UA-Mobile": "?0", "Sec-CH-UA-Platform": '"Windows"',
        "Connection": "keep-alive", "Host": "127.0.0.1:8013",
    }
    if referer:
        h["Referer"] = BASE + "/c/default"
    return h


def get(path, headers=None, allow=True):
    return S.get(BASE + path, headers=headers or {}, timeout=15, allow_redirects=allow)


def unmark(ip="127.0.0.1"):
    requests.post(BASE + ADMIN + "/api/unmark", json={"ip": ip}, auth=("admin", "test"), timeout=10)


def main():
    unmark()
    r = get("/healthz")
    rec("healthz 200", r.status_code == 200, str(r.status_code))

    for label, ua in [
        ("curl", "curl/8.5.0"),
        ("safelinks", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Microsoft Office Existence Discovery Safe Links"),
    ]:
        r = get("/c/default", {"User-Agent": ua})
        rec(label + " decoy 200/no-location/verdict-bot",
            r.status_code == 200 and "Location" not in r.headers
            and r.headers.get("X-FastLink-Verdict") == "bot",
            f"status={r.status_code} loc={r.headers.get('Location')!r} v={r.headers.get('X-FastLink-Verdict')!r}")

    r = get("/c/default", human())
    ch = re.search(r'CHALLENGE\s*=\s*"([^"]+)"', r.text)
    df = re.search(r"DIFFICULTY\s*=\s*(\d+)", r.text)
    rec("chrome gets challenge",
        r.status_code == 200 and r.headers.get("X-FastLink-Verdict") == "challenge" and ch and df,
        f"status={r.status_code} v={r.headers.get('X-FastLink-Verdict')!r}")

    decoys = []
    for ua in ("curl/8.5.0", "Microsoft Office Existence Discovery"):
        d = get("/c/default", {"User-Agent": ua})
        decoys.append(d.text)
    no_script = all("<script" not in t.lower() for t in decoys)
    ext = [u for t in decoys for u in re.findall(r'(?:src|href)="(https?://[^"]+)"', t)]
    rec("decoy HTML has no JS", no_script, "script tags=" + str(sum('<script' in t.lower() for t in decoys)))
    rec("decoy has no external resources", not ext, str(ext))

    challenge = ch.group(1)
    diff = int(df.group(1))
    nonce = 0
    while nonce < 60_000_000:
        if zero_bits(hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()) >= diff:
            break
        nonce += 1
    v = S.post(BASE + "/verify", json={"slug": "default", "challenge": challenge, "nonce": str(nonce)},
               timeout=15)
    rec("poW solve accepted", v.status_code == 200 and v.json().get("ok") is True,
        f"status={v.status_code} body={v.text[:80]}")

    nxt = get(v.json().get("next", "/c/default"), human(), False)
    rec("cookie yields payload 302", nxt.status_code == 302 and nxt.headers.get("Location"),
        f"status={nxt.status_code} loc={nxt.headers.get('Location')!r}")

    # replay must fail
    rp = requests.post(BASE + "/verify", json={"slug": "default", "challenge": challenge,
                                               "nonce": str(nonce)}, timeout=15)
    rec("poW replay rejected", rp.status_code == 400 and rp.json().get("reason") == "replay",
        f"status={rp.status_code} body={rp.text[:80]}")

    # fresh cookie context: new session, solve a fresh challenge
    s2 = requests.Session()
    r2 = s2.get(BASE + "/c/default", headers=human(), timeout=15)
    c2 = re.search(r'CHALLENGE\s*=\s*"([^"]+)"', r2.text).group(1)
    d2 = int(re.search(r"DIFFICULTY\s*=\s*(\d+)", r2.text).group(1))
    n2 = 0
    while n2 < 60_000_000:
        if zero_bits(hashlib.sha256(f"{c2}:{n2}".encode()).digest()) >= d2:
            break
        n2 += 1
    s2.post(BASE + "/verify", json={"slug": "default", "challenge": c2, "nonce": str(n2)}, timeout=15)

    for p in ("/robots.txt", "/favicon.ico", "/sitemap.xml"):
        rr = get(p)
        rec(p + " 200", rr.status_code == 200, str(rr.status_code))

    a = get(ADMIN)
    rec("admin 401 without creds", a.status_code == 401, str(a.status_code))
    cred = base64.b64encode(b"admin:test").decode()
    a2 = get(ADMIN, {"Authorization": "Basic " + cred})
    rec("admin 200 with creds", a2.status_code == 200, str(a2.status_code))

    hp = get("/hp/default.gif")
    rec("honeypot gif 200", hp.status_code == 200 and hp.headers.get("Content-Type", "").startswith("image/gif"),
        f"status={hp.status_code} type={hp.headers.get('Content-Type')!r}")
    after = requests.get(BASE + "/c/default", headers=human(), timeout=15, allow_redirects=False)
    verdict = after.headers.get("X-FastLink-Verdict")
    marks_loopback = bool(get("/healthz").json().get("mark_loopback"))
    rec("honeypot marks IP (decoy)",
        after.status_code == 200 and (verdict == "bot" or (verdict == "challenge" and not marks_loopback)),
        f"status={after.status_code} v={verdict!r} mark_loopback={marks_loopback}")

    failed = [n for n, ok, _ in RESULTS if not ok]
    unmark()
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("TRANSPORT " + repr(exc))
        sys.exit(2)

