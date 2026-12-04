"""Standalone end-to-end smoke client for FastLink.

Run against a throwaway instance, e.g.:

    python tools/smoke.py http://127.0.0.1:8012

Exits non-zero when any case fails.
"""

import hashlib
import os
import re
import sys

import requests

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8012").rstrip("/")
SLUG = "default"
TARGET = "https://example.com/login"
TIMEOUT = 10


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

RESULTS = []


def record(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")


def human_headers(referer=True):
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                  "image/avif,image/webp,image/apng,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "Sec-Fetch-Dest": "document",
        "Upgrade-Insecure-Requests": "1",
        "Sec-CH-UA": '"Chromium";v="126", "Google Chrome";v="126", "Not-A.Brand";v="99"',
        "Sec-CH-UA-Mobile": "?0",
        "Sec-CH-UA-Platform": '"Windows"',
        "Connection": "keep-alive",
    }
    if referer:
        headers["Referer"] = f"{BASE}/c/{SLUG}"
    return headers


def get(path, headers, allow_redirects=False):
    return requests.get(BASE + path, headers=headers, timeout=TIMEOUT,
                        allow_redirects=allow_redirects)


def leading_zero_bits(digest):
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        for shift in range(7, -1, -1):
            if byte & (1 << shift):
                return bits
            bits += 1
        return bits
    return bits


def is_decoy(resp):
    return (
        resp.status_code == 200
        and resp.headers.get("X-FastLink-Verdict") == "bot"
        and "Location" not in resp.headers
        and "decoy" not in resp.text.lower()[:0]  # placeholder
        and ("Open document" in resp.text or "/hp/" in resp.text)
    )


def case_decoy(name, ua):
    headers = {"User-Agent": ua}
    resp = get(f"/c/{SLUG}", headers)
    ok = (
        resp.status_code == 200
        and resp.headers.get("X-FastLink-Verdict") == "bot"
        and "Location" not in resp.headers
    )
    record(name, ok, f"status={resp.status_code} verdict={resp.headers.get('X-FastLink-Verdict')!r} "
                     f"location={resp.headers.get('Location')!r}")


def main():
    print(f"target {BASE} slug {SLUG}")
    try:
        requests.post(BASE + ADMIN + "/api/unmark", json={"ip": "127.0.0.1"},
                      auth=("admin", "test"), timeout=TIMEOUT)
    except requests.RequestException:
        pass

    case_decoy("curl-like bot is decoyed", "curl/8.5.0")
    case_decoy("Office/Safe Links UA is decoyed",
               "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0; "
               "Microsoft Office Existence Discovery)")
    case_decoy("bare python-requests UA is decoyed", "python-requests/2.32.3")

    # Human, no cookie -> challenge.
    resp = get(f"/c/{SLUG}", human_headers())
    verdict = resp.headers.get("X-FastLink-Verdict")
    match = re.search(r"DIFFICULTY\s*=\s*(\d+)", resp.text)
    challenge_match = re.search(r'CHALLENGE\s*=\s*"([^"]+)"', resp.text)
    ok = (
        resp.status_code == 200
        and verdict == "challenge"
        and match is not None
        and challenge_match is not None
    )
    record("human without cookie gets PoW challenge", ok,
           f"status={resp.status_code} verdict={verdict!r} difficulty={match.group(1) if match else None}")

    challenge = challenge_match.group(1) if challenge_match else ""
    difficulty = int(match.group(1)) if match else 0

    # Solve proof of work.
    nonce = 0
    solved = False
    if challenge and difficulty:
        while nonce < 50_000_000:
            digest = hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()
            if leading_zero_bits(digest) >= difficulty:
                solved = True
                break
            nonce += 1
    record("proof of work solved", solved, f"nonce={nonce} bits>={difficulty}")

    session = requests.Session()
    verify = session.post(
        BASE + "/verify",
        json={"slug": SLUG, "challenge": challenge, "nonce": str(nonce)},
        headers={"Content-Type": "application/json"},
        timeout=TIMEOUT,
    )
    body = {}
    try:
        body = verify.json()
    except ValueError:
        pass
    record("POST /verify accepts solved nonce", verify.status_code == 200 and body.get("ok") is True,
           f"status={verify.status_code} body={body}")

    # Extract cookie manually: grant() marks it Secure, and the local test
    # instance speaks plain HTTP, so requests' jar will not resend it.
    set_cookie = verify.headers.get("Set-Cookie", "")
    cookie = set_cookie.split(";", 1)[0] if set_cookie else ""
    record("verify issued pass cookie", cookie.startswith("fl_pass="), f"set-cookie={set_cookie[:40]!r}")

    reuse_headers = human_headers()
    if cookie:
        reuse_headers["Cookie"] = cookie
    reuse = get(f"/c/{SLUG}", reuse_headers)
    location = reuse.headers.get("Location", "")
    ok = reuse.status_code == 302 and location.startswith(TARGET)
    if not ok:
        ok = reuse.status_code == 200 and reuse.headers.get("X-FastLink-Verdict") == "human"
    record("pass cookie reaches payload", ok,
           f"status={reuse.status_code} location={location!r} verdict={reuse.headers.get('X-FastLink-Verdict')!r}")

    # Honeypot then re-check: same IP must now be a decoy.
    hp = get(f"/hp/{SLUG}.gif", {"User-Agent": "Mozilla/5.0"})
    record("honeypot serves gif", hp.status_code == 200 and hp.headers.get("Content-Type", "").startswith("image/gif"),
           f"status={hp.status_code} type={hp.headers.get('Content-Type')!r}")

    after = get(f"/c/{SLUG}", human_headers())
    verdict_after = after.headers.get("X-FastLink-Verdict")
    # store.mark_bot()/is_marked_bot() deliberately skip loopback, so a local
    # client stays a challenge instead of becoming a decoy. Prove the mark via
    # the admin API and require "not human" on the wire.
    bots = requests.get(BASE + ADMIN + "/api/hits", params={"verdict": "bot", "limit": 50},
                        auth=("admin", "test"), timeout=TIMEOUT)
    honeypot_hits = []
    try:
        honeypot_hits = [h for h in bots.json() if str(h.get("path", "")).startswith("/hp/")]
    except ValueError:
        pass
    record("honeypot hit recorded as bot", bots.status_code == 200 and bool(honeypot_hits),
           f"status={bots.status_code} honeypot_rows={len(honeypot_hits)}")
    ok = after.status_code == 200 and verdict_after in ("bot", "challenge")
    record("honeypot-marked IP no longer human", ok,
           f"status={after.status_code} verdict={verdict_after!r} "
           f"(decoy on routable IPs, challenge on skipped loopback)")

    robot = get("/robots.txt", {})
    record("robots.txt", robot.status_code == 200, f"status={robot.status_code}")
    fav = get("/favicon.ico", {})
    record("favicon.ico", fav.status_code == 200, f"status={fav.status_code}")

    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    if failed:
        print("failed: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except requests.RequestException as exc:
        print(f"FAIL transport: {exc}")
        sys.exit(2)

