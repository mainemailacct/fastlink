import re

import requests

MAX_BYTES = 2 * 1024 * 1024
STRIP = {
    "content-encoding", "content-length", "transfer-encoding", "connection",
    "content-security-policy", "content-security-policy-report-only",
    "strict-transport-security", "x-frame-options", "set-cookie", "location",
}
BASE_RE = re.compile(r"<base\s", re.I)
HEAD_RE = re.compile(r"(<head[^>]*>)", re.I)


def fetch(url):
    resp = requests.get(
        url,
        timeout=(4, 7),
        allow_redirects=True,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
                              " (KHTML, like Gecko) Chrome/126.0 Safari/537.36"},
    )
    body = resp.content[:MAX_BYTES]
    ctype = resp.headers.get("Content-Type", "text/html; charset=utf-8")
    if "html" not in ctype.lower():
        headers = {k: v for k, v in resp.headers.items() if k.lower() not in STRIP}
        return body, resp.status_code, headers, ctype

    text = body.decode(resp.encoding or "utf-8", "replace")
    base_url = resp.url
    base_tag = f'<base href="{base_url}">'
    if BASE_RE.search(text):
        text = BASE_RE.sub(base_tag, text, count=1)
    elif HEAD_RE.search(text):
        text = HEAD_RE.sub(r"\1" + base_tag, text, count=1)
    else:
        text = base_tag + text
    headers = {k: v for k, v in resp.headers.items() if k.lower() not in STRIP}
    return text.encode("utf-8"), resp.status_code, headers, "text/html; charset=utf-8"
