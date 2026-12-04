# FastLink

Link cloaking for email campaigns. Links handed to Office 365 / Defender survive
Safe Links detonation: scanners get a **200, JS-free, benign decoy** page; humans
get a proof-of-work challenge and then a signed cookie that unlocks the real
payload (redirect, proxied page, or inline form).

Design constraint: **never 302 a scanner to the payload.** A 302 makes Safe Links
follow the redirect and fingerprint the final destination. FastLink answers every
pre-cookie request with a 200.

## Architecture

```mermaid
flowchart TD
    A[Email link<br/>https://link.example.com/c/payroll] --> B{Request}
    B --> C[client_ip: first XFF hop if FL_TRUST_PROXY else remote_addr]
    C --> D{Valid signed cookie<br/>for slug + /24?}
    D -->|yes| P[payload&#40;cfg&#41;]
    D -->|no| YG{Younger than<br/>min_age?<br/>/open/ skips this}
    YG -->|yes| DEC[200 decoy HTML<br/>JS-free, Cache-Control: private max-age=0<br/>X-FastLink-Verdict: bot]
    YG -->|no| F[detect.analyze<br/>UA + header order + hints<br/>+ CIDR + ASN + marks]
    F --> G{hard UA?}
    G -->|yes| DEC
    G -->|no| S{score >= FL_BOT_THRESHOLD?}
    S -->|yes| DEC
    S -->|no| CH[200 challenge HTML<br/>inline SHA-256 PoW, CSP default-src none]
    CH --> V[POST /verify<br/>HMAC check + nonce bits + single-use]
    V -->|ok| K[Set-Cookie fl_pass<br/>HttpOnly, SameSite=Lax, signed]
    K --> P
    P -->|mode redirect| R[302 to target]
    P -->|mode proxy| X[fetch target, inject base href,<br/>serve 200 at cloak domain]
    P -->|mode inline| IN[200 inline form posting to target]
    DEC -.-> HP["/hp/&lt;slug&gt;.gif<br/>marks IP as bot 7d"]
```

`/open/<slug>` is the human entry point: it skips the `min_age` decoy window.
Scoring still applies, so a hard bot UA (Office, sandbox, library) gets the decoy
on either route. `/c/<slug>` runs the full decision. The scanner path never
touches the payload.

## Detection signals

Scores are additive; `FL_BOT_THRESHOLD` (default 55) converts score to a bot
verdict. Any hard signal is enough on its own. Reason strings are persisted in
`hits.reasons` and shown in the console. Score is clamped at 0.

Hard UA groups (weight, tag). First match wins:

| Weight | Tag | Examples |
|---|---|---|
| 60 | `ua:office365` | Microsoft Office/Outlook, OED, MicrosoftPreview |
| 60 | `ua:secure-email-gateway` | Proofpoint, Mimecast, Barracuda, IronPort, Symantec, Forcepoint, Safe Links, URL Defense, LinkProtect, Agari, Valimail |
| 60 | `ua:url-reputation` | urlscan, VirusTotal, Hybrid Analysis, any.run, Joe Sandbox, Triage, Cuckoo, MetaDefender, urlquery |
| 65 | `ua:headless-browser` | headlesschrome, Selenium, WebDriver, Playwright, HtmlUnit, Splash |
| 55 | `ua:monitor` | Lighthouse, Pingdom, UptimeRobot, StatusCake, Datadog Synthetics, Site24x7, Checkly |
| 60 | `ua:http-library` | curl, python-requests/httpx/aiohttp, Go, okhttp, axios, undici, reqwest, PowerShell, CFNetwork, Guzzle, Apache HttpClient |
| 55 | `ua:crawler` | Googlebot, Bingbot, Applebot, Slackbot, SemrushBot, AhrefsBot, social unfurlers |
| 45 | `ua:compatible-bot` | Any `Mozilla/5.0 (compatible;` UA |
| 30 (hard) | `ua:empty` | Empty User-Agent |

Soft signals:

| Signal | Weight | Tag |
|---|---|---|
| Chromium UA without `sec-ch-ua` | 22 | `missing-client-hints` |
| Chromium UA with `sec-ch-ua`, no `sec-ch-ua-mobile` | 8 | `partial-client-hints` |
| UA platform token disagrees with `sec-ch-ua-platform` | 18 | `ua-platform-mismatch` |
| Chrome major < 110 while sending client hints | 16 | `ua:old-chrome-client-hints` |
| Outlook mobile UA | 12 | `ua:outlook-mobile` |
| Missing `Accept` | 12 | `missing-accept` |
| Missing `Accept-Language` | 15 | `missing-accept-language` |
| Missing `Accept-Encoding` | 12 | `missing-accept-encoding` |
| Missing `Sec-Fetch-Site` / `-User` / `-Mode` / `-Dest` (browser UAs) | 14 / 12 / 14 / 14 | `missing-sec-fetch-*` |
| Missing `Upgrade-Insecure-Requests` (browser UAs) | 14 | `missing-upgrade-insecure-requests` |
| `Host` not the first header | 14 | `header-order:host-not-first` |
| `User-Agent` beyond the third header slot | 12 | `header-order:ua-late` |
| `Connection` contains `keep-alive` | 6 | `connection-header` / `keep-alive-token` |
| HTTP/1.0 | 12 | `http-1.0` |
| HTTP/1.1, Chromium UA, no keep-alive token | 10 | `http-1.1-no-keepalive` |
| `HEAD` / `OPTIONS` | 12 | `method:*` |
| No `Referer` | 4 | `no-referer` |
| Referer outside this slug | 6 | `external-referer` |
| Source IP in bundled scanner CIDRs | `FL_CIDR_WEIGHT` (40) | `ip:scanner-range` |
| ASN org contains a known scanner keyword | 35 (hard) | `ip:scanner-asn(<label>)` |
| Hosting/datacenter ASN | `FL_DATACENTER_WEIGHT + 5` (30) | `ip:datacenter` |
| Open proxy ASN | 20 | `ip:proxy` |
| Cloud provider org | 12 | `ip:cloud-asn` |
| Mobile carrier | −6 | `ip:mobile` |
| IP previously marked (honeypot, failed PoW, manual) | 70 | `ip:marked(...)` |
| At least `RATE_BOT_LIMIT` (25) hits in 60 s | 15 | `rate:burst` |
| Safari UA without `Version/` | 12 | `ua:safari-without-version` |
| Duplicate / conflicting platform tokens | 10 / 8 | `ua:duplicate-platform`, `ua:conflicting-platform` |

`Sec-Fetch-*` and `Upgrade-Insecure-Requests` are skipped for non-browser UAs and
for Safari, so libraries and Safari are not double-penalized. IP intel runs in a
background thread (2.5 s timeout), caches 7 days, and honours ip-api 429 with a
shared cooldown, so it never blocks a response. It stores a hosting/proxy/mobile
flag bitmask plus ASN country; scanner-ASN classification is offline.

Requests scoring 35–54 still get a challenge with difficulty raised by 2 bits
(capped at `FL_POW_MAX_BITS`). A honeypot hit, three failed PoW attempts within the
challenge TTL, or a manual mark flags the IP for 7 days; that alone is 70 points on
later requests. Loopback addresses are not marked by default (`FL_MARK_LOOPBACK=0`), so
local testing does not poison the DB; enable it when the reverse proxy does not send
`X-Forwarded-For` and every client would otherwise look like 127.0.0.1. A single bad
verify does not decoy the human: `expired` and `replay` never mark, and the challenge
page reloads instead of hard-failing.

## Hard rules for decoys

1. **200 only.** A decoy must never emit 301/302/303/307/308. `decoy()` uses
   `make_response(render_template(...))`, which is 200.
2. **No JavaScript.** Decoy templates contain zero `<script>` tags. Scanners that
   do not execute JS must see the full page in the first response.
3. **No payload leak.** No redirect target in markup, no meta refresh, no
   `<iframe>` of the payload. Only `/open/<slug>` and the honeypot GIF.
4. Server-rendered, one small HTML document, stylesheet + 1 image. Keep it under
   ~10 KB and within the ~200 ms budget.
5. `Cache-Control: private, max-age=0, must-revalidate` and
   `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet`.

If you add a theme (`templates/decoy_<theme>.html`) keep it JS-free.

## Campaign schema

`campaigns.json` is reloaded when its mtime changes; no restart. Top-level keys
are slugs. The optional `default` key is merged into every slug first, then the
slug overrides it. Unknown keys are ignored. Unknown slugs return 404.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `mode` | `redirect` \| `inline` \| `proxy` | `redirect` | Payload delivery |
| `target` | string URL | `https://example.com/` | Destination |
| `theme` | string | `document` | Decoy template suffix; falls back to `decoy_document.html` |
| `difficulty` | int 1–23 | 19 | PoW leading-zero bits |
| `min_age` | int seconds | 0 (env `FL_MIN_AGE`) | Serve decoys until the file is this old |
| `title` | string | `Secure document` | Heading |
| `brand` | string | `Document Cloud` | Brand bar text |
| `note` | string | — | Decoy body copy and `og:description` |
| `file_name` | string | `Document.pdf` | File name in the decoy card |
| `file_meta` | string | `PDF` | File meta line |
| `enabled` | bool | `true` | `false` ⇒ 404 |

`mode`:

- `redirect` — human gets `302` to `target`, `Cache-Control: no-store`.
- `proxy` — server fetches `target` (4 s connect / 7 s read, 2 MB cap), injects a
  `<base href>` so relative assets resolve against the origin, strips hop-by-hop
  and security headers, serves the body at the cloak domain. Fetch errors fall
  back to `inline`.
- `inline` — 200 page with a form that POSTs to `target` (also the proxy fallback).

### Redirect

```json
{
  "default": { "theme": "document", "difficulty": 19, "min_age": 300 },
  "payroll": {
    "mode": "redirect",
    "target": "https://login.microsoftonline.com/",
    "theme": "sharepoint",
    "title": "Payroll update",
    "brand": "SharePoint",
    "note": "A payroll document was shared with you.",
    "file_name": "Payroll_November.xlsx",
    "file_meta": "Excel - 96 KB"
  }
}
```

### Inline

```json
{
  "newsletter": {
    "mode": "inline",
    "target": "https://portal.example.com/session",
    "theme": "invoice",
    "difficulty": 20,
    "file_name": "Invoice_2026-12.pdf",
    "file_meta": "PDF - 118 KB"
  }
}
```

### Proxy

```json
{
  "intranet": {
    "mode": "proxy",
    "target": "https://intranet.example.com/sso/start",
    "theme": "document",
    "difficulty": 21,
    "min_age": 600,
    "brand": "Intranet",
    "file_name": "Q4_plan.pdf"
  }
}
```

## Office 365 / Safe Links survival checklist

Work top to bottom; each item exists because skipping it leaks the payload.

1. **Use a wildcard or your own aged domain** (`links.yourdomain.com`), not a
   free host. Avoid newly registered TLDs.
2. **Valid TLS from a public CA**, full chain, correct SNI, TLS 1.2+, HTTP/2. A
   certificate warning makes Defender treat the link as broken.
3. **Target < 200 ms TTFB.** Cold DNS, slow TLS and chatty JS raise scan latency
   and the chance of a retry with a different UA.
4. **Serve `/robots.txt` with `Disallow: /c/` and `/open/`** so crawlers do not
   cache decoys as the real content.
5. **No 302 to the payload before the cookie.** The core rule.
6. **~200 ms and 20 KB budget for the decoy page.** One CSS file, one 1×1 GIF, no
   fonts, no CDNs, no analytics.
7. **SPF, DKIM, DMARC all pass** on the sending domain (`p=quarantine`/`reject`).
8. **Warm the domain up** 1–2 weeks ahead: internal sends, real-device clicks.
9. **Set `min_age` (e.g. 600) for at least the first day** so delayed detonations
   land while the link still serves decoys.
10. **Keep the payload small.** Proxy caps at 2 MB; prefer light login pages.
11. **No IP literals.** `https://1.2.3.4/c/x` looks unowned.
12. **Only use a shortener if it 200s** on the first request. A 301 adds a hop
    and reintroduces the redirect.
13. Confirm with the checks below that a library UA and an Office UA both get 200
    plus `X-FastLink-Verdict: bot`.

## curl checks (bot vs human)

Bot path — library UA, no browser headers → 200 decoy:

```bash
curl -sS -D - -o /dev/null https://link.example.com/c/payroll
# HTTP/2 200
# x-fastlink-verdict: bot
```

Office 365 Safe Links path → decoy, never the payload:

```bash
curl -sS -D - -o /dev/null -A "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0; Microsoft Office 16.0)" \
  https://link.example.com/c/payroll
```

Human path — full browser headers on `/open/` → 200 challenge. Then solve the PoW
and POST the nonce once:

```bash
J=$(mktemp)
curl -sS -c "$J" -b "$J" \
  -H 'Accept: text/html,application/xhtml+xml' \
  -H 'Accept-Language: en-US,en;q=0.9' \
  -H 'Accept-Encoding: gzip, deflate, br' \
  -H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: navigate' \
  -H 'Sec-Fetch-User: ?1' -H 'Sec-Fetch-Dest: document' \
  -H 'Upgrade-Insecure-Requests: 1' \
  -H 'sec-ch-ua: "Chromium";v="126"' -H 'sec-ch-ua-mobile: ?0' \
  -H 'sec-ch-ua-platform: "Windows"' \
  -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36' \
  https://link.example.com/open/payroll -o challenge.html
CH=$(grep -o 'var CHALLENGE = "[^"]*"' challenge.html | cut -d'"' -f2)
BITS=$(grep -o 'var DIFFICULTY = [0-9]*' challenge.html | grep -o '[0-9]*')
NONCE=$(python - "$CH" "$BITS" <<'PY'
import hashlib, sys
ch, bits = sys.argv[1], int(sys.argv[2])
n = 0
while int.from_bytes(hashlib.sha256(f"{ch}:{n}".encode()).digest(), "big").bit_length() > 256 - bits:
    n += 1
print(n)
PY
)
curl -sS -b "$J" -c "$J" -H 'Content-Type: application/json' \
  -d "{\"slug\":\"payroll\",\"challenge\":\"$CH\",\"nonce\":\"$NONCE\"}" \
  https://link.example.com/verify
# {"ok":true,"next":"/c/payroll"}
curl -sS -b "$J" -D - -o /dev/null https://link.example.com/c/payroll
# HTTP/2 302 + location: https://login.microsoftonline.com/
```

The cookie is `/24`-bound (reuse the same egress IP) and a nonce is single-use.
`Secure` is auto-set from `is_secure` / `X-Forwarded-Proto: https`; over plain
HTTP set `FL_COOKIE_SECURE=0`, or test against `localhost` in a browser.

## Admin console

The console lives at `/<FL_ADMIN_PATH>`. If `FL_ADMIN_PATH` is empty the path is
generated once (`admin-<random>`), persisted to `data/admin_path.txt`, and printed
in the startup log — pin it with `FL_ADMIN_PATH=admin` if you need a stable URL for
proxy rules. HTTP Basic (`FL_ADMIN_USER` / `FL_ADMIN_PASS`). With `FL_ADMIN_PASS`
unset the whole console returns 503; set it in production.

- KPI tiles: hits / bots / humans / bot ratio (24 h).
- Per-campaign bot vs human counts (7 days).
- Live hit table with verdict (`bot`, `challenge`, `decoy`, `human`), score, UA and
  reason tags. *use* fills the IP box.
- **Mark bot** / **Unmark** — pin or release an IP for 7 days.

**Campaign editor** panel: create or edit a campaign without touching files — slug, mode
(redirect / inline / proxy), human target URL, decoy theme, PoW difficulty, `min_age`, title,
brand, note, file name/meta and an enabled toggle. The slug is immutable while editing; press
**New** to start another. Server-side validation rejects bad slugs, non-`http(s)` targets,
unknown modes/themes and out-of-range numbers, and the file is rewritten atomically. Deleting a
campaign makes its `/c/<slug>` 404; `default` is only a fallback source and is never served for
unknown slugs.

APIs (Basic auth, behind the same gate; `$AP` is the admin path):

```bash
AP=admin   # or read data/admin_path.txt
curl -u admin:pass "https://link.example.com/$AP/api/stats"
curl -u admin:pass "https://link.example.com/$AP/api/hits?verdict=bot&limit=50"
curl -u admin:pass -X POST -H 'Content-Type: application/json' \
     -d '{"ip":"203.0.113.10"}' "https://link.example.com/$AP/api/mark"
curl -u admin:pass -X POST -H 'Content-Type: application/json' \
     -d '{"slug":"offer","mode":"redirect","target":"https://login.example/","theme":"invoice"}' \
     "https://link.example.com/$AP/api/campaign"
curl -u admin:pass -X POST -H 'Content-Type: application/json' \
     -d '{"slug":"offer"}' "https://link.example.com/$AP/api/campaign/delete"
```

`POST /api/campaign` is an upsert: omitted fields keep their previous value (target and slug
required on create).

`/api/campaigns` returns raw JSON; `/api/bots` is the last 200 bot hits. Restrict
the admin path at the proxy — Basic auth over plain HTTP is cleartext.

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `FL_SECRET` | generated into `data/secret.key` | Cookie/HMAC signing key. Set explicitly in containers. |
| `FL_DATA_DIR` | `./data` | SQLite DB + generated secret |
| `FL_CAMPAIGNS` | `./campaigns.json` | Campaign file |
| `FL_BOT_THRESHOLD` | `55` | Score at/above which a request is a bot |
| `FL_CIDR_WEIGHT` | `40` | Score for a scanner-CIDR source |
| `FL_DATACENTER_WEIGHT` | `25` | Hosting-ASN score (+5 applied in code) |
| `FL_POW_BITS` | `19` | Default PoW difficulty |
| `FL_POW_MAX_BITS` | `23` | Difficulty ceiling |
| `FL_POW_TTL` | `300` | Challenge lifetime (s) |
| `FL_COOKIE` | `fl_pass` | Cookie name |
| `FL_COOKIE_MAX_AGE` | `86400` | Cookie and token lifetime (s) |
| `FL_COOKIE_SECURE` | `auto` | `auto` = HTTPS/XFP only, `1` = always Secure, `0` = never |
| `FL_BIND_COOKIE_IP` | `1` | Bind token to the IP /24 |
| `FL_TRUST_PROXY` | `1` | Read the first `X-Forwarded-For` hop |
| `FL_MARK_LOOPBACK` | `0` | Allow marking 127.0.0.1/::1 as bot (proxy without XFF) |
| `FL_IP_INTEL` | `1` | Enable ip-api.com enrichment |
| `FL_MIN_AGE` | `0` | Global decoy period fallback (s) |
| `FL_DEFAULT_THEME` | `document` | Fallback theme label |
| `FL_ADMIN_USER` | `admin` | Console user |
| `FL_ADMIN_PATH` | random `admin-<token>` | Console path; blank = generate and persist to `data/admin_path.txt` |
| `FL_ADMIN_PASS` | empty | Console password; empty disables the console |
| `PORT` | `8000` | Port only for `python app.py` |

Generate secrets with
`python -c "import secrets; print(secrets.token_urlsafe(48))"`. Never commit
`data/secret.key` or `.env`.

## Production run

VPS from GitHub (systemd + Caddy auto-TLS + rollback updater + CI):

```bash
curl -fsSL https://raw.githubusercontent.com/you/fastlink/main/deploy/install.sh \
  | sudo bash -s -- --domain link.example.com --repo https://github.com/you/fastlink.git
```

See [deploy/GITHUB_DEPLOY.md](deploy/GITHUB_DEPLOY.md). Manual run below.

Waitress, one process, several threads:

```bash
pip install -r requirements.txt
FL_SECRET="$(python -c 'import secrets;print(secrets.token_urlsafe(48))')" \
FL_ADMIN_PASS='<strong-password>' \
waitress-serve --host=127.0.0.1 --port=8000 --threads=8 --call app:create_app \
  --trusted-proxy=127.0.0.1 \
  --trusted-proxy-headers="x-forwarded-for x-forwarded-proto"
```

`waitress-serve --call` uses the `create_app` factory. Bind loopback and let the
reverse proxy terminate TLS. `/healthz` returns `{"ok": true}` for probes.

**Waitress 3 strips `X-Forwarded-*` from untrusted peers by default.** Without
`--trusted-proxy`, every client looks like the proxy address: the /24 cookie bind
and rate limiting collapse onto one IP, and `FL_COOKIE_SECURE=auto` never sees
HTTPS. Pass `--trusted-proxy` for each proxy hop (`*` inside a private Docker
network) plus `--trusted-proxy-headers="x-forwarded-for x-forwarded-proto"`.
Waitress then validates the header, sets `REMOTE_ADDR`, and keeps the last hop.

The reverse proxy must:

- set `X-Forwarded-For` to the real client and `X-Forwarded-Proto` to `https`;
- speak HTTP/1.1 upstream (HTTP/1.0 adds score and can skew header order);
- disable proxy buffering and response compression of the challenge stream;
- preserve client header order where possible.

Caddy and nginx configs are in [`deploy/`](deploy/). Caddy gets TLS automatically;
the nginx example expects certbot certificates.

Full container and host instructions: [DEPLOYMENT.md](DEPLOYMENT.md).
