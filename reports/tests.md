# FastLink test report

Date: 2026-12-03
Tester scope: `tests/**`, `tools/**`, `reports/tests.md` only. App files not modified.

Note: app files (`app.py`, `core/detect.py`, `core/intel.py`, `core/pow.py`,
`core/security.py`, `core/store.py`, `config.py`) were edited by other agents during this
run. Tests were adapted to the current API (`security.grant(resp, req, ip, slug)`,
expanded `detect.analyze` signals, replay/failure counters) and the final suites were run
against the newest observed revision (`app.py` mtime 19:36:05). Earlier probes on older
revisions found type-handling 500s that the current code fixes (see "fixed during run").

## Environment

- Python 3.11.9; pytest 9.2.0 installed with `python -m pip install pytest`
- Throwaway SQLite dir per server; port 8011 untouched
- `FL_IP_INTEL=0` so scoring is deterministic (no ASN lookups)

## Exact commands

Server (isolated, port 8012, required env):

```powershell
$dir = Join-Path $env:TEMP ("fl-smoke-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$env:PORT='8012'; $env:FL_ADMIN_PASS='test'; $env:FL_TRUST_PROXY='0'
$env:FL_IP_INTEL='0'; $env:FL_DATA_DIR=$dir
Start-Process -FilePath python -ArgumentList 'app.py' -WorkingDirectory 'C:\Users\Admin\Desktop\FastLink' -PassThru
```

Tests:

```powershell
python -m pytest tests -q
python tools/smoke.py http://127.0.0.1:8012
```

Extra routable-IP probe (port 8014, `FL_TRUST_PROXY=1`, `X-Forwarded-For: 203.0.113.x`)
was used only to observe mark/honeypot behavior, because the app now skips loopback.

All servers stopped; ports 8012/8014 have no remaining listeners.

## Results

### pytest — `30 passed in 2.36s` (exit 0)

| File | Coverage | Result |
|---|---|---|
| tests/test_detect.py | empty UA hard bot, Office UA hard bot, full Chrome headers `< BOT_THRESHOLD`, scanner CIDR weight, missing-header weight, client-hint gaps, header order, HEAD/OPTIONS, bot-mark weight, datacenter/cloud hardening, mobile discount | 10 passed |
| tests/test_pow.py | issue/verify roundtrip, wrong slug, expired ts, tampered sig, insufficient work, malformed/nonce/difficulty range, bit counter | 10 passed |
| tests/test_cookie.py | grant/has_pass, wrong slug, `/24` binding, unbound cross-IP, expiry, tampered token, missing cookie, cookie attributes, `secure=auto`/forced | 10 passed |

### smoke.py — `13/13 passed` (exit 0)

| Case | Expectation | Result |
|---|---|---|
| curl UA | 200 decoy, `verdict: bot`, no `Location` | PASS |
| Office / Safe Links UA | 200 decoy | PASS |
| bare `python-requests` UA | 200 decoy | PASS |
| full Chrome headers, no cookie | 200 challenge + difficulty | PASS |
| PoW solve | nonce found | PASS |
| POST /verify | 200 `{ok:true}` | PASS |
| Set-Cookie issued | `fl_pass=...` | PASS |
| cookie reuse | 302 to target, `verdict: human` | PASS |
| `/hp/<slug>.gif` | 200 `image/gif` | PASS |
| honeypot hit recorded | found via `/admin/api/hits?verdict=bot` | PASS |
| re-check after honeypot | not human (bot, or challenge on skipped loopback) | PASS |
| `/robots.txt`, `/favicon.ico` | 200 | PASS |

## Bugs found (not fixed)

1. **A dead challenge can still strand a human on the decoy after 3 failures (low).**
   `app.py:202-205` marks the IP as a bot for `IP_BOT_MARK_TTL` (7 days) once
   `record_pow_fail` reaches 3 within `POW_TTL`. `templates/challenge.html:129,131`
   reloads `/c/<slug>` on failure, so after 3 rapid failures a routable client's reload
   yields a decoy instead of a fresh challenge. Evidence with `X-Forwarded-For:
   203.0.113.44`: baseline/after-1-fail `challenge`, after-3-fails `bot`,
   `/open/default` still `challenge` (recoverable). One or two failures no longer mark.

2. **Honeypot marking is a no-op on loopback (low, dev/visibility).**
   `core/store.py:102,114` skip `127.0.0.1`/`::1` in `mark_bot`/`is_marked_bot`, so on a
   local instance the post-honeypot re-check stays `challenge`, never `bot`. Confirmed
   correct on a routable IP (`honeypot` then check → `bot`). Because of this the smoke
   case asserts "not human" plus an admin-API record instead of requiring a decoy.

3. **Replay returns a hard failure (informational).**
   A double-submitted valid nonce returns `400 {"reason":"replay"}`. It no longer marks
   the IP, and the first response already set the pass cookie, so impact is small.

4. **Rate burst fires on request 25, not after 25 (informational).**
   `app.py:151-153` counts the hit recorded for the current request, so
   `rate >= RATE_BOT_LIMIT` trips at request 25.

5. **Cosmetic dead branch in `/verify` (informational).**
   `app.py:206` reads `return harden(...) if False else jsonify(...)`; the `harden` branch
   never runs (hits/verify responses get no hardening from this line).

## Fixed by other agents during this run (verified gone)

- Numeric JSON `nonce` (`len(int)` `TypeError`) and numeric `challenge` (`.split` on int)
  used to return 500. `core/pow.py:33-34` now stringifies both; both return 400.
- Non-object JSON body used to return 500. `app.py:188-190` now `isinstance`-checks;
  string/number/list/null bodies all return 400.
- Single failed verify used to mark the IP for 7 days; now 3 failures are required and
  `expired`/`replay` are excluded.

## Notes

- `cookie secure=auto` (`core/security.py:_secure`) omits `Secure` over plain HTTP with
  `FL_TRUST_PROXY=0`, so local cookie reuse works; smoke still forwards the cookie by
  explicit header.
- `detect.analyze` treats any cloud-ish ASN org (`microsoft`, `google`, `amazon`, ...) as
  a hard bot when intel is enabled. Looks intentional, but it will decoy humans on
  cloud/mobile-carrier ranges.
- Header-order scoring (`detect.py:141-148`) penalises a late `User-Agent`, which some
  real Chrome builds send; the total stays below `BOT_THRESHOLD` in the Chrome test.
