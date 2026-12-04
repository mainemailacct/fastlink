# DOCS/DEPLOY handoff

Scope: docs + deploy assets only. No app code, templates, tests or
`requirements.txt` were edited. App code changed concurrently while this work ran
(detect/store/security/app); every behaviour below was re-read and re-tested
against the final files.

## Files created

| File | Purpose |
|---|---|
| `README.md` | Mermaid architecture, full signal table, decoy rules, campaign schema + redirect/inline/proxy examples, O365 survival checklist, bot/human curl, console usage, env reference, production run |
| `DEPLOYMENT.md` | Container build/run, volumes, Caddy + nginx, systemd, backup, log rotation, scaling, ops notes |
| `Dockerfile` | python:3.12-slim, uid 10001, `/healthz` healthcheck, waitress with proxy trust |
| `docker-compose.yml` | app + Caddy, persistent data volume, log caps, `FL_DOMAIN` |
| `deploy/Caddyfile` | Auto-TLS, XFF/XFP overwrite, HTTP/1.1, buffering off |
| `deploy/nginx.conf` | TLS, http2, XFF=`$remote_addr`, buffering off, `/admin` allowlist |
| `.env.example` | Every `FL_*` var, safe defaults, secret-generation note |
| `.gitignore`, `.dockerignore` | Secrets, DB/WAL, caches, data dir |
| `reports/docs.md` | This file |

`reports/hardening.md` is the detector owner's report, not mine.

## Verified by execution (final code)

- `curl/` and `python-requests` → `200`, `X-Fastlink-Verdict: bot`, 0 `<script>`
  (1203-byte decoy).
- Office/Safe Links UA → `200` decoy.
- Full browser headers on `/open/<slug>` → `200` challenge; a curl/Office UA on
  the same route → `200` decoy (hard UA still wins). Solved PoW → `/verify`
  200, `Set-Cookie` with `Secure; HttpOnly; SameSite=Lax`, then `/c/<slug>` → `302`
  to the target with `X-Fastlink-Verdict: human`.
- Fresh edit + `FL_MIN_AGE=600` → decoy and `hits.verdict='decoy'`,
  reason `link-too-young`.
- Same nonce twice → `400 replay`; 3 bad verifies → IP marked; honeypot → GIF 200
  and mark; unknown slug → 404.
- Admin path: `FL_ADMIN_PATH=adm` → `/adm` 401 without creds, `/adm/api/stats`
  200 with creds, legacy `/admin` 404. An empty value generates `admin-<random>`
  once and persists it to `data/admin_path.txt`.
- `trusted_proxy` end-to-end: XFF drives the scored IP and the cookie `/24`, XFP
  yields `Secure`. Compose YAML parses. Docker is not installed here, so no image
  build was run.

## Key recommendations

1. **Waitress 3 strips `X-Forwarded-*` from untrusted peers.** Without
   `--trusted-proxy` every client looks like the proxy: cookie `/24` bind, rate
   limit and bot marks collapse onto one IP and `FL_COOKIE_SECURE=auto` sees HTTP.
   All run paths now pass `--trusted-proxy` plus
   `--trusted-proxy-headers="x-forwarded-for x-forwarded-proto"` (space-separated
   inside one quoted token; waitress splits on whitespace, not commas).
2. **Proxy must overwrite, not append.** nginx uses `$remote_addr`, Caddy uses
   `{remote_host}`. With one trusted hop, `--trusted-proxy-count` stays 1.
3. **Never 302 a scanner.** Payload is reachable only after the signed cookie;
   decoys are 200-only and JS-free. Shorteners must 200 on first request.
4. **`FL_MIN_AGE` 300–600 for new campaigns/domains** so delayed detonations hit
   decoys. Also touch `campaigns.json` when launching a new batch.
5. **Pre-set `FL_SECRET` in containers**; the `data/secret.key` fallback needs a
   persistent volume.
6. **`FL_ADMIN_PASS` is required** (empty ⇒ 503). Basic auth is cleartext, so
   terminate TLS and allowlist the admin path. Pin `FL_ADMIN_PATH` when the proxy
   needs a fixed `location`; otherwise the path is random per install.
7. **Back up with `sqlite3 .backup`**, not `cp`, because of WAL. Include
   `secret.key`, `campaigns.json` and any `/etc/fastlink.env`.
8. **Scale threads, not replicas.** One writer; a shared volume is required if you
   add replicas, and NFS breaks SQLite locking.
9. Send `X-Forwarded-For` or set `FL_MARK_LOOPBACK=1`; otherwise live clients are
   all 127.0.0.1 and marks are skipped.
10. `X-Fastlink-Verdict` is on every response — log it and alert on a falling
    `bot_ratio` (TLS expiry, latency, header reordering, a stray redirect).
11. Keep `data/scanner_ranges.txt` current (113 ranges shipped).

