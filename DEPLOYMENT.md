# Deployment

Two supported paths:

- **VPS from GitHub (recommended):** `deploy/install.sh` provisions a Debian/Ubuntu host with
  systemd, a virtualenv, Caddy auto-TLS and a rollback updater; `.github/workflows/deploy.yml`
  deploys on push. See [deploy/GITHUB_DEPLOY.md](deploy/GITHUB_DEPLOY.md).
- **Docker / manual:** the sections below.

## VPS quick start

```bash
curl -fsSL https://raw.githubusercontent.com/you/fastlink/main/deploy/install.sh \
  | sudo bash -s -- --domain link.example.com --repo https://github.com/you/fastlink.git
```

Then `sudo fastlink-update` (or a push to `main`) redeploys.

## Docker

Python is pure-Python with wheels only, so a single-stage image is enough; there
is no build toolchain to strip. The container runs unprivileged and only needs a
writable `data/` volume.

## Image

```bash
docker build -t fastlink:latest .
docker run -d --name fastlink \
  -p 127.0.0.1:8000:8000 \
  -v fastlink-data:/app/data \
  -e FL_SECRET="$(python -c 'import secrets;print(secrets.token_urlsafe(48))')" \
  -e FL_ADMIN_PASS='<strong-password>' \
  -e FL_MIN_AGE=600 \
  fastlink:latest
```

`docker-compose.yml` wires FastLink plus Caddy with automatic TLS. Set
`FL_DOMAIN` and the secrets in `.env` first, then `docker compose up -d`.

### Image requirements (already in the Dockerfile)

- `python:3.12-slim`, no compilers, `pip --no-cache-dir`.
- Dedicated `fastlink` user (uid 10001); `data/` chowned to it.
- `PYTHONUNBUFFERED=1` so logs stream.
- `HEALTHCHECK` hits `/healthz` with the stdlib (no curl in slim).
- One process, `waitress --threads=8`.

`PORT` is respected for `python app.py`; the container uses `waitress-serve`
directly.

## Volumes

Mount a volume at `/app/data`:

- `fastlink.sqlite3` (+ `-wal`, `-shm`) — hit telemetry, marks, intel cache.
- `secret.key` — generated signing key when `FL_SECRET` is unset. **Keep it
  across restarts** or every existing cookie is invalidated.

Campaigns can be mounted read-only:

```bash
-v /srv/fastlink/campaigns.json:/app/campaigns.json:ro
```

The image ships `data/scanner_ranges.txt`; a fresh named volume inherits it. If you
bind-mount an existing empty `data/`, copy that file in yourself or the CIDR
scoring (40 points) goes dark. Refresh it periodically from the same source you
use for the image.

Editing the file triggers reload on the next request (mtime check).

## Reverse proxy

Health probes, TLS, and rate limiting belong at the proxy. Both examples pass the
real client in `X-Forwarded-For`, disable buffering, and keep HTTP/1.1 upstream.

Waitress 3 clears `X-Forwarded-*` from untrusted peers. The app therefore runs
with `--trusted-proxy` (the proxy address, or `*` on a private Docker network)
and `--trusted-proxy-headers="x-forwarded-for x-forwarded-proto"`. If you add a hop
in front of the proxy, raise `--trusted-proxy-count` to match; otherwise the
cookie /24 bind and rate limit key off the wrong address. `*` in the image is
safe because the app is only exposed on the private Docker network; if you publish
port 8000 directly, either keep it on 127.0.0.1 or list the proxy address instead.

### Caddy (automatic TLS)

`deploy/Caddyfile`:

```
{$FL_DOMAIN} {
    encode zstd gzip
    reverse_proxy app:8000 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
        flush_interval -1
        transport http {
            versions 1.1
        }
    }
    log {
        output stdout
        format json
    }
}
```

Caddy provisions and renews certificates on its own; ports 80 and 443 must be
reachable and DNS must already point at the host. Logs go to the container's
stdout, so rotate them with the Docker logging driver.

### nginx

`deploy/nginx.conf` is a complete server block:

```nginx
server {
    listen 443 ssl http2;
    server_name link.example.com;

    ssl_certificate     /etc/letsencrypt/live/link.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/link.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 15s;
    proxy_connect_timeout 5s;
    client_max_body_size 1m;

    location = /healthz { proxy_pass http://127.0.0.1:8000; access_log off; }

    location / { proxy_pass http://127.0.0.1:8000; }

    # Random admin path is admin-<random>; the regex also covers a pinned FL_ADMIN_PATH.
    location /admin {
        allow 10.0.0.0/8;
        allow 203.0.113.0/24;
        deny all;
        proxy_pass http://127.0.0.1:8000;
    }
}
```

Use `$remote_addr`, not `$proxy_add_x_forwarded_for`, when FastLink is the only
hop behind the proxy — it prevents a client-supplied XFF from spoofing the IP.

## systemd

Host install under `/opt/fastlink` with a venv:

```ini
[Unit]
Description=FastLink
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fastlink
Group=fastlink
WorkingDirectory=/opt/fastlink
EnvironmentFile=/etc/fastlink.env
ExecStart=/opt/fastlink/.venv/bin/waitress-serve --host=127.0.0.1 --port=8000 --threads=8 --call app:create_app --trusted-proxy=127.0.0.1 --trusted-proxy-headers="x-forwarded-for x-forwarded-proto"
Restart=on-failure
RestartSec=3
StateDirectory=fastlink
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/fastlink

[Install]
WantedBy=multi-user.target
```

`FL_DATA_DIR=/var/lib/fastlink` in `/etc/fastlink.env` (mode 0600). Logs go to
journald: `journalctl -u fastlink -f`.

## Backup

SQLite in WAL mode needs a consistent copy, not a raw `cp` of the main file.
Online backup:

```bash
sqlite3 /var/lib/fastlink/fastlink.sqlite3 \
  ".backup '/var/backups/fastlink-$(date +%F).sqlite3'"
```

Cron it daily, keep 14 days, gzip old copies, and back up `secret.key` /
`FL_SECRET`, `data/admin_path.txt` and `campaigns.json` alongside. Telemetry is
regenerable; the secret and admin path are not.

## Log rotation

Under systemd use journald limits (`SystemMaxUse=`). Containers log to stdout:
use `--log-opt max-size=10m --log-opt max-file=5` (or the `logging:` block in
compose). For a host install that writes files, a logrotate drop-in:

```
/var/log/fastlink/*.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```

## Scaling

- SQLite WAL allows concurrent readers with a single writer. `busy_timeout` is
  15 s and each thread has its own pinned connection.
- Scale **threads**, not processes, in one container. More waitress threads
  absorb concurrency without write contention; `--threads=8` is a floor, 16–32
  is fine on 2+ vCPU for click campaigns.
- Multiple app replicas are only safe when they share one volume on one host.
  NFS/SMB breaks SQLite locking; for multi-host, front one writer (or accept the
  risk for telemetry only).
- `RATE_MAX_ROWS` (250k) bounds the DB: `prune()` runs at startup on the hit
  count and drops intel older than 30 days.
- The PoW is browser CPU, not server CPU. `/verify` cost is one HMAC, one SHA-256
  check, and one `INSERT OR IGNORE` into `pow_used` that makes each nonce
  single-use (the table is pruned on every verify).
- ip-api.com is rate limited (~45 req/min); calls happen once per uncached IP on
  a daemon thread with a shared cooldown driven by 429 / `X-Ttl` / `Retry-After`.
  The failure path is silent and never blocks a request.

## Operations notes

- Rotate `FL_ADMIN_PASS`. The console is the only credential surface; pin `FL_ADMIN_PATH` if a proxy allowlist must match it. Do not expose the generated path in logs beyond the startup line.
- Keep `data/scanner_ranges.txt` current. It ships 113 valid M365 / Azure / AWS /
  GCP / Cloudflare / Proofpoint / Mimecast / Barracuda / IronPort / Zscaler ranges.
- Loopback IPs are exempt from `bot_marks` while `FL_MARK_LOOPBACK=0`, so `curl`
  on the host does not taint real telemetry. Set it to `1` if a proxy fails to
  send `X-Forwarded-For` and all clients appear as 127.0.0.1.
- Behind the proxy, preserve client header order: `Host` must stay first and
  `User-Agent` in the first three slots, or `header-order:*` adds score.
- Watch `bot_ratio` in the console: a sudden drop means scanners are getting
  through (check TLS, latency, redirects).
- `X-FastLink-Verdict` on every response makes proxy logs self-describing; grep
  it when debugging a campaign.
