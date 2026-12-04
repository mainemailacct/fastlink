#!/usr/bin/env bash
# FastLink VPS installer for Debian/Ubuntu. Run as root on a fresh host.
# Usage:
#   sudo ./deploy/install.sh --domain link.example.com --repo https://github.com/you/fastlink.git
# Or:
#   curl -fsSL https://raw.githubusercontent.com/you/fastlink/main/deploy/install.sh \
#     | sudo bash -s -- --domain link.example.com --repo https://github.com/you/fastlink.git
set -Eeuo pipefail
umask 022

APP_DIR="/opt/fastlink"
SERVICE="fastlink"
SERVICE_USER="fastlink"
ENV_FILE="/etc/fastlink.env"
UPDATE_BIN="/usr/local/bin/fastlink-update"
CADDY_FILE="/etc/caddy/Caddyfile"

DOMAIN="${FL_DOMAIN:-}"
REPO="${FL_REPO:-}"
BRANCH="${FL_BRANCH:-main}"
EMAIL="${FL_EMAIL:-}"
ASSUME_YES=0

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

Flags:
  --domain, -d   Public hostname that will serve links (required)
  --repo,   -r   HTTPS or SSH clone URL of this repository (required)
  --branch, -b   Branch to deploy (default: main)
  --email,  -e   ACME account email for Let's Encrypt (optional)
  --yes,    -y   Do not prompt for confirmation
  -h, --help     Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -d|--domain) DOMAIN="${2:-}"; shift 2 ;;
    -r|--repo)   REPO="${2:-}"; shift 2 ;;
    -b|--branch) BRANCH="${2:-}"; shift 2 ;;
    -e|--email)  EMAIL="${2:-}"; shift 2 ;;
    -y|--yes)    ASSUME_YES=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"

if [ -z "$DOMAIN" ] && [ -t 0 ]; then read -r -p "Public domain: " DOMAIN; fi
if [ -z "$REPO" ] && [ -t 0 ]; then read -r -p "Git repository URL: " REPO; fi
[ -n "$DOMAIN" ] || die "--domain is required"
[ -n "$REPO" ] || die "--repo is required"

if [ "$DOMAIN" != "localhost" ]; then
  printf '%s' "$DOMAIN" | grep -Eq '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$' \
    || die "invalid domain: $DOMAIN"
fi
printf '%s' "$BRANCH" | grep -Eq '^[A-Za-z0-9._/-]+$' || die "invalid branch: $BRANCH"
printf '%s' "$REPO" | grep -Eq '^(https://|ssh://|git@)' || die "repo must be an https/ssh git URL"
[ "$DOMAIN" != "localhost" ] || warn "localhost will not get a public certificate"

. /etc/os-release
case "${ID:-}" in
  debian|ubuntu) ;;
  *) die "supported on Debian/Ubuntu only (found ${ID:-unknown})" ;;
esac

cat <<EOF
Domain : $DOMAIN
Repo   : $REPO
Branch : $BRANCH
App dir: $APP_DIR
Service: $SERVICE (systemd, user $SERVICE_USER)
Proxy  : Caddy with automatic HTTPS
EOF
if [ "$ASSUME_YES" -ne 1 ] && [ -t 0 ]; then
  read -r -p "Continue? [y/N] " reply
  case "$reply" in y|Y|yes|YES) ;; *) die "aborted" ;; esac
fi

export DEBIAN_FRONTEND=noninteractive
log "Installing packages"
apt-get update -qq
apt-get install -y -qq git python3 python3-venv python3-pip caddy ufw ca-certificates curl sudo

log "Creating service user and directories"
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 750 "$APP_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 750 "$APP_DIR/data"

log "Fetching code"
if [ -d "$APP_DIR/.git" ]; then
  git -C "$APP_DIR" remote set-url origin "$REPO"
  git -C "$APP_DIR" fetch --prune origin "$BRANCH"
  git -C "$APP_DIR" checkout -f -B "$BRANCH" "origin/$BRANCH"
else
  git clone --branch "$BRANCH" --depth 1 "$REPO" "$APP_DIR"
fi

log "Creating virtualenv and installing requirements"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/.venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

if [ ! -f "$APP_DIR/campaigns.json" ]; then
  log "No campaigns.json in repo, writing a starter"
  cat > "$APP_DIR/campaigns.json" <<'JSON'
{
  "default": {
    "mode": "redirect",
    "target": "https://example.com/",
    "theme": "document",
    "difficulty": 19,
    "min_age": 300,
    "title": "Secure document",
    "brand": "Document Cloud",
    "note": "You have received a shared document.",
    "file_name": "Statement_2026.pdf",
    "file_meta": "PDF"
  }
}
JSON
fi

log "Writing environment file"
ADMIN_PASS=""
SECRET=""
if [ -f "$ENV_FILE" ]; then
  ADMIN_PASS="$(grep -E '^FL_ADMIN_PASS=' "$ENV_FILE" | cut -d= -f2- || true)"
  SECRET="$(grep -E '^FL_SECRET=' "$ENV_FILE" | cut -d= -f2- || true)"
fi
ADMIN_PASS="${ADMIN_PASS:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')}"
SECRET="${SECRET:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')}"

umask 077
cat > "$ENV_FILE" <<EOF
# FastLink environment - root:fastlink 640. Regenerate FL_SECRET to invalidate cookies.
FL_DOMAIN=$DOMAIN
FL_SECRET=$SECRET
FL_ADMIN_PASS=$ADMIN_PASS
FL_ADMIN_USER=admin
FL_TRUST_PROXY=1
FL_IP_INTEL=1
FL_COOKIE_SECURE=auto
FL_MIN_AGE=300
FL_DATA_DIR=$APP_DIR/data
EOF
chown root:"$SERVICE_USER" "$ENV_FILE"
chmod 640 "$ENV_FILE"
umask 022

log "Installing systemd unit"
cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=FastLink link cloaker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
Environment=PYTHONUNBUFFERED=1
ExecStart=$APP_DIR/.venv/bin/waitress-serve --host=127.0.0.1 --port=8000 --threads=8 --call app:create_app
Restart=always
RestartSec=3
TimeoutStopSec=20
KillSignal=SIGINT
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ReadWritePaths=$APP_DIR

[Install]
WantedBy=multi-user.target
EOF

log "Installing updater"
install -m 0755 /dev/stdin "$UPDATE_BIN" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
APP_DIR="$APP_DIR"
BRANCH="$BRANCH"
cd "\$APP_DIR"
prev="\$(git rev-parse HEAD)"
git fetch --prune origin "\$BRANCH"
git reset --hard "origin/\$BRANCH"
"\$APP_DIR/.venv/bin/pip" install --quiet -r requirements.txt
chown -R $SERVICE_USER:$SERVICE_USER "\$APP_DIR"
systemctl restart $SERVICE || true
for _ in \$(seq 1 25); do
  if curl -fsS http://127.0.0.1:8000/healthz >/dev/null; then echo "update OK"; exit 0; fi
  sleep 1
done
echo "health check failed, rolling back to \$prev" >&2
git reset --hard "\$prev"
"\$APP_DIR/.venv/bin/pip" install --quiet -r requirements.txt
systemctl restart $SERVICE || true
exit 1
EOF

log "Configuring Caddy"
install -d -m 750 /var/log/caddy
cat > "$CADDY_FILE" <<EOF
{
  email ${EMAIL:-admin@$DOMAIN}
}

$DOMAIN {
  encode zstd gzip

  header {
    Strict-Transport-Security "max-age=31536000"
  }

  reverse_proxy 127.0.0.1:8000 {
    header_up X-Forwarded-For {remote_host}
    header_up X-Forwarded-Proto {scheme}
    flush_interval -1
    transport http {
      versions 1.1
    }
  }

  log {
    output file /var/log/caddy/fastlink-access.log
    format json
  }
}
EOF
chown -R caddy:caddy /var/log/caddy 2>/dev/null || true
caddy validate --config "$CADDY_FILE"

log "Configuring firewall"
ufw allow OpenSSH >/dev/null 2>&1 || true
ufw allow 80/tcp >/dev/null 2>&1 || true
ufw allow 443/tcp >/dev/null 2>&1 || true
ufw allow 443/udp >/dev/null 2>&1 || true
ufw --force enable >/dev/null 2>&1 || true

log "Starting service"
chown -R "$SERVICE_USER":"$SERVICE_USER" "$APP_DIR"
systemctl daemon-reload
systemctl enable "$SERVICE"
systemctl restart "$SERVICE"
systemctl reload caddy || systemctl restart caddy

log "Waiting for local health"
ok=0
for _ in $(seq 1 25); do
  if curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
[ "$ok" -eq 1 ] || { journalctl -u "$SERVICE" -n 40 --no-pager; die "service failed to become healthy"; }

ADMIN_PATH="$(cat "$APP_DIR/data/admin_path.txt" 2>/dev/null || echo 'admin-<generated>')"

cat <<EOF

FastLink is installed.

  Link base   : https://$DOMAIN/c/<slug>
  Console     : https://$DOMAIN/$ADMIN_PATH
  Console user: admin
  Console pass: $ADMIN_PASS
  Env file    : $ENV_FILE (root:$SERVICE_USER 640)
  Service     : systemctl status $SERVICE
  Update      : sudo $UPDATE_BIN
  Logs        : journalctl -u $SERVICE -f

Console credentials are shown once; they are also in $ENV_FILE.
Point DNS A/AAAA for $DOMAIN at this server before the certificate is issued.
Next: configure GitHub Actions secrets and push to $BRANCH (see deploy/GITHUB_DEPLOY.md).
EOF
