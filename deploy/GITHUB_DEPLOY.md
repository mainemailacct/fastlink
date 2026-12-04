# Deploy from GitHub to a VPS

Target: a fresh Ubuntu 22.04/24.04 or Debian 12 VPS, root SSH. You need a domain whose
DNS you control. The installer sets up a dedicated service user, systemd unit, virtualenv,
Caddy with automatic HTTPS, a firewall, and a pull-based updater; GitHub Actions then triggers
that updater on push.

## 1. Put the project in a private GitHub repository

From the machine that holds the project:

```bash
git init
git add .
git commit -m "FastLink"
git branch -M main
git remote add origin git@github.com:you/fastlink.git
git push -u origin main
```

`.gitignore` already excludes `data/`, `*.sqlite3*`, `.env`, logs and `.kilo/`. `campaigns.json`
is intentionally committed; on the VPS the console edits the live copy and the next deploy keeps
the repository version (see "Campaign data" below).

Never commit `data/secret.key` or `/etc/fastlink.env`; the installer generates them per host.

## 2. DNS first

Create `A` (and `AAAA` if IPv6) records for the link host, e.g. `link.example.com`, pointing at
the VPS IP. Wait for propagation. Caddy issues the certificate on first request, so DNS must
resolve before you open the site.

## 3. Bootstrap the server

SSH in as root and run the installer:

```bash
curl -fsSL https://raw.githubusercontent.com/you/fastlink/main/deploy/install.sh \
  | sudo bash -s -- \
      --domain link.example.com \
      --repo https://github.com/you/fastlink.git \
      --branch main \
      --email you@example.com
```

If the repository is private, either make the raw installer reachable by generating a
fine-grained token, or copy `deploy/install.sh` to the VPS with `scp` and run it:

```bash
scp deploy/install.sh root@VPS:/root/
ssh root@VPS 'bash /root/install.sh --domain link.example.com --repo https://TOKEN@github.com/you/fastlink.git'
```

Notes:

- The installer prints the generated admin password once. It is stored in `/etc/fastlink.env`
  (`root:fastlink`, mode 640) and the random console path is in `/opt/fastlink/data/admin_path.txt`.
- It overwrites `/etc/caddy/Caddyfile`. Back up an existing Caddy config first.
- `ufw` is enabled with 22/80/443. If SSH runs on another port, allow it before enabling, or edit
  the script.

## 4. Harden SSH and lock down the console

```bash
# on your machine
ssh-keygen -t ed25519 -C fastlink-deploy -f ~/.ssh/fastlink_deploy
ssh-copy-id -i ~/.ssh/fastlink_deploy.pub root@VPS

# on the VPS
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
systemctl reload ssh
```

Optional: restrict the console path to your IPs. With Caddy, add inside the site block:

```
@console path /admin-* /admin
handle @console {
  @denied not remote_ip 203.0.113.0/24 10.0.0.0/8
  respond @denied "forbidden" 403
  reverse_proxy 127.0.0.1:8000
}
```

## 5. GitHub Actions secrets

Create a dedicated, key-only deploy user that may only run the updater:

```bash
# on the VPS as root
useradd -m -s /bin/bash deploy || true
install -d -m 700 -o deploy -g deploy /home/deploy/.ssh
sudo -u deploy ssh-keygen -t ed25519 -N '' -C fastlink-deploy -f /home/deploy/.ssh/id_ed25519
cat /home/deploy/.ssh/id_ed25519.pub >> /home/deploy/.ssh/authorized_keys
chown deploy:deploy /home/deploy/.ssh/authorized_keys
chmod 600 /home/deploy/.ssh/authorized_keys
cat >> /etc/sudoers.d/fastlink-deploy <<'EOF'
deploy ALL=(root) NOPASSWD: /usr/local/bin/fastlink-update
EOF
chmod 440 /etc/sudoers.d/fastlink-deploy
printf '\nDeploy private key (paste into VPS_SSH_KEY):\n'
cat /home/deploy/.ssh/id_ed25519
```

Test it from your machine: `ssh -i <key> deploy@VPS 'sudo /usr/local/bin/fastlink-update'`.

In the GitHub repository: **Settings → Environments → production**, then add secrets:

| Secret | Value |
|---|---|
| `VPS_HOST` | server IP or hostname |
| `VPS_USER` | `deploy` |
| `VPS_SSH_KEY` | contents of `/home/deploy/.ssh/id_ed25519` |
| `VPS_PORT` | SSH port, optional (default 22) |
| `VPS_HOST_FINGERPRINT` | `ssh-keyscan -t ed25519 VPS` from your machine |

Every push to `main` now runs `.github/workflows/deploy.yml`, which SSHes in and executes
`fastlink-update`: fetch, hard reset to `origin/main`, reinstall requirements, restart, and verify
`/healthz`. If health fails it rolls back to the previous commit and exits non-zero.

## 6. Verify

```bash
./deploy/verify.sh link.example.com "$(ssh root@VPS cat /opt/fastlink/data/admin_path.txt)"
curl -sI -A 'curl/8.5.0' https://link.example.com/c/default   # 200 + x-fastlink-verdict: bot
sudo fastlink-update                                           # manual deploy
journalctl -u fastlink -f
```

Then create real campaigns in the console and use `https://link.example.com/c/<slug>` in email.

## HTTPS

HTTPS is mandatory and automatic in this setup. Caddy:

- obtains and renews a Let's Encrypt certificate for `--domain` (ACME HTTP-01/TLS-ALPN),
- answers plain `http://` with a redirect to `https://`,
- sends `Strict-Transport-Security: max-age=31536000`,
- sets `X-Forwarded-Proto: https`, which makes FastLink issue `Secure` cookies.

DNS must resolve to the VPS before Caddy can issue the certificate; until then it serves a
self-signed cert and retries. Verify from your machine:

```bash
curl -sI http://link.example.com            # expect 308 to https://
curl -sI https://link.example.com/healthz   # expect 200, no cert warning
openssl s_client -connect link.example.com:443 -servername link.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates
```

Logs for ACME failures: `journalctl -u caddy -n 100 --no-pager`.

### Local HTTPS (optional)

The dev server is plain HTTP. To exercise `Secure` cookies and the challenge locally, issue a
trusted cert with [mkcert](https://github.com/FiloSottile/mkcert) and start the app with it:

```bash
mkcert -install && mkcert localhost 127.0.0.1
FL_TLS_CERT=./localhost+1.pem FL_TLS_KEY=./localhost+1-key.pem PORT=8443 python app.py
# open https://localhost:8443/c/default
```

Without `FL_TLS_CERT`/`FL_TLS_KEY` the app keeps running over plain HTTP (fine for local work;
`FL_COOKIE_SECURE=auto` omits the `Secure` flag then).

## Campaign data

`campaigns.json` lives in the repository **and** is edited in place by the console. The updater
does `git reset --hard origin/main`, so console edits are discarded on the next deploy. Choose one
of:

- **Repo is source of truth (recommended):** edit `campaigns.json` locally, push, deploy.
- **Console is source of truth:** after each deploy, re-apply edits, or keep the file out of git
  (`git rm --cached campaigns.json`, add to `.gitignore`, and let the installer's starter file
  remain). Do not remove `ReadWritePaths` for it in the unit.

The database, secret key and admin path are always host-local and never overwritten.

## Rollback and recovery

```bash
cd /opt/fastlink && git log --oneline -5
sudo fastlink-update                 # re-deploys main
sudo git -C /opt/fastlink reset --hard <sha> && sudo systemctl restart fastlink
sudo systemctl status fastlink
sudo journalctl -u fastlink -n 100 --no-pager
```

Back up `data/` (secret, DB, admin path) before major upgrades:

```bash
sudo tar czf /root/fastlink-backup-$(date +%F).tgz -C /opt/fastlink data
```
