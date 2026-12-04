#!/usr/bin/env bash
# Post-install verification. Usage: ./deploy/verify.sh link.example.com
set -Eeuo pipefail
DOMAIN="${1:?usage: verify.sh <domain> [admin-path]}"
ADMIN_PATH="${2:-}"
BASE="https://$DOMAIN"
fail=0

check() {
  local name="$1" expected="$2"; shift 2
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@" || true)"
  if [ "$code" = "$expected" ]; then
    printf 'PASS %s (%s)\n' "$name" "$code"
  else
    printf 'FAIL %s (got %s, want %s)\n' "$name" "$code" "$expected"
    fail=1
  fi
}

check "TLS + healthz" 200 "$BASE/healthz"
check "robots.txt" 200 "$BASE/robots.txt"
check "favicon.ico" 200 "$BASE/favicon.ico"
check "bot gets decoy (no redirect)" 200 -A "curl/8.5.0" "$BASE/c/default"
check "Safe Links gets decoy (no redirect)" 200 -A "Mozilla/5.0 Microsoft Office Existence Discovery" "$BASE/c/default"
if [ -n "$ADMIN_PATH" ]; then
  check "console without creds is 401" 401 "$BASE/${ADMIN_PATH#/}"
else
  echo "SKIP console check (pass the admin path from data/admin_path.txt)"
fi
check "unknown slug is 404" 404 "$BASE/c/does-not-exist"

verdict="$(curl -sI -A "curl/8.5.0" "$BASE/c/default" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-fastlink-verdict"{print $2}')"
if [ "$verdict" = "bot" ]; then
  printf 'PASS decoy verdict header\n'
else
  printf 'FAIL decoy verdict header (got %s)\n' "${verdict:-none}"
  fail=1
fi

if curl -sI -A "curl/8.5.0" "$BASE/c/default" | tr -d '\r' | grep -qi '^location:'; then
  printf 'FAIL decoy emitted a Location header\n'
  fail=1
else
  printf 'PASS decoy has no Location header\n'
fi

[ "$fail" -eq 0 ] && echo "all checks passed" || { echo "checks failed" >&2; exit 1; }
