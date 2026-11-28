#!/usr/bin/env bash
# Lunex Remote MCP self-hosted installer (Ubuntu/Debian).
set -Eeuo pipefail
umask 077
REPO_URL="https://github.com/maillunex-lang/LunexRemoteMCP.git"
INSTALL_DIR="/opt/lunex-remote"
LOCAL_PORT="18799"
DOMAIN=""
EMAIL=""
MODE="local"
AUTH_MODE="static"
usage() {
  cat <<'HELP'
Lunex Remote MCP: Run as root on Ubuntu/Debian.
  bash scripts/install.sh [--dir /opt/lunex-remote] [--port 18799]
  bash scripts/install.sh --domain mcp.example.com --email admin@example.com --auth oauth
Local mode binds only 127.0.0.1:PORT (no public access).
With --domain, Caddy requires public TCP 80/443 and UDP 443.
DNS must point to the VPS; ports 80/443 must be free.
HELP
}
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) [[ $# -ge 2 ]] || fail "Missing --dir"; INSTALL_DIR="$2"; shift 2 ;;
    --port) [[ $# -ge 2 ]] || fail "Missing --port"; LOCAL_PORT="$2"; shift 2 ;;
    --domain) [[ $# -ge 2 ]] || fail "Missing --domain"; DOMAIN="$2"; shift 2 ;;
    --email) [[ $# -ge 2 ]] || fail "Missing --email"; EMAIL="$2"; shift 2 ;;
    --auth) [[ $# -ge 2 ]] || fail "Missing --auth"; AUTH_MODE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "Unknown parameter: $1" ;;
  esac
done
[[ "$AUTH_MODE" == static || "$AUTH_MODE" == oauth ]] || fail "--auth must be static or oauth"
[[ "$EUID" -eq 0 ]] || fail "Run as root (sudo)."
[[ -f /etc/os-release ]] || fail "Unknown operating system"
. /etc/os-release
[[ "${ID:-}" == ubuntu || "${ID:-}" == debian || " ${ID_LIKE:-} " == *" debian "* ]] || fail "Supports Ubuntu/Debian only"
[[ "$INSTALL_DIR" == /* && "$INSTALL_DIR" != "/" ]] || fail "Installation path must be absolute and not /"
[[ "$LOCAL_PORT" =~ ^[0-9]{2,5}$ ]] || fail "Invalid --port"
(( 10#$LOCAL_PORT >= 1024 && 10#$LOCAL_PORT <= 65535 )) || fail "Port must be 1024..65535"
if [[ -n "$DOMAIN" ]]; then
  [[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$DOMAIN" == *.* && "$DOMAIN" != *..* ]] || fail "Invalid domain"
  [[ "$EMAIL" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || fail "Valid --email is required with --domain"
  MODE=https
elif [[ -n "$EMAIL" ]]; then
  fail "--email requires --domain"
fi
for name in git docker openssl curl python3; do
  if ! command -v "$name" >/dev/null 2>&1; then
    echo "Installing required OS packages..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq git docker.io openssl curl python3 ca-certificates
    break
  fi
done
if ! docker compose version >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  if ! apt-get install -y -qq docker-compose-plugin; then
    apt-get install -y -qq docker-compose-v2 || fail "Docker Compose v2 unavailable"
  fi
fi
systemctl enable --now docker >/dev/null
if [[ "$MODE" == https ]]; then
  if [[ ! -f "$INSTALL_DIR/.env" ]] && command -v ss >/dev/null; then
    if ss -H -ltn '( sport = :80 or sport = :443 )' | grep -q .; then
      fail "Ports 80/443 already in use. Use local mode with your existing reverse proxy."
    fi
  fi
fi
if [[ -d "$INSTALL_DIR/.git" ]]; then
  actual="$(git -C "$INSTALL_DIR" remote get-url origin)"
  [[ "$actual" == "$REPO_URL" ]] || fail "Existing directory is another Git project"
  [[ -z "$(git -C "$INSTALL_DIR" status --porcelain --untracked-files=no)" ]] || fail "Repository has local edits; refusing to overwrite"
  git -C "$INSTALL_DIR" pull --ff-only
elif [[ -e "$INSTALL_DIR" ]]; then
  if [[ -d "$INSTALL_DIR" && -z "$(ls -A "$INSTALL_DIR")" ]]; then
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
  else
    fail "Installation path exists and is not the expected repository"
  fi
else
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"
mkdir -p data/secrets data/state
chmod 0700 data data/secrets data/state
chown 10001:root data/state
if [[ ! -e data/secrets/token ]]; then
  openssl rand -base64 48 | tr -d '\n' > data/secrets/token
  printf '\n' >> data/secrets/token
fi
chown 10001:root data/secrets/token
chmod 0400 data/secrets/token
if [[ ! -e data/secrets/owner-password-hash ]]; then
  printf 'disabled\n' > data/secrets/owner-password-hash
fi
chown 10001:root data/secrets/owner-password-hash
chmod 0400 data/secrets/owner-password-hash
if [[ "$MODE" == https ]]; then
  PUBLIC="https://$DOMAIN"
  REMOTE_HOSTS="$DOMAIN"
  MAIL="$EMAIL"
  DOM="$DOMAIN"
  RESOURCE_URL="$PUBLIC/mcplunex/mcp"
  ISSUER_URL="$PUBLIC/mcplunex"
else
  PUBLIC="http://127.0.0.1:$LOCAL_PORT"
  REMOTE_HOSTS="127.0.0.1:*,localhost:*"
  MAIL="no-reply@example.invalid"
  DOM="localhost"
  RESOURCE_URL="$PUBLIC/mcp"
  ISSUER_URL="$PUBLIC"
fi
if [[ -f .env ]]; then
  previous_public="$(grep "^LUNEX_REMOTE_ISSUER_URL=" .env | cut -d= -f2-)"
  [[ "$ISSUER_URL" == "$previous_public" ]] || fail "Existing endpoint differs; refusing to change the installation"
  prior_auth="$(sed -n 's/^LUNEX_REMOTE_AUTH_MODE=//p' .env | head -1)"
  [[ "${prior_auth:-static}" == "$AUTH_MODE" ]] || fail "Existing auth mode differs; manually migrate credentials"
  echo "Existing .env retained; reconfiguration is manual."
else
  cat > .env <<EOF
COMPOSE_PROJECT_NAME=lunex-remote-$LOCAL_PORT
LUNEX_REMOTE_AUTH_MODE=$AUTH_MODE
LUNEX_REMOTE_LOCAL_PORT=$LOCAL_PORT
LUNEX_REMOTE_RESOURCE_URL=$RESOURCE_URL
LUNEX_REMOTE_ISSUER_URL=$ISSUER_URL
LUNEX_REMOTE_ALLOWED_HOSTS=$REMOTE_HOSTS
LUNEX_REMOTE_DOMAIN=$DOM
LUNEX_REMOTE_EMAIL=$MAIL
EOF
  chmod 0600 .env
fi
docker compose config --quiet
if [[ "$MODE" == https ]]; then
  docker compose --profile https up -d --build
else
  docker compose up -d --build
fi
bash scripts/smoke-test.sh

echo "Lunex Remote installed at $INSTALL_DIR"
echo "Endpoint: $RESOURCE_URL"
echo "Owner consent: $ISSUER_URL/ (OAuth mode only)"
if [[ "$AUTH_MODE" == oauth ]]; then
  echo "Set owner password securely with: sudo python3 $INSTALL_DIR/scripts/set-owner-password.py"
fi
echo "Authentication mode: $AUTH_MODE (owner confirmation is required for OAuth)."
echo "Token stored privately in $INSTALL_DIR/data/secrets/token; do not share it."
echo "Health: docker compose ps"
echo "Update: cd $INSTALL_DIR && bash scripts/update.sh"
