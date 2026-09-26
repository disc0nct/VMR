#!/usr/bin/env bash
#
# VMR — On-Prem Production automatic setup (Linux Mint 22.x / Ubuntu 24.04 / Debian 12)
#
# What this does (no WSL, no manual steps):
#   1. Installs base tooling (curl, git, gnupg, ca-certificates, jq, openssl, ufw, fail2ban)
#   2. Installs Docker Engine + docker-compose-plugin (official get.docker.com)
#   3. Uses the repo this script lives in (or clone REPO_URL if set)
#   4. Writes production env files (randomized JWT/ENROLL/vault/webhook secrets, Postgres/MinIO wiring)
#   5. Derives ONE deployment contract — public API origin, console origin and the
#      frontend's baked API base — from the host the operator's browsers use, and
#      provisions a TLS certificate whose SANs cover exactly that host
#   6. Creates .dockerignore so builds are clean
#   7. Builds & starts Postgres, Redis, NATS, MinIO, backend, frontend and the
#      console TLS terminator via docker compose
#   8. Runs Prisma migrate + seed (real users + 4 CVEs; no fake hosts)
#   9. Creates the MinIO evidence bucket
#  10. Verifies /health on the API and the console over HTTPS, validating the
#      certificate against the CA it just provisioned (no -k)
#  11. Prints URLs + default logins
#
# Usage:
#   sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh   # full auto (PRODUCTION)
#   sudo bash setup-onprem.sh --demo          # also seed 3 demo hosts (for a quick look)
#   sudo bash setup-onprem.sh --no-docker     # assume docker already installed
#   sudo bash setup-onprem.sh --firewall      # also configure UFW (allows 22,3000,3001,443)
#   sudo bash setup-onprem.sh --dev           # DEVELOPMENT install on loopback (plain HTTP,
#                                              NOT a production security boundary)
#
# Required env (production):
#   VMR_PUBLIC_HOST=vmr.example.com   # the host users' browsers type (server IP or FQDN).
#                                      It becomes the certificate's subjectAltName and the
#                                      host of BOTH the API and the console origin.
# Optional env:
#   REPO_URL=https://github.com/you/vmr.git   # only used if not run from inside the repo
#   COMPOSE_PROJECT_NAME=vmr                  # network name (default: vmr)
#   VMR_PUBLIC_URL=https://vmr.example.com:3001   # full API origin instead of a host
#   VMR_CONSOLE_URL=https://vmr.example.com        # full console origin (default https://<host>)
#   VMR_CONSOLE_PORT=443                         # host port the console TLS terminator binds
#   VMR_TLS_CN=vmr.example.com              # CN for the self-signed cert (default: VMR_PUBLIC_HOST)
#   VMR_DEPLOY_MODE=development              # same as --dev
#   VMR_TLS=0                                 # REFUSED in production: a production install is
#                                              never plain HTTP. Use --dev for a loopback install.
#
set -euo pipefail

# ---------- colours ----------
c_reset='\033[0m'; c_red='\033[0;31m'; c_green='\033[0;32m'; c_yellow='\033[0;33m'; c_cyan='\033[0;36m'
info()  { printf "${c_cyan}[*]${c_reset} %s\n" "$*"; }
ok()    { printf "${c_green}[+]${c_reset} %s\n" "$*"; }
warn()  { printf "${c_yellow}[!]${c_reset} %s\n" "$*"; }
err()   { printf "${c_red}[x]${c_reset} %s\n" "$*"; exit 1; }

# ---------- help (before re-exec so it never asks for sudo) ----------
for _a in "$@"; do
  case "$_a" in
    -h|--help) grep -E '^#' "$0" | grep -v '^#!' | sed 's/^#\s*//'; exit 0 ;;
  esac
done

# ---------- re-exec as root ----------
if [ "$(id -u)" -ne 0 ]; then
  info "Re-executing as root (sudo)…"
  exec sudo bash "$0" "$@"
fi

# ---------- flags ----------
# P1 Task 33: the deployment mode is EXPLICIT. Default = production (this is the
# on-prem production installer); --dev (or VMR_DEPLOY_MODE=development) is the
# only way to get a plain-HTTP loopback install, and it says out loud that it is
# not a security boundary.
DEMO=0; NO_DOCKER=0; FIREWALL=0; DEV=0
for a in "$@"; do
  case "$a" in
    --demo)      DEMO=1 ;;
    --no-docker) NO_DOCKER=1 ;;
    --firewall)  FIREWALL=1 ;;
    --dev)       DEV=1 ;;
    --tls)       warn "--tls is the default for a production install; nothing to do." ;;
    --no-tls)    DEV=1; warn "--no-tls selects the loopback development install (--dev)." ;;
    -h|--help)   grep -E '^#' "$0" | sed 's/^#\s*//'; exit 0 ;;
    *) err "Unknown flag: $a" ;;
  esac
done

if [ "$DEV" -eq 1 ] || [ "${VMR_DEPLOY_MODE:-production}" = "development" ]; then
  DEPLOY_MODE=development
else
  DEPLOY_MODE=production
fi
# A production install is never plain HTTP. Refuse the opt-out instead of
# silently producing an http deployment that claims production.
if [ "$DEPLOY_MODE" = "production" ] && [ "${VMR_TLS:-1}" = "0" ]; then
  err "VMR_TLS=0 is refused in a production install: plain HTTP exposes JWTs, enroll tokens and device identity on the wire. Use --dev for a loopback http development install, or drop VMR_TLS to provision TLS."
fi

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-vmr}"

# ---------- locate repo ----------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/docker-compose.yml" ] && grep -q "postgres:16-alpine" "$SCRIPT_DIR/docker-compose.yml"; then
  VMR_DIR="$SCRIPT_DIR"
  info "Using VMR repo at: $VMR_DIR"
else
  if [ -z "${REPO_URL:-}" ]; then
    warn "This script is not inside the VMR repo and REPO_URL is not set."
    err "Place this script in the VMR repo root, or set REPO_URL before running."
  fi
  VMR_DIR="/opt/vmr"
  info "Cloning $REPO_URL -> $VMR_DIR"
  apt-get update -y && apt-get install -y git
  rm -rf "$VMR_DIR" && git clone "$REPO_URL" "$VMR_DIR"
fi
cd "$VMR_DIR"

# ---------- 1. base tooling ----------
info "Installing base OS packages…"
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg lsb-release git jq openssl ufw fail2ban \
  apt-transport-https software-properties-common
ok "Base packages installed"

# ---------- 2. docker ----------
if [ "$NO_DOCKER" -eq 0 ]; then
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    info "Docker already present, skipping install."
  else
    info "Installing Docker Engine (official)…"
    curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
    sh /tmp/get-docker.sh
    apt-get install -y docker-compose-plugin docker-buildx-plugin
    systemctl enable --now docker
    ok "Docker installed"
  fi
else
  info "Skipping Docker install (--no-docker)."
fi

# docker compose command resolution
if docker compose version >/dev/null 2>&1; then DC="docker compose";
elif command -v docker-compose >/dev/null 2>&1; then DC="docker-compose";
else err "docker compose not found. Install docker-compose-plugin."; fi
ok "Using: $DC"

# add the (non-root) caller to docker group for convenience after logout
if [ -n "${SUDO_USER:-}" ]; then
  usermod -aG docker "$SUDO_USER" 2>/dev/null || true
  warn "Added $SUDO_USER to the 'docker' group — log out/in (or 'newgrp docker') to use docker without sudo."
fi

# ---------- 2b. THE DEPLOYMENT CONTRACT (one public origin, one scheme) ----------
# P1 Task 33. Everything public in this install is derived HERE, once, and every
# env file, the certificate, the health checks and the summary read these values.
# There is no second place that decides a scheme or a host.
if [ "$DEPLOY_MODE" = "development" ]; then
  VMR_PUBLIC_SCHEME="http"
  VMR_PUBLIC_HOST="${VMR_PUBLIC_HOST:-localhost}"
  VMR_CONSOLE_PORT_ORIGIN="http://localhost:3000"
else
  VMR_PUBLIC_SCHEME="https"
  VMR_PUBLIC_HOST="${VMR_PUBLIC_HOST:-}"
  VMR_CONSOLE_PORT_ORIGIN="https://${VMR_PUBLIC_HOST:-<host>}"
fi

# The host the operator's browsers type. Required in production: it is the
# certificate's subjectAltName and the host of both public origins, so guessing
# it (the old default was `localhost`) produced a deployment whose certificate
# did not cover the address anyone actually used.
if [ "$DEPLOY_MODE" = "production" ]; then
  if [ -n "${VMR_PUBLIC_URL:-}" ]; then
    case "$VMR_PUBLIC_URL" in
      https://*) : ;;
      *) err "VMR_PUBLIC_URL must be an https origin in production (got '$VMR_PUBLIC_URL'). Plain http is never a production install." ;;
    esac
    VMR_PUBLIC_HOST="${VMR_PUBLIC_URL#https://}"; VMR_PUBLIC_HOST="${VMR_PUBLIC_HOST%%/*}"; VMR_PUBLIC_HOST="${VMR_PUBLIC_HOST%%:*}"
  fi
  if [ -z "$VMR_PUBLIC_HOST" ]; then
    err "VMR_PUBLIC_HOST is required: set the host your users' browsers type (server IP or FQDN), e.g. VMR_PUBLIC_HOST=vmr.example.com, or set VMR_PUBLIC_URL to the full https origin. It becomes the certificate subjectAltName and the host of both public URLs."
  fi
  # A pasted origin/port/path in VMR_PUBLIC_HOST would silently produce a broken
  # URL; catch it here rather than in a browser.
  case "$VMR_PUBLIC_HOST" in
    *://*|*/*|*" "*) err "VMR_PUBLIC_HOST must be a bare host or IP (no scheme, port or path), got '$VMR_PUBLIC_HOST'." ;;
  esac
fi

# ONE public API origin. SERVER_URL is the legacy alias and receives the SAME
# value; the console origin and the console's baked API base derive from it.
if [ -n "${VMR_PUBLIC_URL:-}" ]; then
  VMR_PUBLIC_URL="${VMR_PUBLIC_URL%/}"
else
  VMR_PUBLIC_URL="${VMR_PUBLIC_SCHEME}://${VMR_PUBLIC_HOST}:3001"
fi
VMR_CONSOLE_URL="${VMR_CONSOLE_URL:-${VMR_CONSOLE_PORT_ORIGIN}}"
VMR_CONSOLE_URL="${VMR_CONSOLE_URL%/}"
VMR_PUBLIC_API_URL="${VMR_PUBLIC_API_URL:-${VMR_PUBLIC_URL}/api/v1}"
VMR_CONSOLE_PORT="${VMR_CONSOLE_PORT:-443}"
if [ "$DEPLOY_MODE" = "development" ]; then
  ok "DEVELOPMENT MODE - NOT A PRODUCTION SECURITY BOUNDARY (plain HTTP on loopback, dev secrets). Never point browsers or a real fleet at this deployment."
else
  ok "Deployment contract: API ${VMR_PUBLIC_URL} | console ${VMR_CONSOLE_URL} | console API base ${VMR_PUBLIC_API_URL}"
fi

# ---------- 2c. TLS (mandatory in production, with the operator host in the SANs) ----------
# A production install always provisions TLS. The SANs cover the operator host —
# that is the whole point: a certificate for `vmr.local` does not validate for
# `vmr.corp.example`, and every browser and agent then refuses the deployment.
TLS_ENABLED=0
if [ "$DEPLOY_MODE" = "production" ]; then
  TLS_ENABLED=1
fi
TLS_PROVISIONED=0
if [ "$TLS_ENABLED" -eq 1 ]; then
  info "Provisioning self-signed TLS for ${VMR_PUBLIC_HOST} (SANs cover the host your users type)…"
  TLS_DIR="$VMR_DIR/tls"
  TLS_CRT="$TLS_DIR/vmr.crt"
  TLS_KEY="$TLS_DIR/vmr.key"
  VMR_TLS_CN="${VMR_TLS_CN:-$VMR_PUBLIC_HOST}"
  # subjectAltName: the operator host (IP: when it is an address), the CN, and
  # loopback so a health check from the box itself still validates. Entries are
  # deduplicated so an operator who set VMR_PUBLIC_HOST=localhost does not get a
  # duplicate SAN.
  if printf '%s' "$VMR_PUBLIC_HOST" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
    HOST_SAN="IP:${VMR_PUBLIC_HOST}"
  else
    HOST_SAN="DNS:${VMR_PUBLIC_HOST}"
  fi
  if printf '%s' "$VMR_TLS_CN" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
    CN_SAN="IP:${VMR_TLS_CN}"
  else
    CN_SAN="DNS:${VMR_TLS_CN}"
  fi
  SAN="DNS:localhost,IP:127.0.0.1"
  for entry in "$HOST_SAN" "$CN_SAN"; do
    case ",$SAN," in
      *",$entry,"*) : ;;
      *) SAN="${SAN},${entry}" ;;
    esac
  done
  mkdir -p "$TLS_DIR"
  issue_cert() {
    openssl req -x509 -newkey rsa:2048 -days 825 -nodes \
      -keyout "$TLS_KEY" -out "$TLS_CRT" \
      -subj "/CN=${VMR_TLS_CN}" \
      -addext "subjectAltName=${SAN}"
    chmod 600 "$TLS_KEY"
  }
  if [ -f "$TLS_CRT" ] && [ -f "$TLS_KEY" ]; then
    if openssl x509 -checkend 0 -noout -in "$TLS_CRT" >/dev/null 2>&1; then
      info "Reusing existing valid TLS certificate ($TLS_CRT)."
      TLS_PROVISIONED=1
    else
      warn "Existing TLS certificate is expired or invalid, regenerating (old files backed up)."
      TS="$(date +%s)"
      if [ -f "$TLS_KEY" ]; then cp -p "$TLS_KEY" "$TLS_DIR/vmr.key.bak.${TS}"; fi
      if [ -f "$TLS_CRT" ]; then cp -p "$TLS_CRT" "$TLS_DIR/vmr.crt.bak.${TS}"; fi
      issue_cert
      ok "TLS certificate regenerated ($TLS_CRT, CN=${VMR_TLS_CN}, SAN=${SAN})"
      TLS_PROVISIONED=1
    fi
  else
    if [ -f "$TLS_KEY" ] || [ -f "$TLS_CRT" ]; then
      TS="$(date +%s)"
      if [ -f "$TLS_KEY" ]; then cp -p "$TLS_KEY" "$TLS_DIR/vmr.key.bak.${TS}"; fi
      if [ -f "$TLS_CRT" ]; then cp -p "$TLS_CRT" "$TLS_DIR/vmr.crt.bak.${TS}"; fi
      warn "Partial TLS files found, backed up to $TLS_DIR/*.bak.${TS}, generating fresh pair."
    fi
    issue_cert
    ok "Self-signed TLS certificate written ($TLS_CRT, CN=${VMR_TLS_CN}, SAN=${SAN})"
    TLS_PROVISIONED=1
  fi
  # Fail here, not in a browser: a certificate that does not cover the public
  # host is exactly what the backend preflight refuses at boot.
  if ! openssl x509 -in "$TLS_CRT" -noout -ext subjectAltName 2>/dev/null | grep -q "$VMR_PUBLIC_HOST"; then
    err "The generated certificate does not cover ${VMR_PUBLIC_HOST} (SANs: ${SAN}). Refusing to continue."
  fi
else
  TLS_DIR=""; TLS_CRT=""; TLS_KEY=""
  info "TLS not enabled: this is the DEVELOPMENT install (plain HTTP on loopback). Use --dev, or drop it for a production install with TLS."
fi

# ---------- 3. env files (every public value comes from the contract above) ----------
info "Writing ${DEPLOY_MODE} env files…"

# Randomized secrets/passwords (32-byte hex) so the stack is not using dev defaults.
# These are written to a TOP-LEVEL .env which docker compose auto-loads and interpolates
# into the service environment (compose `environment:` overrides any backend/.env value).
# VAULT_MASTER_KEY and WEBHOOK_SECRET are generated too: the production preflight
# refuses a deployment whose at-rest vault key is derived from JWT_SECRET, and
# refuses webhook signing with a shipped default.
JWT_SECRET="$(openssl rand -hex 32)"
ENROLL_TOKEN_SECRET="$(openssl rand -hex 32)"
VAULT_MASTER_KEY="$(openssl rand -hex 32)"
WEBHOOK_SECRET="$(openssl rand -hex 32)"
POSTGRES_PASSWORD="$(openssl rand -hex 16)"
MINIO_ROOT_USER="vmr"
MINIO_ROOT_PASSWORD="$(openssl rand -hex 16)"

# Top-level .env — consumed by docker-compose.yml via ${VAR} interpolation
cat > .env <<EOF
# Generated by setup-onprem.sh — keep this file secret (contains all credentials)
# The deployment contract: one mode, one public API origin, one console origin.
VMR_DEPLOY_MODE=${DEPLOY_MODE}
VMR_PUBLIC_HOST=${VMR_PUBLIC_HOST}
VMR_PUBLIC_URL=${VMR_PUBLIC_URL}
VMR_CONSOLE_URL=${VMR_CONSOLE_URL}
VMR_PUBLIC_API_URL=${VMR_PUBLIC_API_URL}
VMR_CONSOLE_PORT=${VMR_CONSOLE_PORT}
JWT_SECRET=${JWT_SECRET}
ENROLL_TOKEN_SECRET=${ENROLL_TOKEN_SECRET}
VAULT_MASTER_KEY=${VAULT_MASTER_KEY}
WEBHOOK_SECRET=${WEBHOOK_SECRET}
POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
MINIO_ROOT_USER=${MINIO_ROOT_USER}
MINIO_ROOT_PASSWORD=${MINIO_ROOT_PASSWORD}
EOF
chmod 600 .env
ok "Top-level .env written (compose will use these randomized secrets)"

# backend/.env — mirror for reference / non-docker dev (compose env wins at runtime)
cat > backend/.env <<EOF
PORT=3001
DATABASE_URL=postgres://vmr:${POSTGRES_PASSWORD}@postgres:5432/vmr
REDIS_URL=redis://redis:6379
NATS_URL=nats://nats:4222
S3_ENDPOINT=http://minio:9000
S3_ACCESS_KEY=${MINIO_ROOT_USER}
S3_SECRET_KEY=${MINIO_ROOT_PASSWORD}
S3_BUCKET=vmr-evidence
JWT_SECRET=${JWT_SECRET}
ENROLL_TOKEN_SECRET=${ENROLL_TOKEN_SECRET}
VAULT_MASTER_KEY=${VAULT_MASTER_KEY}
WEBHOOK_SECRET=${WEBHOOK_SECRET}
VMR_PUBLIC_URL=${VMR_PUBLIC_URL}
SERVER_URL=${VMR_PUBLIC_URL}
VMR_CONSOLE_URL=${VMR_CONSOLE_URL}
CORS_ORIGIN=${VMR_CONSOLE_URL}
VMR_PUBLIC_API_URL=${VMR_PUBLIC_API_URL}
LOG_LEVEL=info
NODE_ENV=${DEPLOY_MODE}
EOF
ok "backend/.env written (mirrors the same contract + compose secrets)"

# frontend/.env — NEXT_PUBLIC_* are baked at build time, so this MUST exist before build.
# It is the SAME api base the backend pinned; a console built against a different
# origin (or a plain-http one next to an https API) is a console that cannot log in.
cat > frontend/.env <<EOF
NEXT_PUBLIC_API_URL=${VMR_PUBLIC_API_URL}
EOF
ok "frontend/.env written (API URL = ${VMR_PUBLIC_API_URL})"

# TLS wiring (opt-in only): expose container paths for the backend.
# Never clobber operator-provided values already exported in the environment.
if [ "$TLS_ENABLED" -eq 1 ] && [ "$TLS_PROVISIONED" -eq 1 ]; then
  TLS_CERT_VALUE="${TLS_CERT_PATH:-/tls/vmr.crt}"
  TLS_KEY_VALUE="${TLS_KEY_PATH:-/tls/vmr.key}"
  if ! grep -q "^TLS_CERT_PATH=" .env 2>/dev/null; then
    printf "TLS_CERT_PATH=%s\nTLS_KEY_PATH=%s\n" "$TLS_CERT_VALUE" "$TLS_KEY_VALUE" >> .env
    chmod 600 .env
  fi
  if ! grep -q "^TLS_CERT_PATH=" backend/.env 2>/dev/null; then
    printf "TLS_CERT_PATH=%s\nTLS_KEY_PATH=%s\n" "$TLS_CERT_VALUE" "$TLS_KEY_VALUE" >> backend/.env
  fi
  ok "TLS wired (TLS_CERT_PATH=${TLS_CERT_VALUE} TLS_KEY_PATH=${TLS_KEY_VALUE})"
fi

# ---------- 4. .dockerignore (clean builds) ----------
cat > backend/.dockerignore <<'EOF'
node_modules
dist
.git
*.db
.env
npm-debug.log
EOF
cat > frontend/.dockerignore <<'EOF'
node_modules
.next
.git
npm-debug.log
# keep .env (needed for NEXT_PUBLIC_API_URL at build)
EOF
ok ".dockerignore files written"

# ---------- 5. build & start ----------
info "Building & starting stack (this can take a few minutes on first run)…"
# Profile "full" enables Redis/NATS/MinIO (evidence store, shared cache).
# Backend degrades gracefully when they are absent, but the on-prem install
# provisions them, so start with the full profile. NOTE: NATS is
# reserved/unwired (no backend client; realtime is Redis pub/sub +
# file-journal) — it ships for future use, nothing depends on it.
# Profile "tls" is the console TLS terminator: a production deployment must
# publish the console over https, and the console container speaks plain HTTP.
if [ "$DEPLOY_MODE" = "production" ]; then
  $DC --profile full --profile tls up -d --build
else
  $DC --profile full up -d --build
fi
ok "Stack started"

# ---------- 5b. ansible collections (patch playbooks) ----------
info "Installing Ansible collections (for patch playbooks)…"
if command -v ansible-galaxy >/dev/null 2>&1; then
  ansible-galaxy collection install -r ansible/collections/requirements.yml
  ok "Ansible collections installed"
else
  info "ansible-galaxy not found — skipping Ansible collections (install ansible to use patch playbooks)."
fi

# ---------- 6. wait for postgres ----------
info "Waiting for Postgres to become ready…"
for i in $(seq 1 60); do
  if $DC exec -T postgres pg_isready -U vmr -h localhost >/dev/null 2>&1; then
    ok "Postgres is ready"; break
  fi
  if [ "$i" -eq 60 ]; then err "Postgres did not become ready in time."; fi
  sleep 2
done

# ---------- 7. prisma migrate + generate + seed ----------
info "Running Prisma migrate (deploy)…"
$DC exec -T backend npx prisma generate
$DC exec -T backend npx prisma migrate deploy
ok "Database migrated"

info "Seeding users + CVE reference data (no fake hosts)…"
if [ "$DEMO" -eq 1 ]; then
  $DC exec -T -e DEMO_SEED=1 backend npx tsx src/seed.ts
  ok "Seeded WITH demo hosts (DEMO_SEED=1)"
else
  $DC exec -T backend npx tsx src/seed.ts
  ok "Seeded real users + CVEs only (add hosts via the wizard / agent install)"
fi

# ---------- 8. minio evidence bucket ----------
info "Ensuring MinIO bucket 'vmr-evidence' exists…"
# The minio server image does NOT ship 'mc'; use the separate minio/mc image on the
# same network as the minio container (joins its network namespace via --network container:).
MINIO_ID="$($DC ps -q minio 2>/dev/null || true)"
if [ -n "$MINIO_ID" ]; then
  docker run --rm --network "container:${MINIO_ID}" minio/mc sh -c \
    "mc alias set local http://localhost:9000 ${MINIO_ROOT_USER} ${MINIO_ROOT_PASSWORD} >/dev/null 2>&1; mc mb -p local/vmr-evidence >/dev/null 2>&1; echo bucket-ready" \
    && ok "MinIO bucket 'vmr-evidence' ready" \
    || warn "MinIO bucket creation failed — evidence upload will be best-effort (preload minio/mc for air-gapped)."
else
  warn "MinIO container not found — skipping bucket creation."
fi

# ---------- 9. health checks (certificate-validating, against the public origin) ----------
# P1 Task 33: the health checks used to probe https://localhost:3001 with -k, which
# validates nothing — it could not catch a certificate that does not cover the host
# the operators use, the exact failure a self-signed install produces. They now
# probe the PUBLIC origin, pinned to loopback (--resolve) and verified against the
# CA just provisioned (--cacert). No -k.
wait_url() {
  local url="$1" name="$2"; shift 2
  for i in $(seq 1 60); do
    if curl -fsS "$@" "$url" >/dev/null 2>&1; then ok "$name is up ($url)"; return 0; fi
    sleep 2
  done
  warn "$name did not respond at $url — check: $DC logs $(echo "$name" | tr 'A-Z' 'a-z')"
  return 1
}
# Pin the public host:port to loopback so the check exercises THIS server's
# certificate even when the LAN DNS name does not resolve yet. An IP host needs
# no pinning.
if [ "$TLS_ENABLED" -eq 1 ] && [ "$TLS_PROVISIONED" -eq 1 ]; then
  API_URL="${VMR_PUBLIC_URL}/health"
  CONSOLE_URL="${VMR_CONSOLE_URL}/"
  API_HOSTPORT="${VMR_PUBLIC_URL#*://}"; API_HOSTPORT="${API_HOSTPORT%%/*}"
  API_HOST="${API_HOSTPORT%%:*}"
  if [ "$API_HOST" = "$API_HOSTPORT" ]; then API_HOSTPORT="${API_HOST}:3001"; fi
  PINNED=""
  if ! printf '%s' "$API_HOST" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
    PINNED="--resolve=${API_HOSTPORT}:127.0.0.1"
  fi
  info "Waiting for the API over HTTPS (certificate validated against ./tls/vmr.crt)…"
  wait_url "$API_URL" "Backend" --cacert "$TLS_CRT" $PINNED
  wait_url "$CONSOLE_URL" "Console" --cacert "$TLS_CRT"
else
  wait_url "${VMR_PUBLIC_URL}/health" "Backend"
  wait_url "${VMR_CONSOLE_URL}/"        "Console"
fi

# ---------- 10. optional firewall ----------
if [ "$FIREWALL" -eq 1 ]; then
  if [ "$DEPLOY_MODE" = "production" ]; then
    info "Configuring UFW (allow 22,3001,${VMR_CONSOLE_PORT})…"
    # Allow rules BEFORE enabling so we never lock ourselves out of SSH.
    ufw allow 22/tcp
    ufw allow 3001/tcp
    ufw allow "${VMR_CONSOLE_PORT}"/tcp
    ufw --force enable
    ok "UFW configured (22,3001,${VMR_CONSOLE_PORT} open)"
  else
    info "Configuring UFW (allow 22,3000,3001)…"
    # Allow rules BEFORE enabling so we never lock ourselves out of SSH.
    ufw allow 22/tcp
    ufw allow 3000/tcp
    ufw allow 3001/tcp
    ufw --force enable
    ok "UFW configured (22,3000,3001 open)"
  fi
fi

# ---------- 11. summary ----------
# Every URL printed here comes from the one contract derived in section 2b.
cat <<EOF

${c_green}================ VMR ON-PREM READY ================${c_reset}
Mode    : ${DEPLOY_MODE}$([ "$DEPLOY_MODE" = "development" ] && echo "  — NOT A PRODUCTION SECURITY BOUNDARY (plain HTTP on loopback)")
Console : ${VMR_CONSOLE_URL}
API     : ${VMR_PUBLIC_API_URL}
Health  : ${VMR_PUBLIC_URL}/health
TLS     : $([ "$TLS_PROVISIONED" -eq 1 ] && echo "enabled (self-signed ./tls/vmr.crt, SAN covers ${VMR_PUBLIC_HOST}; the backend serves HTTPS on :3001 and the console is published on :${VMR_CONSOLE_PORT} by the compose 'tls' profile)" || echo "disabled (plain HTTP — development only)")

$([ "$TLS_PROVISIONED" -eq 1 ] && echo "Browsers and agents only trust this certificate once ${TLS_CRT} is in their trust store. On the server itself:" && echo "  curl --cacert ${TLS_CRT} ${VMR_PUBLIC_URL}/health" && echo "Bring your own CA-signed certificate instead by dropping it at ./tls/vmr.crt + ./tls/vmr.key (with the host in its SANs) and re-running." || echo "No certificate: this deployment serves plain HTTP. Do NOT expose it to a real network.")

Default logins (change after first login):
  admin@vmr.local      / Admin123!
  analyst@vmr.local    / Analyst123!
  operator@vmr.local   / Operator123!
  auditor@vmr.local    / Auditor123!
  viewer@vmr.local     / Viewer123!

Secrets/credentials are stored in: $VMR_DIR/.env  (chmod 600 — keep it safe, back it up)
  JWT_SECRET, ENROLL_TOKEN_SECRET, VAULT_MASTER_KEY, WEBHOOK_SECRET, POSTGRES_PASSWORD, MINIO_ROOT_PASSWORD

Add your first host (real, no fake data):
  • Open ${VMR_CONSOLE_URL} -> Add Hosts wizard
  • Or:  curl -X POST ${VMR_PUBLIC_API_URL}/auth/enroll-token -H 'Content-Type: application/json' -d '{"tenantId":"t_default"}'
  • Linux agent:  curl -s ${VMR_PUBLIC_URL}/api/v1/agent/install.sh?token=<TOKEN> | sudo bash
  • Win   agent:  iwr ${VMR_PUBLIC_URL}/api/v1/agent/install.ps1?token=<TOKEN> | iex

Useful commands (run from $VMR_DIR):
  $DC ps            # status
  $DC logs -f backend
  $DC down          # stop (keeps volumes)
  $DC down -v       # stop AND delete data

$([ "$DEMO" -eq 1 ] && echo "NOTE: you seeded demo hosts (WKS-012 / SRV-DB01 / ubuntu-web01). Remove them for a clean real deployment." || echo "Clean deploy: 0 hosts / 0 findings until you enroll an agent.")
${c_green}==================================================${c_reset}
EOF
