#!/usr/bin/env bash
#
# VMR — On-Prem Production automatic setup (Linux Mint 22.x / Ubuntu 24.04 / Debian 12)
#
# What this does (no WSL, no manual steps):
#   1. Installs base tooling (curl, git, gnupg, ca-certificates, jq, openssl, ufw, fail2ban)
#   2. Installs Docker Engine + docker-compose-plugin (official get.docker.com)
#   3. Uses the repo this script lives in (or clone REPO_URL if set)
#   4. Writes production env files (randomized JWT/ENROLL secrets, Postgres/MinIO wiring)
#   5. Creates .dockerignore so builds are clean
#   6. Builds & starts Postgres, Redis, NATS, MinIO, backend, frontend via docker compose
#   7. Runs Prisma migrate + seed (real users + 4 CVEs; no fake hosts)
#   8. Creates the MinIO evidence bucket
#   9. Verifies /health on backend (3001) and frontend (3000)
#  10. Prints URLs + default logins
#
# Usage:
#   sudo bash setup-onprem.sh                 # full auto
#   sudo bash setup-onprem.sh --demo          # also seed 3 demo hosts (for a quick look)
#   sudo bash setup-onprem.sh --no-docker     # assume docker already installed
#   sudo bash setup-onprem.sh --firewall      # also configure UFW (allows 22,3000,3001)
#
# Optional env (set before running):
#   REPO_URL=https://github.com/you/vmr.git   # only used if not run from inside the repo
#   COMPOSE_PROJECT_NAME=vmr                  # network name (default: vmr)
#   VMR_PUBLIC_HOST=localhost                 # host users' browsers use (set to server IP/FQDN for LAN)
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
DEMO=0; NO_DOCKER=0; FIREWALL=0
for a in "$@"; do
  case "$a" in
    --demo)      DEMO=1 ;;
    --no-docker) NO_DOCKER=1 ;;
    --firewall)  FIREWALL=1 ;;
    -h|--help)   grep -E '^#' "$0" | sed 's/^#\s*//'; exit 0 ;;
    *) err "Unknown flag: $a" ;;
  esac
done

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

# ---------- 3. production env files ----------
info "Writing production env files…"

# Public host: the address users' BROWSERS use to reach the console/API.
# Defaults to localhost (single-machine). For a real server set: VMR_PUBLIC_HOST=192.168.1.10
VMR_PUBLIC_HOST="${VMR_PUBLIC_HOST:-localhost}"

# Randomized secrets/passwords (32-byte hex) so the stack is not using dev defaults.
# These are written to a TOP-LEVEL .env which docker compose auto-loads and interpolates
# into the service environment (compose `environment:` overrides any backend/.env value).
JWT_SECRET="$(openssl rand -hex 32)"
ENROLL_TOKEN_SECRET="$(openssl rand -hex 32)"
POSTGRES_PASSWORD="$(openssl rand -hex 16)"
MINIO_ROOT_USER="vmr"
MINIO_ROOT_PASSWORD="$(openssl rand -hex 16)"

# Top-level .env — consumed by docker-compose.yml via ${VAR} interpolation
cat > .env <<EOF
# Generated by setup-onprem.sh — keep this file secret (contains all credentials)
VMR_PUBLIC_HOST=${VMR_PUBLIC_HOST}
JWT_SECRET=${JWT_SECRET}
ENROLL_TOKEN_SECRET=${ENROLL_TOKEN_SECRET}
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
SERVER_URL=http://${VMR_PUBLIC_HOST}:3001
CORS_ORIGIN=http://${VMR_PUBLIC_HOST}:3000
LOG_LEVEL=info
NODE_ENV=production
EOF
ok "backend/.env written (mirrors compose secrets)"

# frontend/.env — NEXT_PUBLIC_* are baked at build time, so this MUST exist before build.
# Uses the public host so the console works from other machines, not just localhost.
cat > frontend/.env <<EOF
NEXT_PUBLIC_API_URL=http://${VMR_PUBLIC_HOST}:3001/api/v1
EOF
ok "frontend/.env written (API URL = http://${VMR_PUBLIC_HOST}:3001/api/v1)"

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
$DC up -d --build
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

# ---------- 9. health checks ----------
wait_url() {
  local url="$1" name="$2"
  for i in $(seq 1 60); do
    if curl -fsS "$url" >/dev/null 2>&1; then ok "$name is up ($url)"; return 0; fi
    sleep 2
  done
  warn "$name did not respond at $url — check: $DC logs $(echo "$name" | tr 'A-Z' 'a-z')"
  return 1
}
wait_url http://localhost:3001/health "Backend"
wait_url http://localhost:3000/        "Frontend"

# ---------- 10. optional firewall ----------
if [ "$FIREWALL" -eq 1 ]; then
  info "Configuring UFW (allow 22,3000,3001)…"
  # Allow rules BEFORE enabling so we never lock ourselves out of SSH.
  ufw allow 22/tcp
  ufw allow 3000/tcp
  ufw allow 3001/tcp
  ufw --force enable
  ok "UFW configured (22,3000,3001 open)"
fi

# ---------- 11. summary ----------
cat <<EOF

${c_green}================ VMR ON-PREM READY ================${c_reset}
Console : http://${VMR_PUBLIC_HOST}:3000
API     : http://${VMR_PUBLIC_HOST}:3001/api/v1
Health  : http://${VMR_PUBLIC_HOST}:3001/health

Default logins (change after first login):
  admin@vmr.local      / Admin123!
  analyst@vmr.local    / Analyst123!
  operator@vmr.local   / Operator123!
  auditor@vmr.local    / Auditor123!
  viewer@vmr.local     / Viewer123!

Secrets/credentials are stored in: $VMR_DIR/.env  (chmod 600 — keep it safe, back it up)
  JWT_SECRET, ENROLL_TOKEN_SECRET, POSTGRES_PASSWORD, MINIO_ROOT_PASSWORD

Add your first host (real, no fake data):
  • Open http://${VMR_PUBLIC_HOST}:3000 -> Add Hosts wizard
  • Or:  curl -X POST http://${VMR_PUBLIC_HOST}:3001/api/v1/auth/enroll-token -H 'Content-Type: application/json' -d '{"tenantId":"t_default"}'
  • Linux agent:  curl -s http://${VMR_PUBLIC_HOST}:3001/api/v1/agent/install.sh?token=<TOKEN> | sudo bash
  • Win   agent:  iwr http://${VMR_PUBLIC_HOST}:3001/api/v1/agent/install.ps1?token=<TOKEN> | iex

Useful commands (run from $VMR_DIR):
  $DC ps            # status
  $DC logs -f backend
  $DC down          # stop (keeps volumes)
  $DC down -v       # stop AND delete data

$([ "$DEMO" -eq 1 ] && echo "NOTE: you seeded demo hosts (WKS-012 / SRV-DB01 / ubuntu-web01). Remove them for a clean real deployment." || echo "Clean deploy: 0 hosts / 0 findings until you enroll an agent.")
${c_green}==================================================${c_reset}
EOF
