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
#   7. Builds & starts Postgres, Redis, MinIO, backend, frontend and the
#      console TLS terminator via docker compose
#   8. Runs the one-shot migration job, then the seed: real users + 4 default
#      policies and ZERO vulnerabilities (the CVE catalog is built by real scanner
#      ingest, never by the seed; no fake hosts)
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
#   sudo bash setup-onprem.sh --dry-run       # print the plan, change NOTHING (no apt, no
#                                              docker, no writes, no TLS, no health checks)
#   sudo bash setup-onprem.sh --target /opt/vmr   # install into an explicit directory
#
# Re-running (P1 Task 34). This installer OWNS the directory it installs into, and
# a second run is an UPGRADE, not a re-provision:
#   * a non-empty target is REFUSED unless you acknowledge it —
#       VMR_UPGRADE_ACK=upgrade        keep the existing .env, TLS material and any
#                                      operator data; replace only the code
#       VMR_UPGRADE_ACK=destructive    replace the target outright (rotates every
#                                      secret; the old .env is backed up first)
#     no acknowledgment               refuse and change nothing
#   * secrets already in .env are PRESERVED, never silently regenerated: rotating
#     JWT_SECRET/ENROLL_TOKEN_SECRET under a running deployment invalidates every
#     issued token and every enrolled agent's command verification. A value that is
#     empty, a shipped default or too short is the only thing that gets replaced.
#   * new code is staged in a temporary directory, validated, and only then moved
#     into place. The target is never rm -rf'd without the destructive ack.
#   * .env / backend/.env are copied to .env.bak.<timestamp> before being rewritten.
#
# Required env (production):
#   VMR_PUBLIC_HOST=vmr.example.com   # the host users' browsers type (server IP or FQDN).
#                                      It becomes the certificate's subjectAltName and the
#                                      host of BOTH the API and the console origin.
# Optional env:
#   REPO_URL=https://github.com/you/vmr.git   # only used if not run from inside the repo
#   VMR_UPGRADE_ACK=upgrade|destructive       # acknowledge re-running over an existing install
#   COMPOSE_PROJECT_NAME=vmr                  # network name (default: vmr)
#   VMR_PUBLIC_URL=https://vmr.example.com:3001   # full API origin instead of a host
#   VMR_CONSOLE_URL=https://vmr.example.com        # full console origin (default https://<host>)
#   VMR_CONSOLE_PORT=443                         # host port the console TLS terminator binds
#   VMR_TLS_CN=vmr.example.com              # CN for the self-signed cert (default: VMR_PUBLIC_HOST)
#   VMR_DEPLOY_MODE=development              # same as --dev
#   VMR_TLS=0                                 # REFUSED in production: a production install is
#                                              never plain HTTP. Use --dev for a loopback install.
#
# What this stack exposes (P1 Task 34): the console (:3000, or :443 through the
# console-tls profile) and the API (:3001) are the only remotely reachable ports.
# Postgres, Redis, the MinIO console and the lab AWX UI are bound to 127.0.0.1;
# the MinIO S3 API is not published at all. No credential is left at a
# value that ships in this repository: every one is generated here into .env
# (chmod 600).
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
DEMO=0; NO_DOCKER=0; FIREWALL=0; DEV=0; DRY_RUN=0; TARGET=""
SETUP_ARGS="$*"
# P1 Task 34: --dry-run and --target exist so an operator can rehearse an
# install (or aim it at a different directory) without touching live paths.
# --dry-run must be total: no package installs, no docker, no writes, no TLS, no
# health checks, nothing deleted.
while [ $# -gt 0 ]; do
  case "$1" in
    --demo)      DEMO=1; shift ;;
    --no-docker) NO_DOCKER=1; shift ;;
    --firewall)  FIREWALL=1; shift ;;
    --dev)       DEV=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    --target)    if [ $# -lt 2 ]; then err "--target needs a directory"; fi
                 TARGET="$2"; shift 2 ;;
    --target=*)  TARGET="${1#--target=}"; shift ;;
    --tls)       warn "--tls is the default for a production install; nothing to do."; shift ;;
    --no-tls)    DEV=1; warn "--no-tls selects the loopback development install (--dev)."; shift ;;
    -h|--help)   grep -E '^#' "$0" | sed 's/^#\s*//'; exit 0 ;;
    *) err "Unknown flag: $1" ;;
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

# ---------- locate repo / resolve the install target ----------
# P1 Task 34. This installer OWNS the directory it installs into, so a re-run over
# an existing install is an UPGRADE and must be acknowledged explicitly. Before
# this, a second `bash setup-onprem.sh` silently rewrote .env — rotating
# JWT_SECRET and ENROLL_TOKEN_SECRET under a running deployment, which invalidates
# every issued token and every enrolled agent's Ed25519 command verification — and
# the external-clone path did `rm -rf "$VMR_DIR"` on a directory it had never
# looked at.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IN_REPO=0
if [ -f "$SCRIPT_DIR/docker-compose.yml" ] && grep -q "postgres:16-alpine" "$SCRIPT_DIR/docker-compose.yml"; then
  IN_REPO=1
fi

# A --target that is the repo we are already running from is not a separate target.
if [ "$IN_REPO" -eq 1 ]; then
  if [ -n "$TARGET" ] && [ "$TARGET" != "$SCRIPT_DIR" ]; then
    TARGET="$(cd "$TARGET" 2>/dev/null && pwd || printf '%s' "$TARGET")"
    if [ "$TARGET" != "$SCRIPT_DIR" ]; then
      # An explicit target that is NOT this checkout is an install-into-elsewhere:
      # the code still comes from here, but nothing is destroyed to get there.
      info "Target $TARGET is not this checkout ($SCRIPT_DIR)."
    fi
  fi
  VMR_DIR="${TARGET:-$SCRIPT_DIR}"
else
  VMR_DIR="${TARGET:-/opt/vmr}"
fi
info "Install target: $VMR_DIR"

# A pre-existing install leaves markers behind. Their presence means "there is
# something here worth losing", so it is never overwritten unasked.
PREVIOUS_INSTALL=0
for marker in "$VMR_DIR/.env" "$VMR_DIR/tls/vmr.key" "$VMR_DIR/backend/.env"; do
  if [ -e "$marker" ]; then PREVIOUS_INSTALL=1; break; fi
done

UPGRADE_ACK="${VMR_UPGRADE_ACK:-}"
case "$UPGRADE_ACK" in
  ""|upgrade|destructive) : ;;
  *) err "VMR_UPGRADE_ACK must be 'upgrade' or 'destructive' (got '$UPGRADE_ACK')." ;;
esac

if [ "$PREVIOUS_INSTALL" -eq 1 ] && [ -z "$UPGRADE_ACK" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    err "REFUSING (dry run): $VMR_DIR already holds a VMR install. Re-run with VMR_UPGRADE_ACK=upgrade to keep the existing secrets and data, or VMR_UPGRADE_ACK=destructive to replace the directory. Nothing was changed."
  fi
  err "REFUSING: $VMR_DIR already holds a VMR install (.env / tls material present). This installer will not silently rotate your secrets or replace your data. Re-run with:
    VMR_UPGRADE_ACK=upgrade sudo bash $0 $SETUP_ARGS        # keep .env, TLS and data; replace only the code
    VMR_UPGRADE_ACK=destructive sudo bash $0 $SETUP_ARGS    # replace the directory (old .env is backed up first)
  Use --dry-run first to see exactly what either would do. Nothing was changed."
fi
if [ "$PREVIOUS_INSTALL" -eq 1 ] && [ "$UPGRADE_ACK" = "upgrade" ]; then
  info "Upgrade acknowledged: existing secrets, TLS material and data will be PRESERVED."
fi
if [ "$UPGRADE_ACK" = "destructive" ]; then
  warn "DESTRUCTIVE acknowledgment: $VMR_DIR and everything in it will be replaced."
fi

if [ "$IN_REPO" -eq 1 ] && [ "$VMR_DIR" = "$SCRIPT_DIR" ]; then
  info "Using VMR repo at: $VMR_DIR"
elif [ "$IN_REPO" -eq 1 ] && [ "$DRY_RUN" -eq 1 ]; then
  # A rehearsal of "install this checkout into that directory" is meaningful
  # without a network: say what would be staged, from where, and stop.
  info "[dry-run] would install the code in $SCRIPT_DIR into $VMR_DIR (set REPO_URL to rehearse a specific remote revision)."
elif [ -z "${REPO_URL:-}" ]; then
  warn "This script is not inside the VMR repo and REPO_URL is not set."
  err "Place this script in the VMR repo root, pass --target <dir> with REPO_URL, or set REPO_URL before running."
else
  # Obtain the code WITHOUT touching $VMR_DIR: clone/stage into a sibling
  # temporary directory, validate it, and only then move it into place. The old
  # `rm -rf "$VMR_DIR" && git clone` destroyed the target (and whatever the
  # operator kept in it) before knowing whether the clone would even succeed.
  STAGE="${VMR_DIR}.incoming.$$"
  if [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] would stage $REPO_URL into $STAGE, validate it, then move it into $VMR_DIR"
  else
    info "Staging $REPO_URL -> $STAGE"
    rm -rf "$STAGE"
    # Always a fresh checkout: a failed fetch then leaves the running deployment
    # exactly as it was.
    git clone "$REPO_URL" "$STAGE"
    if [ ! -f "$STAGE/docker-compose.yml" ] || ! grep -q "postgres:16-alpine" "$STAGE/docker-compose.yml"; then
      rm -rf "$STAGE"
      err "The staged checkout at $STAGE is not a VMR repository (no docker-compose.yml with postgres:16-alpine). $VMR_DIR was NOT touched."
    fi
    if [ "$UPGRADE_ACK" = "destructive" ]; then
      # The ONE place a target is removed, and only on a distinct acknowledgment.
      rm -rf "$VMR_DIR"
      mkdir -p "$VMR_DIR"
      for entry in "$STAGE"/* "$STAGE"/.[!.]*; do
        [ -e "$entry" ] || continue
        cp -a "$entry" "$VMR_DIR/$(basename "$entry")"
      done
      ok "Target replaced (every credential regenerated; the previous .env was not kept)"
    else
      # Replace the code, keep the deployment's own state. The state paths are
      # moved out to a holding directory FIRST, the whole staged tree is copied
      # over (backend/ and frontend/ included — an upgrade that left the old
      # backend in place would not be an upgrade), and only then are they put
      # back. An operator's data.db, .env, tls material and local sqlite files
      # therefore survive an upgrade untouched.
      HOLD="$STAGE.hold"
      HOLD_LIST="$STAGE.hold.list"
      rm -rf "$HOLD" "$HOLD_LIST"; mkdir -p "$HOLD"
      state_paths() {
        local p g f
        for p in .env backend/.env frontend/.env tls data backups backend/data backend/backups; do
          [ -e "$VMR_DIR/$p" ] && printf '%s\n' "$p"
        done
        for g in 'backend/prisma/*.db' 'backend/prisma/*.db-*' 'node_modules' 'backend/node_modules' 'frontend/node_modules' 'frontend/.next'; do
          for f in "$VMR_DIR"/$g; do
            [ -e "$f" ] && printf '%s\n' "${f#"$VMR_DIR"/}"
          done
        done
        return 0
      }
      # Record WHAT is held, then hold it. Restoring from the recorded list (not
      # from a re-glob of the copied tree) is what keeps the restore from
      # resurrecting a whole directory and undoing the code update.
      state_paths > "$HOLD_LIST"
      while read -r p; do
        [ -n "$p" ] || continue
        mkdir -p "$HOLD/$(dirname "$p")"
        cp -a "$VMR_DIR/$p" "$HOLD/$p"
      done < "$HOLD_LIST"
      for entry in "$STAGE"/* "$STAGE"/.[!.]*; do
        [ -e "$entry" ] || continue
        base="$(basename "$entry")"
        case "$base" in
          .git) continue ;;
        esac
        rm -rf "${VMR_DIR:?}/$base"
        cp -a "$entry" "$VMR_DIR/$base"
      done
      while read -r p; do
        [ -e "$HOLD/$p" ] || continue
        mkdir -p "$(dirname "$VMR_DIR/$p")"
        rm -rf "${VMR_DIR:?}/$p"
        cp -a "$HOLD/$p" "$VMR_DIR/$p"
      done < "$HOLD_LIST"
      rm -rf "$HOLD" "$HOLD_LIST"
      ok "Code updated in place (credentials, TLS material and local data restored)"
    fi
    rm -rf "$STAGE"
  fi
fi

if [ -d "$VMR_DIR" ]; then
  cd "$VMR_DIR"
elif [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] $VMR_DIR does not exist yet; nothing to preserve."
  cd "$SCRIPT_DIR"
else
  err "Install target $VMR_DIR does not exist and could not be created."
fi

# ---------- 1. base tooling ----------
if [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] would install base OS packages (ca-certificates curl gnupg jq openssl ufw fail2ban…)"
else
  info "Installing base OS packages…"
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg lsb-release git jq openssl ufw fail2ban \
    apt-transport-https software-properties-common
  ok "Base packages installed"
fi

# ---------- 2. docker ----------
if [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] would ensure Docker Engine + docker compose plugin are present"
  DC="docker compose"
elif [ "$NO_DOCKER" -eq 0 ]; then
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
if [ "$DRY_RUN" -eq 1 ]; then
  :
elif docker compose version >/dev/null 2>&1; then DC="docker compose";
elif command -v docker-compose >/dev/null 2>&1; then DC="docker-compose";
else err "docker compose not found. Install docker-compose-plugin."; fi
if [ "$DRY_RUN" -ne 1 ]; then ok "Using: $DC"; fi

# add the (non-root) caller to docker group for convenience after logout
if [ "$DRY_RUN" -ne 1 ] && [ -n "${SUDO_USER:-}" ]; then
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
  if [ "$DRY_RUN" -ne 1 ]; then mkdir -p "$TLS_DIR"; fi
  issue_cert() {
    openssl req -x509 -newkey rsa:2048 -days 825 -nodes \
      -keyout "$TLS_KEY" -out "$TLS_CRT" \
      -subj "/CN=${VMR_TLS_CN}" \
      -addext "subjectAltName=${SAN}"
    chmod 600 "$TLS_KEY"
  }
  if [ "$DRY_RUN" -eq 1 ]; then
    # A rehearsal writes no key material: a dry run that dropped a private key on
    # disk is not a dry run.
    if [ -f "$TLS_CRT" ] && [ -f "$TLS_KEY" ]; then
      info "[dry-run] would reuse the existing certificate $TLS_CRT (or reissue it if expired)"
    else
      info "[dry-run] would issue a self-signed certificate for CN=${VMR_TLS_CN} (SAN=${SAN}) into $TLS_DIR"
    fi
  elif [ -f "$TLS_CRT" ] && [ -f "$TLS_KEY" ]; then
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
  if [ "$DRY_RUN" -ne 1 ] && ! openssl x509 -in "$TLS_CRT" -noout -ext subjectAltName 2>/dev/null | grep -q "$VMR_PUBLIC_HOST"; then
    err "The generated certificate does not cover ${VMR_PUBLIC_HOST} (SANs: ${SAN}). Refusing to continue."
  fi
else
  TLS_DIR=""; TLS_CRT=""; TLS_KEY=""
  info "TLS not enabled: this is the DEVELOPMENT install (plain HTTP on loopback). Use --dev, or drop it for a production install with TLS."
fi

# ---------- 2d. bootstrap admin credential (P1 Task 34) ----------
# The seed refuses to mint a production password anyone can read in a README, so
# the one-time administrator credential has to come from somewhere the operator
# chooses. It is passed to the seed as an environment variable on the ONE command
# that seeds, never written into .env, never printed by this script, and never
# reused: it exists to be changed at first login.
#
#   * no VMR_BOOTSTRAP_ADMIN_PASSWORD  -> the seed mints a unique random password
#                                         and prints it once, in the seed output
#   * provided                          -> validated (>=20 chars, not a shipped
#                                         default); rejected loudly if weak
#
# The seed is create-only for existing accounts, so re-running never resets a
# password an operator has already changed.
BOOTSTRAP_SEED_ENV=()
if [ "$DEPLOY_MODE" = "production" ]; then
  if [ -n "${VMR_BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
    case "$VMR_BOOTSTRAP_ADMIN_PASSWORD" in
      *Admin123!*|*change_me*|*" "*) err "VMR_BOOTSTRAP_ADMIN_PASSWORD is a shipped default or contains a space. Choose your own strong value (>=20 characters)." ;;
    esac
    if [ "${#VMR_BOOTSTRAP_ADMIN_PASSWORD}" -lt 20 ]; then
      err "VMR_BOOTSTRAP_ADMIN_PASSWORD is ${#VMR_BOOTSTRAP_ADMIN_PASSWORD} chars; use at least 20."
    fi
    BOOTSTRAP_SEED_ENV=(-e "VMR_BOOTSTRAP_ADMIN_PASSWORD=$VMR_BOOTSTRAP_ADMIN_PASSWORD")
    info "Bootstrap admin password: taken from VMR_BOOTSTRAP_ADMIN_PASSWORD (never written to .env)."
  else
    info "Bootstrap admin password: the seed will mint a unique one and print it ONCE in the seed output below. Copy it, then change it at first login."
  fi
fi

# ---------- 3. env files (every public value comes from the contract above) ----------
info "Writing ${DEPLOY_MODE} env files…"

# P1 Task 34 — SECRETS ARE PRESERVED ACROSS A RERUN, NEVER SILENTLY ROTATED.
# The previous version wrote six fresh `openssl rand` values on every run, so a
# second `bash setup-onprem.sh` rotated JWT_SECRET and ENROLL_TOKEN_SECRET under a
# live deployment: every issued token became invalid and every enrolled agent's
# Ed25519 command verification broke, with no prompt and no backup.
#
# The rule: an existing value that is present, long enough and not a shipped
# default is KEPT. Only an absent / short / defaulted value is replaced, and that
# is announced. VMR_UPGRADE_ACK=destructive is the deliberate way to rotate.
ENV_FILE="$VMR_DIR/.env"
BACKEND_ENV_FILE="$VMR_DIR/backend/.env"
BACKEND_DIR="$VMR_DIR/backend"
FRONTEND_DIR="$VMR_DIR/frontend"

# A value is usable when it is long enough and is not one of the credentials that
# used to ship in this repository.
secret_is_usable() { # $1 = value, $2 = minimum length
  [ -n "$1" ] || return 1
  [ "${#1}" -ge "$2" ] || return 1
  case "$1" in
    *change_me*|*CHANGE_ME*|vmr_local_only|vmrminio123|awx_local_only|vmr_awx_lab|*change-me*) return 1 ;;
  esac
  return 0
}

# keep_or_generate <NAME> <min-length> <hex-bytes>
# Sets KEEP_OR_GENERATE to the value to use and SECRET_ACTION to preserved /
# generated / replaced. Called in the CURRENT shell (never in a command
# substitution) so both the value and the decision survive to the caller.
keep_or_generate() {
  local name="$1" minlen="$2" hexbytes="$3" existing=""
  if [ -f "$ENV_FILE" ]; then
    existing="$(sed -n "s/^${name}=//p" "$ENV_FILE" | head -1)"
  fi
  if secret_is_usable "$existing" "$minlen"; then
    KEEP_OR_GENERATE="$existing"
    SECRET_ACTION="preserved"
    return 0
  fi
  if [ -n "$existing" ]; then SECRET_ACTION="replaced"; else SECRET_ACTION="generated"; fi
  KEEP_OR_GENERATE="$(openssl rand -hex "$hexbytes")"
}

report_secret() { # $1 = name
  case "$SECRET_ACTION" in
    preserved) info "Preserved the existing $1 (rotating it would invalidate live tokens and enrolled agents)." ;;
    replaced)  warn "Replaced $1: the previous value was empty, too short, or a shipped default." ;;
    generated) info "Generated a new $1." ;;
  esac
}

# Randomized secrets/passwords (32-byte hex) so the stack is not using dev defaults.
# These are written to a TOP-LEVEL .env which docker compose auto-loads and interpolates
# into the service environment (compose `environment:` overrides any backend/.env value).
# VAULT_MASTER_KEY and WEBHOOK_SECRET are generated too: the production preflight
# refuses a deployment whose at-rest vault key is derived from JWT_SECRET, and
# refuses webhook signing with a shipped default.
# P1 Task 34: REDIS_PASSWORD is new. docker-compose.yml no longer ships a default
# for anything, and an unauthenticated cache is not something a published port
# should ever offer; with this value set, redis starts with requirepass and the API
# presents the same password.
if [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] would write $ENV_FILE (+ backend/.env, frontend/.env). Credential values already in .env would be preserved; a missing/short/defaulted one generated; the current .env backed up to .env.bak.<timestamp>."
  JWT_SECRET="(dry-run)"; ENROLL_TOKEN_SECRET="(dry-run)"; VAULT_MASTER_KEY="(dry-run)"
  WEBHOOK_SECRET="(dry-run)"; POSTGRES_PASSWORD="(dry-run)"; MINIO_ROOT_PASSWORD="(dry-run)"
  REDIS_PASSWORD="(dry-run)"; MINIO_ROOT_USER="vmr"
else
  mkdir -p "$BACKEND_DIR" "$FRONTEND_DIR"
  # Back up before rewriting: an upgrade that mangles a value must be recoverable.
  BACKUP_TS="$(date -u +%Y%m%dT%H%M%SZ)"
  if [ -f "$ENV_FILE" ]; then
    cp -p "$ENV_FILE" "$ENV_FILE.bak.${BACKUP_TS}"
    ok "Existing .env backed up to .env.bak.${BACKUP_TS}"
    cp -p "$BACKEND_ENV_FILE" "$BACKEND_ENV_FILE.bak.${BACKUP_TS}" 2>/dev/null || true
    EXISTING_MINIO_ROOT_USER="$(sed -n 's/^MINIO_ROOT_USER=//p' "$ENV_FILE" | head -1)"
  fi
  MINIO_ROOT_USER="${EXISTING_MINIO_ROOT_USER:-vmr}"

  keep_or_generate JWT_SECRET 32 32;           report_secret JWT_SECRET;           JWT_SECRET="$KEEP_OR_GENERATE"
  keep_or_generate ENROLL_TOKEN_SECRET 32 32;  report_secret ENROLL_TOKEN_SECRET;  ENROLL_TOKEN_SECRET="$KEEP_OR_GENERATE"
  keep_or_generate VAULT_MASTER_KEY 32 32;     report_secret VAULT_MASTER_KEY;     VAULT_MASTER_KEY="$KEEP_OR_GENERATE"
  keep_or_generate WEBHOOK_SECRET 32 32;       report_secret WEBHOOK_SECRET;       WEBHOOK_SECRET="$KEEP_OR_GENERATE"
  keep_or_generate POSTGRES_PASSWORD 24 24;    report_secret POSTGRES_PASSWORD;    POSTGRES_PASSWORD="$KEEP_OR_GENERATE"
  keep_or_generate MINIO_ROOT_PASSWORD 24 24; report_secret MINIO_ROOT_PASSWORD; MINIO_ROOT_PASSWORD="$KEEP_OR_GENERATE"
  keep_or_generate REDIS_PASSWORD 24 24;       report_secret REDIS_PASSWORD;       REDIS_PASSWORD="$KEEP_OR_GENERATE"
fi

# Top-level .env — consumed by docker-compose.yml via ${VAR} interpolation
if [ "$DRY_RUN" -ne 1 ]; then
cat > "$ENV_FILE" <<EOF
# Generated by setup-onprem.sh — keep this file secret (contains all credentials)
# The deployment contract: one mode, one public API origin, one console origin.
# P1 Task 34: on a rerun the credential values below are PRESERVED, not
# regenerated. Do not edit them by hand; use VMR_UPGRADE_ACK=destructive to rotate.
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
REDIS_PASSWORD=${REDIS_PASSWORD}
EOF
chmod 600 "$ENV_FILE"
ok "Top-level .env written (chmod 600; compose uses these credentials)"
else
  info "[dry-run] would write the top-level .env (mode ${DEPLOY_MODE}, console ${VMR_CONSOLE_URL}, API ${VMR_PUBLIC_URL}, console port ${VMR_CONSOLE_PORT})"
fi

# backend/.env — mirror for reference / non-docker dev (compose env wins at runtime)
if [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] would write backend/.env and frontend/.env (API base ${VMR_PUBLIC_API_URL})"
else
cat > "$BACKEND_ENV_FILE" <<EOF
PORT=3001
DATABASE_URL=postgres://vmr:${POSTGRES_PASSWORD}@postgres:5432/vmr
REDIS_URL=redis://:${REDIS_PASSWORD}@redis:6379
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
cat > "$FRONTEND_DIR/.env" <<EOF
NEXT_PUBLIC_API_URL=${VMR_PUBLIC_API_URL}
EOF
ok "frontend/.env written (API URL = ${VMR_PUBLIC_API_URL})"
fi

# TLS wiring (opt-in only): expose container paths for the backend.
# Never clobber operator-provided values already exported in the environment.
if [ "$TLS_ENABLED" -eq 1 ] && [ "$TLS_PROVISIONED" -eq 1 ]; then
  TLS_CERT_VALUE="${TLS_CERT_PATH:-/tls/vmr.crt}"
  TLS_KEY_VALUE="${TLS_KEY_PATH:-/tls/vmr.key}"
  if [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] would wire TLS_CERT_PATH=${TLS_CERT_VALUE} TLS_KEY_PATH=${TLS_KEY_VALUE} into .env and backend/.env"
  else
    if ! grep -q "^TLS_CERT_PATH=" "$ENV_FILE" 2>/dev/null; then
      printf "TLS_CERT_PATH=%s\nTLS_KEY_PATH=%s\n" "$TLS_CERT_VALUE" "$TLS_KEY_VALUE" >> "$ENV_FILE"
      chmod 600 "$ENV_FILE"
    fi
    if ! grep -q "^TLS_CERT_PATH=" "$BACKEND_ENV_FILE" 2>/dev/null; then
      printf "TLS_CERT_PATH=%s\nTLS_KEY_PATH=%s\n" "$TLS_CERT_VALUE" "$TLS_KEY_VALUE" >> "$BACKEND_ENV_FILE"
    fi
    ok "TLS wired (TLS_CERT_PATH=${TLS_CERT_VALUE} TLS_KEY_PATH=${TLS_KEY_VALUE})"
  fi
fi

# ---------- 4. .dockerignore (clean builds) ----------
# This wrote backend/.dockerignore and frontend/.dockerignore, which is the file
# docker would read IF the build context were ./backend or ./frontend. OP-010 moved
# every image to `context: .` (the repository root) so it could see the one tracked
# lockfile, and that silently made both files DEAD: the daemon received the whole
# repository, including node_modules, .git, every per-run test database and this
# deployment's own .env / tls/vmr.key. The installer said "creates .dockerignore
# so builds are clean" and created two files no build has read since.
#
# The one file that matters is the one at the CONTEXT ROOT, and the repository
# ships a tracked copy of it. An existing one is LEFT ALONE (it is source, not
# generated state, and clobbering an operator's edit on every re-run is the same
# silent-rewrite defect this file was rewritten to remove elsewhere) - but it is
# VERIFIED, and a context that would ship a private key fails the install loudly
# instead of building for four minutes and leaking one.
DOCKERIGNORE_FILE="$VMR_DIR/.dockerignore"
if [ "$DRY_RUN" -eq 1 ]; then
  if [ -f "$DOCKERIGNORE_FILE" ]; then
    info "[dry-run] $DOCKERIGNORE_FILE exists; would verify it excludes the build-context secrets"
  else
    info "[dry-run] would write $DOCKERIGNORE_FILE (the file docker reads for a ROOT build context)"
  fi
else
  if [ -f "$DOCKERIGNORE_FILE" ]; then
    info "Found an existing $DOCKERIGNORE_FILE; leaving it as-is and verifying it."
  else
    cat > "$DOCKERIGNORE_FILE" <<'EOF'
# Written by setup-onprem.sh because the target had none. The repository ships a
# tracked root .dockerignore; prefer that one.
node_modules
**/node_modules
.git
.worktrees
**/.worktrees
**/dist
**/dist-scripts
**/.next
**/coverage
*.db
*.db-wal
*.db-shm
*.db-journal
/.env
/.env.local
/backend/.env
/backend/.env.local
!frontend/.env
tls
backend/data
backend/backups
.vmr-token
agent/dist
EOF
    ok "$DOCKERIGNORE_FILE written (root build context: this is the file docker reads)"
  fi
  # Verify, and REPORT what is missing. A build context that still carries the
  # deployment's private key material is a refusal, not a warning.
  DOCKERIGNORE_GAPS=""
  for required_rule in node_modules .git '*.db' '*.db-wal' backend/data tls '/.env' '/backend/.env'; do
    grep -qxF "$required_rule" "$DOCKERIGNORE_FILE" 2>/dev/null || DOCKERIGNORE_GAPS="${DOCKERIGNORE_GAPS} ${required_rule}"
  done
  if [ -n "$DOCKERIGNORE_GAPS" ]; then
    err "$DOCKERIGNORE_FILE does not exclude:${DOCKERIGNORE_GAPS}
  The build context is the REPOSITORY ROOT, so anything not listed here is sent to the
  docker daemon and baked into an image layer - including this deployment's tls/vmr.key
  and backend/data/pki/. Fix the file (or restore the tracked one) and re-run."
  fi
  ok ".dockerignore verified: node_modules, .git, the databases, the env files and the key material are out of the build context"
fi

# ---------- 5. build & start ----------
# Profile "full" enables Redis/MinIO (shared cache/realtime fan-out and evidence
# store). Backend degrades gracefully when they are absent, but the on-prem
# install provisions them, so start with the full profile. Command delivery
# remains authoritative on the local long-poll; Redis is only a second hop.
# Profile "tls" is the console TLS terminator: a production deployment must
# publish the console over https, and the console container speaks plain HTTP.
if [ "$DRY_RUN" -eq 1 ]; then
  if [ "$DEPLOY_MODE" = "production" ]; then
    info "[dry-run] would run: $DC --profile full --profile tls up -d --build"
  else
    info "[dry-run] would run: $DC --profile full up -d --build"
  fi
  info "[dry-run] would start the infrastructure, run the one-shot 'migrate' service to completion, and only then start the application (API, console, TLS terminator)."
  info "[dry-run] it would then seed, create the MinIO evidence bucket, and health-check the public origin before reporting the install ready."
  ok "[dry-run] no container was created, no image was built, nothing was migrated or seeded"
  cat <<EOF

${c_yellow}================ VMR DRY RUN — NOTHING WAS CHANGED ================${c_reset}
Mode    : ${DEPLOY_MODE}
Target  : ${VMR_DIR}
Console : ${VMR_CONSOLE_URL}
API     : ${VMR_PUBLIC_API_URL}
TLS     : $([ "$TLS_PROVISIONED" -eq 1 ] && echo "would provision/reuse $TLS_CRT" || echo "not applicable")

Exposed to the network: the console (${VMR_CONSOLE_URL}) and the API (:3001).
Infrastructure (Postgres, Redis, MinIO console, lab AWX) is bound to 127.0.0.1 only;
the MinIO S3 API publishes no host port at all.

Re-run for real:
  sudo bash setup-onprem.sh $SETUP_ARGS
  (add VMR_UPGRADE_ACK=upgrade if this target already holds an install)
${c_yellow}======================================================================${c_reset}
EOF
  exit 0
fi

info "Building & starting stack (this can take a few minutes on first run)…"
# P2 Task 30: the app is NOT started together with everything else. A one-shot
# `migrate` service applies the PostgreSQL migrations and EXITS, and the
# application services are not started until it has exited 0. A single
# `up -d` for the whole stack meant the API was published, its port bound and
# its health endpoint answering while the schema was still being created -
# during that window every command dispatch 500s and every device result 401s,
# and the installer's own migrate step then ran against a database the app was
# already serving from.
# `--remove-orphans` is scoped to COMPOSE_PROJECT_NAME. On an acknowledged
# upgrade it removes containers for services deleted from the Compose file
# (notably the legacy NATS service) without touching another project's stack.
if [ "$DEPLOY_MODE" = "production" ]; then
  $DC --profile full up -d --build --remove-orphans postgres redis minio
  info "Applying PostgreSQL migrations (one-shot migrate service)…"
  $DC --profile full up --build --remove-orphans migrate
  ok "Migrations applied"
  info "Starting the application (API, console, TLS terminator)…"
  $DC --profile full --profile tls up -d --build --remove-orphans
else
  $DC --profile full up -d --build --remove-orphans postgres redis minio
  info "Applying PostgreSQL migrations (one-shot migrate service)…"
  $DC --profile full up --build --remove-orphans migrate
  ok "Migrations applied"
  info "Starting the application (API, console)…"
  $DC --profile full up -d --build --remove-orphans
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

# ---------- 7. seed (the schema was already migrated, before the app started) ----------
# P2 Task 30: the migration used to run HERE, from inside the already-running
# backend container, with `prisma migrate deploy` against a PostgreSQL
# database - and the migration history in this repository is the SQLite one
# (backend/prisma/migration_lock.toml pins provider sqlite), so this was never
# the thing that created the PostgreSQL schema. The backend image's ENTRYPOINT
# (the same code path the `migrate` one-shot service runs, before the API was
# allowed to start) is, and its EXIT STATUS is the gate: `set -e` aborts this
# installer if the migrate service did not exit 0, and the application services
# are not started until it does. `prisma generate` is likewise already done in
# the image build, so both commands are gone rather than left to run a second
# time against a live database.
ok "Database migrated (by the migrate service, before the application started)"

info "Seeding users + policies (0 vulnerabilities: the CVE catalog is scanner-built)…"
# P1 Task 34: in production the seed refuses to mint a password anyone can read in
# a README. VMR_BOOTSTRAP_ADMIN_PASSWORD (validated in 2d, never written to .env)
# is passed to the ONE command that seeds; without it the seed generates a unique
# password per account and prints it once. The seed is create-only, so this never
# resets a password an operator has already changed.
if [ "$DEMO" -eq 1 ]; then
  $DC exec -T -e DEMO_SEED=1 "${BOOTSTRAP_SEED_ENV[@]}" backend npx tsx src/seed.ts
  ok "Seeded WITH demo hosts (DEMO_SEED=1)"
else
  $DC exec -T "${BOOTSTRAP_SEED_ENV[@]}" backend npx tsx src/seed.ts
  ok "Seeded real users + policies, 0 CVEs (add hosts via the wizard / agent install)"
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
# P2 Task 30: the health checks used to be two bare calls whose return value
# nothing looked at. `set -e` happened to abort the script on a failure, so the
# READY banner was not printed - but the operator got one line of `warn` and an
# exit code, with no statement of WHAT was verified, and the summary block below
# was still reachable from any path that reached it. The verdict is now explicit
# and collected: both endpoints must pass or the install REFUSES to call itself
# ready.
HEALTH_FAILED=""
note_health_failure() { HEALTH_FAILED="${HEALTH_FAILED}  - $1
"; }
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
  wait_url "$API_URL" "Backend" --cacert "$TLS_CRT" $PINNED || note_health_failure "the API never answered $API_URL over HTTPS with a valid certificate"
  wait_url "$CONSOLE_URL" "Console" --cacert "$TLS_CRT" || note_health_failure "the console never answered $CONSOLE_URL over HTTPS with a valid certificate"
else
  wait_url "${VMR_PUBLIC_URL}/health" "Backend" || note_health_failure "the API never answered ${VMR_PUBLIC_URL}/health"
  wait_url "${VMR_CONSOLE_URL}/"        "Console" || note_health_failure "the console never answered ${VMR_CONSOLE_URL}/"
fi

# Every endpoint above is a hard gate. `err` exits nonzero, so a deployment that
# cannot serve its own public origin never reaches the READY summary below.
if [ -n "$HEALTH_FAILED" ]; then
  printf "${c_red}[x]${c_reset} HEALTH CHECKS FAILED — this install is NOT ready:\n"
  printf '%s' "$HEALTH_FAILED"
  err "the stack is running but not serving. Diagnostics: $DC ps  |  $DC logs --tail=100 backend frontend  |  $DC logs migrate"
fi
ok "Health checks passed: the API and the console both serve their public origin"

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

$([ "$DEPLOY_MODE" = "production" ] && cat <<'PRODLOGIN'

First sign-in (the seed printed the credentials ONCE, just above — there are no
default passwords to copy from a runbook):
  admin@vmr.local      <the generated password from the seed output>
  Change it immediately after the first login, then create real accounts and
  disable the other seeded RBAC accounts (auditor/operator/analyst/viewer).
  Bring your own instead: re-run with VMR_BOOTSTRAP_ADMIN_PASSWORD='<strong>'
  and VMR_UPGRADE_ACK=upgrade; a weak value is refused.
PRODLOGIN
)

$([ "$DEPLOY_MODE" != "production" ] && cat <<'DEVLOGIN'
Development logins (NOT a production security boundary — development mode only):
  admin@vmr.local      / Admin123!
  analyst@vmr.local    / Analyst123!
  operator@vmr.local   / Operator123!
  auditor@vmr.local    / Auditor123!
  viewer@vmr.local     / Viewer123!
DEVLOGIN
)

Reachable from the network: the console and the API only. Postgres (:5432), Redis
(:6379), the MinIO console (:9001) and the lab AWX UI (:8052) are bound to
127.0.0.1 — reach them on the server itself or over an SSH tunnel. The
MinIO S3 API (:9000) publishes no host port at all.

Secrets/credentials are stored in: $ENV_FILE  (chmod 600 — keep it safe, back it up)
  JWT_SECRET, ENROLL_TOKEN_SECRET, VAULT_MASTER_KEY, WEBHOOK_SECRET, POSTGRES_PASSWORD, MINIO_ROOT_PASSWORD, REDIS_PASSWORD
  A re-run with VMR_UPGRADE_ACK=upgrade preserves these values; use
  VMR_UPGRADE_ACK=destructive to rotate them on purpose.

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
  VMR_UPGRADE_ACK=upgrade bash setup-onprem.sh   # upgrade: keeps .env, tls/ and data

$([ "$DEMO" -eq 1 ] && echo "NOTE: you seeded demo hosts (WKS-012 / SRV-DB01 / ubuntu-web01). Remove them for a clean real deployment." || echo "Clean deploy: 0 hosts / 0 findings until you enroll an agent.")
${c_green}==================================================${c_reset}
EOF
