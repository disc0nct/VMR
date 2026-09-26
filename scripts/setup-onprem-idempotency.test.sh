#!/usr/bin/env bash
#
# P1 Task 34 — installer rerun safety.
#
# Run:  bash scripts/setup-onprem-idempotency.test.sh
#
# This test EXECUTES setup-onprem.sh for real (bash + openssl) in throwaway
# sandboxes with every privileged command stubbed and every stubbed invocation
# logged, then asserts on what the installer DID — exit status, files kept,
# files removed, credentials kept, backups written, commands run. It never
# greps the installer for a string: an earlier draft of this plan asserted on
# `grep -q 'VMR_UPGRADE_ACK' setup-onprem.sh`, which passes while the bug is
# live (a variable can be mentioned and still be ignored).
#
# The bugs it locks down:
#   1. a rerun silently regenerates .env, so JWT/ENROLL/vault/database secrets
#      rotate under a running deployment and every enrolled agent's identity
#      verification breaks;
#   2. a rerun replaces an operator's directory (and the data in it);
#   3. `--dry-run --target <dir>` does not exist, so there is no way to rehearse
#      an install without touching live paths;
#   4. an external target is `rm -rf`'d with no acknowledgment.
#
# The exposure/credential half of Task 34 lives in
# scripts/compose-exposure.test.mjs.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$repo_root/setup-onprem.sh"
compose_file="$repo_root/docker-compose.yml"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/vmr-setup-rerun.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

passed=0
failed=0
ok()   { passed=$((passed + 1)); printf '  ok   %s\n' "$1"; }
bad()  { failed=$((failed + 1)); printf '  FAIL %s\n' "$1"; }
check() { if [ "$1" = "0" ]; then ok "$2"; else bad "$2"; fi; }
section() { printf '\n== %s\n' "$1"; }

need_files() {
  for f in "$script" "$compose_file"; do
    [ -f "$f" ] || { printf 'missing %s\n' "$f" >&2; exit 2; }
  done
}

# --- sandbox -----------------------------------------------------------------
# $1 = name, $2 = "in-repo" (installer may treat the sandbox as the VMR repo) or
# "external" (no docker-compose.yml next to the script: the external-clone path).
new_sandbox() {
  local name="$1" kind="${2:-in-repo}" dir="$tmp/$1"
  mkdir -p "$dir/stubs" "$dir/backend" "$dir/frontend"
  cp "$script" "$dir/setup-onprem.sh"
  if [ "$kind" = "in-repo" ]; then
    cp "$compose_file" "$dir/docker-compose.yml"
  fi
  chmod +x "$dir/setup-onprem.sh" 2>/dev/null || true

  local log="$dir/calls.log"
  : > "$log"
  printf '#!/bin/sh\necho 0\n' > "$dir/stubs/id"                    # never re-exec sudo
  for cmd in apt-get systemctl usermod ufw ansible-galaxy; do
    printf '#!/bin/sh\necho "$0 $*" >> "$CALL_LOG"\nexit 0\n' > "$dir/stubs/$cmd"
  done
  cat > "$dir/stubs/docker" <<'STUB'
#!/bin/sh
echo "$0 $*" >> "$CALL_LOG"
if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "Docker Compose version v2.29.0"; exit 0; fi
if [ "$1" = "compose" ] && [ "$2" = "ps" ] && [ "$3" = "-q" ]; then echo "sandbox-minio-id"; exit 0; fi
exit 0
STUB
  printf '#!/bin/sh\necho "curl $*" >> "$CALL_LOG"\nexit 0\n' > "$dir/stubs/curl"
  printf '#!/bin/sh\nshift; exec "$@"\n' > "$dir/stubs/sudo"
  # A local stand-in for the network: `git clone` materialises a minimal repo
  # skeleton instead of fetching one, so the external-target path is exercised
  # offline and deterministically. It writes a marker at the top level AND inside
  # backend/, because an upgrade that leaves the old backend/ in place is not an
  # upgrade.
  cat > "$dir/stubs/git" <<'STUB'
#!/bin/sh
echo "$0 $*" >> "$CALL_LOG"
if [ "$1" = "clone" ]; then
  dest="$3"
  mkdir -p "$dest/backend" "$dest/frontend" "$dest/ansible/collections"
  printf 'services:\n  postgres:\n    image: postgres:16-alpine\n' > "$dest/docker-compose.yml"
  printf 'stale-code-marker\n' > "$dest/FRESHLY-CLONED-MARKER"
  printf 'new-backend-code\n' > "$dest/backend/FRESHLY-CLONED-BACKEND-MARKER"
  exit 0
fi
exit 0
STUB
  if [ "$(uname -s 2>/dev/null || echo unknown)" != "Linux" ]; then
    # Git-for-Windows (MSYS2): the native openssl.exe cannot read MSYS paths, so
    # path-looking arguments are translated with cygpath. openssl's
    # `-subj /CN=host` has a single slash and is deliberately left alone.
    cat > "$dir/stubs/openssl" <<'STUB'
#!/bin/sh
out=""
for a in "$@"; do
  case "$a" in
    /?*/*) w=$(cygpath -w "$a" 2>/dev/null || true); if [ -n "$w" ]; then a="$w"; fi ;;
  esac
  out="$out
$a"
done
set -f
old=$IFS
IFS="
"
set -- $out
IFS=$old
exec openssl.exe "$@"
STUB
  fi
  chmod +x "$dir/stubs/"* 2>/dev/null || true

  cat > "$dir/run.sh" <<EOF
#!/bin/sh
export PATH="$dir/stubs:\$PATH"
export CALL_LOG="$log"
export MSYS2_ARG_CONV_EXCL="*"
export MSYS_NO_PATHCONV=1
exec bash "$dir/setup-onprem.sh" "\$@"
EOF
  chmod +x "$dir/run.sh"
  printf '%s' "$dir"
}

run_installer() { # $1 = sandbox dir, rest = args. Prints output; returns status.
  local dir="$1"; shift
  bash "$dir/run.sh" "$@" 2>&1
}

calls()     { [ -f "$1/calls.log" ] && cat "$1/calls.log" || printf ''; }
env_value() { # $1 = env file, $2 = key (empty when absent)
  [ -f "$1" ] || { printf ''; return 0; }
  sed -n "s/^$2=//p" "$1" | head -1
}
manifest() { # recursive md5 listing, for "nothing changed" proofs
  ( cd "$1" 2>/dev/null && find . -type f ! -name 'calls.log' -exec md5sum {} \; 2>/dev/null | LC_ALL=C sort )
}
files_in() { ( cd "$1" 2>/dev/null && find . -mindepth 1 ! -name 'calls.log' ! -name 'run.sh' 2>/dev/null | LC_ALL=C sort ); }

need_files

# ===========================================================================
section "1. a fresh install still works"
# ===========================================================================
dir="$(new_sandbox fresh)"
out="$(run_installer "$dir" --dev)"
status=$?
[ "$status" -eq 0 ]; check $? "a fresh development install exits 0 (got $status)"
[ -f "$dir/.env" ]; check $? "a fresh install writes .env"
[ -f "$dir/backend/.env" ]; check $? "a fresh install writes backend/.env"
[ -f "$dir/frontend/.env" ]; check $? "a fresh install writes frontend/.env"
[ -n "$(env_value "$dir/.env" JWT_SECRET)" ]; check $? "a fresh install generates JWT_SECRET"

# ===========================================================================
section "2. a rerun must not silently rotate secrets"
# ===========================================================================
secret_before="$(env_value "$dir/.env" JWT_SECRET)"
enroll_before="$(env_value "$dir/.env" ENROLL_TOKEN_SECRET)"
pg_before="$(env_value "$dir/.env" POSTGRES_PASSWORD)"
# Operator data that lives beside the deployment.
printf 'operator-data\n' > "$dir/data.db"
printf 'stale\n' > "$dir/operator-notes.txt"

out="$(run_installer "$dir" --dev)"
status=$?
if [ "$status" -ne 0 ]; then
  ok "a rerun over an existing install is REFUSED without an acknowledgment (exit $status)"
  case "$out" in
    *VMR_UPGRADE_ACK*|*upgrade*|*UPGRADE_ACK*) ok "the refusal names the upgrade acknowledgment" ;;
    *) bad "the refusal does not tell the operator how to proceed: $(printf '%s' "$out" | tail -3)" ;;
  esac
else
  bad "a rerun over an existing install ran without any acknowledgment"
fi

[ "$(env_value "$dir/.env" JWT_SECRET)" = "$secret_before" ]; check $? "the refused rerun left JWT_SECRET untouched"
[ "$(env_value "$dir/.env" ENROLL_TOKEN_SECRET)" = "$enroll_before" ]; check $? "the refused rerun left ENROLL_TOKEN_SECRET untouched"
[ "$(env_value "$dir/.env" POSTGRES_PASSWORD)" = "$pg_before" ]; check $? "the refused rerun left the database password untouched"
[ -f "$dir/data.db" ]; check $? "the refused rerun kept the operator data file"
[ "$(cat "$dir/data.db")" = "operator-data" ]; check $? "the refused rerun did not rewrite the operator data"

# ===========================================================================
section "3. an acknowledged rerun preserves secrets, certificate and data"
# ===========================================================================
cert_before=""
[ -f "$dir/tls/vmr.crt" ] && cert_before="$(md5sum "$dir/tls/vmr.crt" | cut -d' ' -f1)"

out="$(VMR_UPGRADE_ACK=upgrade run_installer "$dir" --dev)"
status=$?
[ "$status" -eq 0 ]; check $? "an acknowledged upgrade rerun exits 0 (got $status): $(printf '%s' "$out" | tail -5)"
[ "$(env_value "$dir/.env" JWT_SECRET)" = "$secret_before" ]; check $? "the upgrade preserved JWT_SECRET (enrolled agents keep verifying)"
[ "$(env_value "$dir/.env" ENROLL_TOKEN_SECRET)" = "$enroll_before" ]; check $? "the upgrade preserved ENROLL_TOKEN_SECRET"
[ "$(env_value "$dir/.env" POSTGRES_PASSWORD)" = "$pg_before" ]; check $? "the upgrade preserved the database password"
[ "$(env_value "$dir/.env" VAULT_MASTER_KEY)" != "" ]; check $? "the upgrade still carries a vault master key"
if [ -n "$cert_before" ]; then
  [ -f "$dir/tls/vmr.crt" ] && [ "$(md5sum "$dir/tls/vmr.crt" | cut -d' ' -f1)" = "$cert_before" ]
  check $? "the upgrade reused the existing TLS certificate instead of reissuing it"
fi
[ -f "$dir/data.db" ] && [ "$(cat "$dir/data.db")" = "operator-data" ]; check $? "the upgrade kept the operator data"
[ -f "$dir/operator-notes.txt" ]; check $? "the upgrade kept the operator's own files"
ls "$dir"/.env.bak.* >/dev/null 2>&1 || ls "$dir"/backups/* >/dev/null 2>&1
check $? "the upgrade backed up .env before rewriting it"

# ===========================================================================
section "4. --dry-run --target touches nothing"
# ===========================================================================
dir2="$(new_sandbox dryrun)"
printf 'preexisting-secret\n' > "$dir2/.env"
printf 'fixture-data\n' > "$dir2/data.db"
before="$(manifest "$dir2")"

# A dry run over a populated target is still a re-run: it is refused, and the
# refusal must change nothing.
out="$(run_installer "$dir2" --dev --dry-run --target "$dir2")"
status=$?
[ "$status" -ne 0 ]; check $? "--dry-run over an existing install is refused too (exit $status)"
[ "$(manifest "$dir2")" = "$before" ]; check $? "the refused dry run changed not one byte"

out="$(VMR_UPGRADE_ACK=upgrade run_installer "$dir2" --dev --dry-run --target "$dir2")"
status=$?
[ "$status" -eq 0 ]; check $? "an acknowledged --dry-run exits 0 (got $status): $(printf '%s' "$out" | tail -5)"
[ "$(manifest "$dir2")" = "$before" ]; check $? "--dry-run changed not one byte in the target"
case "$(calls "$dir2")" in
  *apt-get*|*docker*|*ufw*) bad "--dry-run invoked a privileged command: $(calls "$dir2" | head -5)" ;;
  *) ok "--dry-run invoked no privileged command (no apt-get/docker/ufw)" ;;
esac

fresh_target="$tmp/dryrun-fresh-target"
out="$(run_installer "$dir2" --dev --dry-run --target "$fresh_target")"
status=$?
[ "$status" -eq 0 ]; check $? "--dry-run against a non-existent target exits 0 (got $status): $(printf '%s' "$out" | tail -5)"
[ ! -e "$fresh_target" ]; check $? "--dry-run did not create the target directory"

# A PRODUCTION dry run is the interesting one: it is the mode that provisions TLS,
# so it is the mode where a "rehearsal" would otherwise drop a private key, a .env
# and a database password on disk.
prod_dry="$(new_sandbox proddry)"
out="$(VMR_PUBLIC_HOST=vmr.corp.example run_installer "$prod_dry" --no-docker --dry-run)"
status=$?
[ "$status" -eq 0 ]; check $? "a production --dry-run exits 0 (got $status): $(printf '%s' "$out" | tail -5)"
[ ! -e "$prod_dry/.env" ]; check $? "a production --dry-run wrote no .env"
[ ! -e "$prod_dry/tls" ]; check $? "a production --dry-run issued no certificate (no private key on disk)"
[ ! -e "$prod_dry/backend/.env" ]; check $? "a production --dry-run wrote no backend/.env"
case "$(calls "$prod_dry")" in
  *apt-get*|*docker*|*ufw*) bad "a production --dry-run invoked a privileged command" ;;
  *) ok "a production --dry-run invoked no privileged command" ;;
esac
case "$out" in
  *DRY*) ok "the production dry run says so in its summary" ;;
  *) bad "the production dry run did not announce itself as one" ;;
esac

# ===========================================================================
section "5. an external target is replaced only on a destructive acknowledgment"
# ===========================================================================
ext="$(new_sandbox external external)"
mkdir -p "$ext/target"
printf 'existing-secret\n' > "$ext/target/.env"
printf 'fixture-data\n' > "$ext/target/data.db"
printf 'stale-code\n' > "$ext/target/OLD-MARKER"
printf 'operator-backend-env\n' > "$ext/target/backend/.env"
mkdir -p "$ext/target/backend/prisma"
printf 'sqlite-payload\n' > "$ext/target/backend/prisma/dev.db"

out="$(REPO_URL=https://example.invalid/vmr.git run_installer "$ext" --dev --target "$ext/target")"
status=$?
if [ "$status" -ne 0 ]; then
  ok "an external clone into a non-empty target is REFUSED without an acknowledgment (exit $status)"
  case "$out" in
    *VMR_UPGRADE_ACK*|*UPGRADE_ACK*) ok "the external refusal names the acknowledgment (not an unrelated error)" ;;
    *) bad "the external refusal does not say how to proceed: $(printf '%s' "$out" | tail -3)" ;;
  esac
else
  bad "an external clone replaced a non-empty target with no acknowledgment"
fi
[ "$(cat "$ext/target/.env")" = "existing-secret" ]; check $? "the refused external run left the existing .env byte-identical"
[ "$(cat "$ext/target/data.db")" = "fixture-data" ]; check $? "the refused external run left the existing data file"
[ -f "$ext/target/OLD-MARKER" ]; check $? "the refused external run left the old code in place"

out="$(REPO_URL=https://example.invalid/vmr.git VMR_UPGRADE_ACK=upgrade run_installer "$ext" --dev --target "$ext/target")"
status=$?
[ "$status" -eq 0 ]; check $? "VMR_UPGRADE_ACK=upgrade replaces the code and exits 0 (got $status): $(printf '%s' "$out" | tail -5)"
[ -f "$ext/target/FRESHLY-CLONED-MARKER" ]; check $? "the upgrade put the new code in place"
[ -f "$ext/target/backend/FRESHLY-CLONED-BACKEND-MARKER" ]; check $? "the upgrade refreshed backend/ too (an upgrade that leaves the old backend behind is not an upgrade)"
[ "$(cat "$ext/target/data.db")" = "fixture-data" ]; check $? "the upgrade preserved the data beside the deployment"
[ "$(cat "$ext/target/backend/prisma/dev.db")" = "sqlite-payload" ]; check $? "the upgrade preserved a local sqlite database"
[ -f "$ext/target/backend/.env" ]; check $? "the upgrade preserved backend/.env"
upgraded_secret="$(env_value "$ext/target/.env" JWT_SECRET)"
[ -n "$upgraded_secret" ]; check $? "the upgrade wrote a .env with a generated JWT_SECRET"

out="$(REPO_URL=https://example.invalid/vmr.git VMR_UPGRADE_ACK=destructive run_installer "$ext" --dev --target "$ext/target")"
status=$?
[ "$status" -eq 0 ]; check $? "VMR_UPGRADE_ACK=destructive exits 0 (got $status): $(printf '%s' "$out" | tail -5)"
[ ! -f "$ext/target/OLD-MARKER" ]; check $? "the destructive acknowledgment is what allows replacing the target"
[ ! -f "$ext/target/backend/prisma/dev.db" ]; check $? "a destructive reinstall really does discard the local state it was told to"
[ -n "$(env_value "$ext/target/.env" JWT_SECRET)" ]; check $? "the destructive reinstall wrote fresh credentials"
[ "$(env_value "$ext/target/.env" JWT_SECRET)" != "$upgraded_secret" ]
check $? "a destructive reinstall really does rotate the credentials (it is a different mode)"

# ===========================================================================
section "6. code is switched only after the staged checkout validates"
# ===========================================================================
bad="$(new_sandbox badstage external)"
mkdir -p "$bad/target"
printf 'precious\n' > "$bad/target/data.db"
# A "clone" that is not a VMR checkout: the installer must refuse to move it into
# place, and must not have destroyed the target to find out.
cat > "$bad/stubs/git" <<'STUB'
#!/bin/sh
echo "$0 $*" >> "$CALL_LOG"
if [ "$1" = "clone" ]; then
  mkdir -p "$3/backend"
  printf 'services:\n  notpostgres:\n    image: alpine\n' > "$3/docker-compose.yml"
  exit 0
fi
exit 0
STUB
chmod +x "$bad/stubs/git" 2>/dev/null || true
out="$(REPO_URL=https://example.invalid/not-vmr.git VMR_UPGRADE_ACK=upgrade run_installer "$bad" --dev --target "$bad/target")"
status=$?
[ "$status" -ne 0 ]; check $? "an invalid staged checkout is refused (exit $status)"
[ "$(cat "$bad/target/data.db")" = "precious" ]; check $? "the refused validation left the target's data alone"
[ ! -f "$bad/target/.env" ]; check $? "the refused validation wrote no credentials into the target"
ls -d "$bad"/target.incoming.* >/dev/null 2>&1
if [ $? -eq 0 ]; then bad "the failed validation left its staging directory behind"; else ok "the failed validation cleaned up its staging directory"; fi

# ===========================================================================
printf '\n== %d passed, %d failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ] || exit 1
