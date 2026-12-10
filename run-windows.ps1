# VMR - Windows Native Run (PowerShell, no Docker/WSL/Linux/Python)
# Requires: Node 22.19+, Go 1.27+ (only if building agent; Go 1.20.14 at
# C:\tools\go-1.20.14 for the Win7 legacy artifact)
#
# The Node floor is not a preference: backend/package.json depends on undici
# 8.10.2, whose own engines.node is ">=22.19.0", and backend/src/lib/msu-egress.ts
# imports it at module load. A Node 20 host can install this tree and then fail
# to LOAD the backend. package.json engines names the same floor, both
# Dockerfiles pin the matching base image, and
# scripts/documentation-contract.test.mjs re-derives it from package-lock.json
# instead of trusting this sentence.
#
# TWO MODES - read before you rely on either one:
#
#   .\run-windows.ps1              Local DEVELOPMENT mode (default).
#                                  Uses compiled production *builds*
#                                  (node dist/main.js, next start) but
#                                  NODE_ENV is NOT "production".
#                                  A convenience/dev launcher, NOT a
#                                  production security boundary.
#
#   .\run-windows.ps1 -Production  Real production mode. Sets NODE_ENV=production
#                                  and REFUSES TO START unless every prerequisite
#                                  below is satisfied. Use this for any host an
#                                  adversary can reach.
#
#   -Production prerequisites (all enforced before any process is launched):
#     * VMR_PUBLIC_URL is an absolute https:// URL (the pinned installer/bootstrap
#       origin; SERVER_URL is accepted as an alias and promoted to VMR_PUBLIC_URL)
#     * JWT_SECRET and ENROLL_TOKEN_SECRET are set, non-default, non-placeholder
#     * TLS_KEY_PATH and TLS_CERT_PATH point to files that exist
#     * the trust dir holds CA + command key material (the backend itself
#       refuses to boot without it in production)
#
#   Settings are read from the current environment first, then backend/.env -
#   matching dotenv semantics, where a pre-set variable is NOT overridden.
param([switch]$Production)

Set-Location $PSScriptRoot
# Repo root, resolved once. Kept in its own variable so the configuration gate
# below is testable in isolation (scripts/check-run-windows-contract.ps1 loads
# these functions without a $PSScriptRoot).
$VmrRoot = $PSScriptRoot
Write-Host "=== VMR Windows Native Start (PowerShell) ===" -ForegroundColor Cyan

# Quiet, deterministic tooling output: no audit/funding spam, no npm warnings,
# no Prisma update banner. Behavior of the tools themselves is unchanged.
$env:CHECKPOINT_DISABLE = "1"
$NpmQuiet = @("--no-audit", "--no-fund", "--loglevel=error")

# Secret values that must never reach a production boot. The first two are the
# backend's own hard-coded development defaults (backend/src/main.ts); the rest
# are the placeholders shipped in backend/.env.example, which an operator can
# copy verbatim by accident.
$ForbiddenProductionSecrets = @(
  'dev_only_change_me_32_chars_min',
  'dev_enroll_secret_change_me',
  'change_me_to_32+_chars_random_in_production',
  'change_me_enroll_secret_32_chars'
)

# Read-DotEnv / Get-VmrSetting / Resolve-ConsoleApiBase live in ONE place, shared
# with scripts\rebuild.ps1 - see scripts\lib\vmr-console-env.ps1 for why a second
# copy of this derivation is the defect rather than the price of avoiding it.
# Dot-sourced so `$DotEnv` and `Get-VmrSetting` stay unqualified at every call
# site below, exactly as before this moved.
. (Join-Path $PSScriptRoot 'scripts\lib\vmr-console-env.ps1')

# Content-fingerprint build stamps (scripts/lib/vmr-build-cache.ps1): steps
# whose inputs are unchanged since their last successful run are skipped
# instead of redone on every start. Definitions only - no file is touched at
# dot-source time, so a refused -Production boot still creates nothing.
. (Join-Path $PSScriptRoot 'scripts\lib\vmr-build-cache.ps1')

$DotEnv = Read-DotEnv (Join-Path $VmrRoot "backend\.env")

function Test-ProductionSecret($name) {
  $value = Get-VmrSetting $name
  if ([string]::IsNullOrWhiteSpace($value)) {
    return "$name is not set. -Production refuses to start without it."
  }
  if ($ForbiddenProductionSecrets -contains $value) {
    return "$name is still a shipped development default/placeholder. Set a unique random value (32+ chars)."
  }
  if ($value -match '(?i)change[_-]?me') {
    return "$name looks like an unfilled placeholder ('$value'). Set a unique random value (32+ chars)."
  }
  if ($value.Length -lt 16) {
    return "$name is only $($value.Length) characters; use at least 16 (32+ recommended)."
  }
  return ''
}

# Validates every production prerequisite. Returns an array of actionable
# problems; an empty array means the deployment may start.
function Get-ProductionProblems() {
  $problems = @()

  $publicUrl = Get-VmrSetting 'VMR_PUBLIC_URL'
  if ([string]::IsNullOrWhiteSpace($publicUrl)) { $publicUrl = Get-VmrSetting 'SERVER_URL' }
  if ([string]::IsNullOrWhiteSpace($publicUrl)) {
    $problems += "VMR_PUBLIC_URL is not set. -Production needs the absolute public https URL that agents connect to, e.g. https://vmr.example.com (SERVER_URL is accepted as an alias)."
  } else {
    $parsed = $null
    $isAbsolute = [System.Uri]::TryCreate($publicUrl, [System.UriKind]::Absolute, [ref]$parsed)
    if (-not $isAbsolute -or $parsed.Scheme -ne 'https') {
      $problems += "VMR_PUBLIC_URL must be an absolute https:// URL (got '$publicUrl'). Plain http is not acceptable in production."
    } elseif ($parsed.AbsolutePath -ne '/' -or $parsed.Query -ne '' -or $parsed.Fragment -ne '' -or $parsed.UserInfo -ne '') {
      # The backend normalizes this down to a bare origin, so a path/query here
      # would be silently dropped and the "Pinned origin" line below would lie.
      $problems += "VMR_PUBLIC_URL must be a bare origin with no path, query, fragment or credentials (got '$publicUrl')."
    }
  }

  foreach ($secret in @('JWT_SECRET', 'ENROLL_TOKEN_SECRET')) {
    $problem = Test-ProductionSecret $secret
    if ($problem -ne '') { $problems += $problem }
  }

  foreach ($tls in @(
    @{ Name = 'TLS_KEY_PATH'; Label = 'TLS private key' },
    @{ Name = 'TLS_CERT_PATH'; Label = 'TLS certificate' }
  )) {
    $name = $tls['Name']
    $label = $tls['Label']
    $value = Get-VmrSetting $name
    if ([string]::IsNullOrWhiteSpace($value)) {
      $problems += "$name is not set. -Production requires a $label path; plain HTTP exposes JWTs, enroll tokens and device identity."
    } elseif (-not (Test-Path -LiteralPath $value)) {
      $problems += "$name points at '$value', which does not exist."
    }
  }

  $pkiDir = Get-VmrSetting 'VMR_CA_DIR'
  if ([string]::IsNullOrWhiteSpace($pkiDir)) { $pkiDir = Join-Path $VmrRoot "backend\data\pki" }
  foreach ($f in @('ca.crt', 'ca.key', 'commands.ed25519.json')) {
    if (-not (Test-Path -LiteralPath (Join-Path $pkiDir $f))) {
      $problems += "Trust material '$f' is missing from '$pkiDir'. The backend refuses to boot in production without it."
    }
  }

  return $problems
}

# ---------------------------------------------------------------------------
# LIFECYCLE GATES (P2 Task 30)
#
# These live in the prelude - ahead of the boot-mode block - on purpose. They
# are the REAL implementation of "did the thing we just started actually come
# up", and both scripts/check-run-windows-contract.ps1 and
# scripts/windows-lifecycle.contract.test.ps1 load this prelude and drive these
# functions against real listeners and real processes. A gate that exists only
# inside the launcher's tail is a gate nothing can exercise, which is how the
# old launcher came to print "=== VMR Running ===" and exit 0 with a dead
# backend.
#
# The postcondition every start path shares:
#   1. the port is not merely "not refusing connections" - it is BOUND, by a
#      process that is not the one that was already there before the start
#      (otherwise a stale instance answers the probe and a crashed restart
#      looks like a success);
#   2. the service answers its real readiness signal (the API's /health
#      status=ok, the console's HTTP 200), not merely that something replied;
#   3. a failure is a FAILURE: the caller turns it into a nonzero exit and a
#      named reason. No banner, no "check the window", exit 0.
# ---------------------------------------------------------------------------

# The PID currently holding a listening socket on $port, or 0 when nothing is.
function Get-VmrPortOwner($port) {
  try {
    $c = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
    if ($c.Count -gt 0 -and $c[0].OwningProcess) { return [int]$c[0].OwningProcess }
  } catch {}
  return 0
}

# $true only when nothing is listening on $port. Two independent probes, because
# Get-NetTCPConnection is unavailable (or silently empty) on some hosts and a
# connect() attempt is the honest fallback: a bound port accepts the connection.
function Test-VmrPortFree($port) {
  try {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { return $false }
  } catch {}
  try {
    $client = New-Object Net.Sockets.TcpClient
    try {
      $iar = $client.BeginConnect("127.0.0.1", $port, $null, $null)
      $connected = $iar.AsyncWaitHandle.WaitOne(400)
      if ($connected -and $client.Connected) { return $false }
    } finally { $client.Close() }
  } catch {}
  return $true
}

# Polls for the port to actually come free instead of sleeping a fixed amount
# and hoping. Returns $true/$false - the caller decides whether an unreleased
# port is fatal (it is, everywhere it is used).
function Wait-VmrPortReleased($port, $timeoutSec) {
  $deadline = (Get-Date).AddSeconds($timeoutSec)
  while ((Get-Date) -lt $deadline) {
    if (Test-VmrPortFree $port) { return $true }
    Start-Sleep -Milliseconds 250
  }
  return (Test-VmrPortFree $port)
}

# One readiness probe. $HttpOk = an HTML surface with no JSON status field, where
# HTTP 200 IS the signal. Without it a JSON .status check reads $null forever and
# fails healthy boots; with it, a 500 no longer counts as "it responded".
function Test-VmrHttpReady($url, [switch]$HttpOk) {
  try {
    if ($HttpOk) {
      $r = Invoke-WebRequest -Uri $url -TimeoutSec 5 -UseBasicParsing
      return ($r.StatusCode -eq 200)
    }
    $h = Invoke-RestMethod -Uri $url -TimeoutSec 5
    return ($h.status -eq 'ok')
  } catch { return $false }
}

# One side's readiness: bound by a NEW pid, and answering its real signal.
function Wait-VmrSide {
  param(
    [string]$Label,
    [int]$Port,
    [string]$Url,
    [switch]$HttpOk,
    [int]$PriorOwner,
    [datetime]$Deadline
  )
  $reason = "nothing is listening on port $Port"
  # Probe at least ONCE before the deadline is consulted. A do/while, not a
  # while: when a sibling side has already spent the whole budget, a
  # deadline-first loop reported "nothing is listening on port N" for a port
  # that was answering - a reason that names the wrong thing.
  do {
    $owner = Get-VmrPortOwner $Port
    if ($owner -ne 0) {
      if ($PriorOwner -ne 0 -and $owner -eq $PriorOwner) {
        # A pre-existing listener is answering. It is not the instance we just
        # started, so it can never satisfy our readiness.
        $reason = "port $Port is still held by the pre-existing process (PID $owner), not by the one just started"
      } elseif (Test-VmrHttpReady $Url -HttpOk:$HttpOk) {
        return [pscustomobject]@{ Ready = $true; Owner = $owner; Reason = "bound by PID $owner and answering $Url" }
      } else {
        $reason = "PID $owner holds port $Port but $Url is not answering its readiness signal yet"
      }
    }
    if ((Get-Date) -ge $Deadline) { break }
    Start-Sleep -Seconds 1
  } while ((Get-Date) -lt $Deadline)
  return [pscustomobject]@{ Ready = $false; Owner = (Get-VmrPortOwner $Port); Reason = $reason }
}

# The whole-stack postcondition. Returns a verdict object; it never prints a
# success banner and never decides for the caller. `$TimeoutSec` bounds the
# whole wait (both sides are polled in the same loop, so a slow console is not
# charged twice).
function Wait-VmrStartup {
  param(
    [int]$BackendPort = 3001,
    [int]$FrontendPort = 3000,
    [string]$BackendUrl = 'http://localhost:3001/health',
    [string]$FrontendUrl = 'http://localhost:3000/login',
    [int]$TimeoutSec = 240,
    [int]$BackendPriorOwner = 0,
    [int]$FrontendPriorOwner = 0
  )
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  $backend = $null
  $frontend = $null
  while ((Get-Date) -lt $deadline) {
    if ($null -eq $backend) { $backend = Wait-VmrSide -Label 'backend' -Port $BackendPort -Url $BackendUrl -PriorOwner $BackendPriorOwner -Deadline $deadline }
    if ($null -eq $frontend) { $frontend = Wait-VmrSide -Label 'frontend' -Port $FrontendPort -Url $FrontendUrl -HttpOk -PriorOwner $FrontendPriorOwner -Deadline $deadline }
    if ($backend.Ready -and $frontend.Ready) {
      return [pscustomobject]@{
        Ready = $true
        BackendOwner = $backend.Owner
        FrontendOwner = $frontend.Owner
        BackendReason = $backend.Reason
        FrontendReason = $frontend.Reason
        Detail = ''
      }
    }
    Start-Sleep -Seconds 1
  }
  $detail = @()
  if ($null -eq $backend) { $backend = Wait-VmrSide -Label 'backend' -Port $BackendPort -Url $BackendUrl -PriorOwner $BackendPriorOwner -Deadline (Get-Date) }
  if ($null -eq $frontend) { $frontend = Wait-VmrSide -Label 'frontend' -Port $FrontendPort -Url $FrontendUrl -HttpOk -PriorOwner $FrontendPriorOwner -Deadline (Get-Date) }
  if (-not $backend.Ready) { $detail += "backend (:$BackendPort) NOT ready - $($backend.Reason)" }
  if (-not $frontend.Ready) { $detail += "frontend (:$FrontendPort) NOT ready - $($frontend.Reason)" }
  return [pscustomobject]@{
    Ready = $false
    BackendOwner = $backend.Owner
    FrontendOwner = $frontend.Owner
    BackendReason = $backend.Reason
    FrontendReason = $frontend.Reason
    Detail = ($detail -join [Environment]::NewLine)
  }
}

# Resolve the boot mode BEFORE anything expensive happens, so a misconfigured
# production run fails in seconds instead of after a full install + build, and
# long before any process is launched.
if ($Production) {
  $ProductionProblems = @(Get-ProductionProblems)
  if ($ProductionProblems.Count -gt 0) {
    Write-Host ""
    Write-Host "REFUSING TO START: -Production requires a complete production configuration." -ForegroundColor Red
    Write-Host ""
    foreach ($p in $ProductionProblems) { Write-Host "  * $p" -ForegroundColor Red }
    Write-Host ""
    Write-Host "Fix the items above (backend\.env or your environment) and re-run - or drop -Production" -ForegroundColor Yellow
    Write-Host "to start in local development mode, which is NOT a production security boundary." -ForegroundColor Yellow
    Write-Host ""
    exit 1
  }
  $env:NODE_ENV = "production"
  # Promote SERVER_URL so the pinned origin is deterministic rather than
  # dependent on which variable the operator happened to set.
  if ([string]::IsNullOrWhiteSpace((Get-VmrSetting 'VMR_PUBLIC_URL'))) {
    $fromServer = Get-VmrSetting 'SERVER_URL'
    if (-not [string]::IsNullOrWhiteSpace($fromServer)) { $env:VMR_PUBLIC_URL = $fromServer }
  }
  # Export every validated setting so the child processes inherit exactly what
  # was checked (dotenv would re-read backend/.env anyway, but pinning them here
  # makes the validated values authoritative).
  foreach ($k in @('VMR_PUBLIC_URL', 'JWT_SECRET', 'ENROLL_TOKEN_SECRET', 'TLS_KEY_PATH', 'TLS_CERT_PATH')) {
    $v = Get-VmrSetting $k
    if (-not [string]::IsNullOrWhiteSpace($v)) { Set-Item -Path "Env:$k" -Value $v }
  }
  Write-Host "Boot mode: PRODUCTION (NODE_ENV=production)" -ForegroundColor Green
  Write-Host "  Pinned origin: $env:VMR_PUBLIC_URL" -ForegroundColor Green
} else {
  # Development mode: NODE_ENV is deliberately NOT production. Pin the bootstrap
  # origin anyway, so installer origin pinning is a deterministic loopback value
  # rather than something a caller can steer with a Host header or query string.
  $devOrigin = Get-VmrSetting 'VMR_PUBLIC_URL'
  if ([string]::IsNullOrWhiteSpace($devOrigin)) { $devOrigin = "http://localhost:3001" }
  # Export it so the child processes and the banner below agree with what the
  # launcher decided (dotenv would read backend/.env again otherwise).
  Set-Item -Path 'Env:VMR_PUBLIC_URL' -Value $devOrigin
  Write-Host "  VMR_PUBLIC_URL=$devOrigin (installer origin pinning is not caller-controlled)" -ForegroundColor Gray
  Write-Host ""
  Write-Host "!! DEVELOPMENT MODE - NOT A PRODUCTION SECURITY BOUNDARY !!" -ForegroundColor Yellow
  Write-Host "   Compiled production builds are used, but NODE_ENV is not 'production'." -ForegroundColor Yellow
  Write-Host "   JWT/enroll secrets may be defaults and traffic may be plain HTTP." -ForegroundColor Yellow
  Write-Host "   Anyone who can reach this host can act against it. For a real deployment run:" -ForegroundColor Yellow
  Write-Host "       .\run-windows.ps1 -Production" -ForegroundColor Yellow
  Write-Host ""
}

# --- The console's API base, pinned BEFORE `next build` ---------------------
#
# NEXT_PUBLIC_API_URL is read at BUILD time, not at request time, and it decides
# TWO things that must agree:
#
#   1. the base every fetch() uses (frontend/components/api.ts getApiBase()), and
#   2. the console's own Content-Security-Policy `connect-src`
#      (frontend/next.config.js apiOrigin()).
#
# With it unset, apiOrigin() returns null and the served policy collapses to
# `connect-src 'self'`. The launcher serves the console on :3000 and the API on
# :3001 - DIFFERENT origins - so the browser blocks every API call, fetch()
# rejects with an opaque TypeError, and the login page reports
# "Network error - is the backend running on :3001?" while the backend is up and
# answering 200. That message blames the wrong component, and the launcher's own
# readiness check passes, because it probes the backend directly and never asks
# the browser anything.
#
# The value MUST carry the /api/v1 path the backend mounts under: it is the full
# base, not an origin. next.config.js strips the path for the CSP via
# new URL(...).origin, so one value satisfies both consumers.
#
# A pre-set value wins, matching the dotenv-parity rule the rest of this launcher
# follows: a pre-set variable is a decision, not an oversight.
$apiBase = Resolve-ConsoleApiBase
if ([string]::IsNullOrWhiteSpace($apiBase)) {
  # REFUSE rather than build a console that cannot reach its own API. See
  # Resolve-ConsoleApiBase: an unresolved base means `connect-src 'self'`, which
  # silently blocks every request the page makes.
  throw "Cannot determine the console's API base. Set NEXT_PUBLIC_API_URL, or VMR_PUBLIC_URL so it can be derived from that."
}
Set-Item -Path 'Env:NEXT_PUBLIC_API_URL' -Value $apiBase
Write-Host "  NEXT_PUBLIC_API_URL=$apiBase (baked into the console build; also sets its connect-src)" -ForegroundColor Gray

function Test-Cmd($name) {
  try { Get-Command $name -ErrorAction Stop | Out-Null; return $true } catch { return $false }
}

function Test-ListeningPort($port) {
  return (-not (Test-VmrPortFree $port))
}

$BusyPorts = @()
foreach ($p in @(3000, 3001)) { if (Test-ListeningPort $p) { $BusyPorts += $p } }
if ($BusyPorts.Count -gt 0) {
  Write-Host "Port(s) $($BusyPorts -join ', ') already in use - another VMR instance may be running." -ForegroundColor Red
  Write-Host "Run .\stop-windows.ps1 (or stop-windows.bat) first, then retry." -ForegroundColor Yellow
  exit 1
}

if (-not (Test-Cmd node)) { Write-Host "Node not found - install Node 22.19+ https://nodejs.org" -ForegroundColor Red; exit 1 }
# Refuse a runtime this repository's dependencies do not support, before an
# install/build that would only fail later at MODULE LOAD (msu-egress.ts imports
# undici at import time). The floor is the one the documentation contract
# re-derives from package-lock.json, not a number typed here.
$NodeMajorMinor = (node -p "process.versions.node.split('.').slice(0,2).join('.')" 2>$null)
if ($NodeMajorMinor -and ([version]$NodeMajorMinor -lt [version]"22.19")) {
  Write-Host "Node $(node --version) is below the supported floor 22.19 (undici 8.10.2 requires >=22.19.0)." -ForegroundColor Red
  Write-Host "Install Node 22.19 or newer from https://nodejs.org and re-run." -ForegroundColor Red
  exit 1
}
Write-Host "[1/5] Node $(node --version)" -ForegroundColor Green

Write-Host "[2/5] Installing dependencies..." -ForegroundColor Yellow
# P3: single root install — npm workspaces cover backend+frontend from the one
# tracked root lockfile (workspace lockfiles are gitignored; per-workspace
# installs risk lockfile drift and triple the start time).
# Skipped when the manifests/lockfile are unchanged since the last successful
# install AND npm's own hidden lockfile is still on disk (see vmr-build-cache).
$BuildCacheDir = Get-VmrBuildCacheDir $VmrRoot
$InstallFingerprint = Get-VmrFingerprint -Paths @(
  (Join-Path $VmrRoot "package.json"), (Join-Path $VmrRoot "package-lock.json"),
  (Join-Path $VmrRoot "backend\package.json"), (Join-Path $VmrRoot "frontend\package.json"),
  (Join-Path $VmrRoot "agent\supervisor\package.json"), (Join-Path $VmrRoot "shared\package.json"))
if (Test-VmrBuildStamp $BuildCacheDir "npm-install" $InstallFingerprint @((Join-Path $VmrRoot "node_modules\.package-lock.json"))) {
  Write-Host "  Dependencies unchanged since last install - skipping npm install" -ForegroundColor Green
} else {
  npm install @NpmQuiet; if ($LASTEXITCODE -ne 0) { Write-Host "Root install FAILED" -ForegroundColor Red; exit 1 }
  Set-VmrBuildStamp $BuildCacheDir "npm-install" $InstallFingerprint
  Write-Host "  Dependencies ready" -ForegroundColor Green
}

# Runs a command, shows its output ONLY on failure (keeps tips/banners out of the log)
function Invoke-Step($label, [scriptblock]$cmd) {
  $out = & $cmd 2>&1
  if ($LASTEXITCODE -ne 0) {
    Write-Host "  $label FAILED:" -ForegroundColor Red
    $out | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    return $false
  }
  Write-Host "  $label OK" -ForegroundColor Green
  return $true
}

Write-Host "[3/5] Setting up SQLite DB (docker-free)..." -ForegroundColor Yellow
Push-Location backend
# Pre-migrate backup of dev.db (non-fatal). P1 T36: the copy, the SQLite
# sidecars and the retention live in ONE routine (backend/scripts/backup-windows.ps1
# -PreMigration) which the full-backup mode and the operator flow also call, so
# the launcher can no longer keep a "retained backup" that is missing its
# -wal/-shm/-journal half or prune to a different count than the docs promise.
try {
  & (Join-Path $VmrRoot "backend\scripts\backup-windows.ps1") -PreMigration
  if ($LASTEXITCODE -ne 0) { Write-Host "  Pre-migrate backup warning (continuing)" -ForegroundColor Yellow }
} catch { Write-Host "  Pre-migrate backup warning (continuing): $($_.Exception.Message)" -ForegroundColor Yellow }
# Generate is a pure function of the sqlite schema (+ the prisma version in
# backend/package.json): skip both runs below when neither changed since the
# last successful generate and the generated client is still on disk.
$PrismaFingerprint = Get-VmrFingerprint -Paths @("prisma\schema.sqlite.prisma", "package.json")
$SkipPrismaGenerate = Test-VmrBuildStamp $BuildCacheDir "prisma-generate" $PrismaFingerprint @((Join-Path $VmrRoot "node_modules\.prisma\client\index.js"))
if ($SkipPrismaGenerate) {
  Write-Host "  Prisma client unchanged since last generate - skipping" -ForegroundColor Green
  $ok = $true
} else {
  $ok = Invoke-Step "Prisma client" { npx prisma generate --schema=prisma/schema.sqlite.prisma }
  if ($ok) { Set-VmrBuildStamp $BuildCacheDir "prisma-generate" $PrismaFingerprint }
}
if ($ok) {
  $migOut = npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma 2>&1
  if ($LASTEXITCODE -eq 0) { Write-Host "  Migrations OK" -ForegroundColor Green }
  else {
    Write-Host "  Migrations FAILED:" -ForegroundColor Red
    $migOut | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    Write-Host "  The SQLite DB has drifted from the migration history." -ForegroundColor Yellow
    Write-Host "  Fix manually from backend\: npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name <change>" -ForegroundColor Yellow
    Write-Host "  (this start script never auto-creates migrations), then re-run run-windows.ps1." -ForegroundColor Yellow
    $ok = $false
  }
}
if ($ok -and -not $SkipPrismaGenerate) { $ok = Invoke-Step "Prisma client (final)" { npx prisma generate --schema=prisma/schema.sqlite.prisma } }
if ($ok) {
  # Seed + chain verification are skipped only when the database bytes (and
  # the seed/chain-check scripts) are identical to the end of the last start
  # that verified them. migrate deploy ran above, so an applied migration
  # changes the bytes and forces the re-check; a restored older database
  # likewise hashes differently from the post-seed stamp. When in doubt the
  # fingerprint misses and both run, exactly as before.
  $SeedFingerprint = Get-VmrFingerprint -Paths @("prisma\dev.db", "prisma\dev.db-wal", "src\seed.ts", "scripts\chain-check.ts") -ExtraStrings @("seed-chain-v1")
  if (Test-VmrBuildStamp $BuildCacheDir "seed-chain" $SeedFingerprint @("prisma\dev.db")) {
    Write-Host "  Database unchanged since last verified start - skipping seed + audit chain check" -ForegroundColor Green
  } else {
  # Seed is chatty by design (shows tenants/users) - stream it live.
  # Create-only: seed.ts upserts the default tenant + 5 RBAC users and never
  # wipes fleet data on boot (chain-check below proves the audit chain survived).
  npx tsx src/seed.ts
  $ok = ($LASTEXITCODE -eq 0)
  if (-not $ok) { Write-Host "  Seed FAILED" -ForegroundColor Red }
  else {
    # P1 T36: the post-seed check used to be an inline isDbAvailable() probe
    # wrapped in try/catch that could only ever print a warning - it never
    # verified the audit chain and never blocked a start. This is the REAL
    # fail-closed gate (backend/scripts/chain-check.ts, the same canonical
    # verifier the API serves): nonzero on a content mismatch, a broken
    # prevHash link, or a chain it could not read. A broken chain means the
    # seed ran against tampered history, so the launcher must NOT promote it.
    Write-Host "  Verifying the audit hash chain (fail-closed)..."
    & npx tsx scripts/chain-check.ts
    if ($LASTEXITCODE -ne 0) {
      Write-Host "  Audit chain check FAILED (exit $LASTEXITCODE)." -ForegroundColor Red
      Write-Host "  Refusing to start: the audit chain in prisma\dev.db does not verify." -ForegroundColor Red
      Write-Host "  Investigate before starting (cd backend; npx tsx scripts/chain-check.ts --db prisma\dev.db)." -ForegroundColor Yellow
      Write-Host "  If this database is beyond repair, restore a verified snapshot: .\backend\scripts\restore-windows.ps1 -BackupZip <zip> -DryRun" -ForegroundColor Yellow
      $ok = $false
    } else {
      Write-Host "  Audit chain OK" -ForegroundColor Green
      # Stamp the POST-seed database hash: the next start compares against
      # the database as this verified run left it, not as it found it.
      $SeedFingerprintAfter = Get-VmrFingerprint -Paths @("prisma\dev.db", "prisma\dev.db-wal", "src\seed.ts", "scripts\chain-check.ts") -ExtraStrings @("seed-chain-v1")
      Set-VmrBuildStamp $BuildCacheDir "seed-chain" $SeedFingerprintAfter
    }
  }
  }
}
Pop-Location
if (-not $ok) { exit 1 }

Write-Host "[4/5] Building..." -ForegroundColor Yellow
# Both builds are content-fingerprinted (see vmr-build-cache.ps1): unchanged
# inputs with outputs still on disk skip the compile entirely. Test files are
# excluded from the backend fingerprint because tsconfig.json excludes them
# from the build; the frontend fingerprint additionally keys on the baked
# NEXT_PUBLIC_API_URL and NODE_ENV, which change the emitted bundle/CSP.
$BackendFingerprint = Get-VmrFingerprint -Paths @(
  (Join-Path $VmrRoot "backend\src"), (Join-Path $VmrRoot "backend\tsconfig.json"),
  (Join-Path $VmrRoot "backend\package.json"), (Join-Path $VmrRoot "backend\prisma\schema.sqlite.prisma")) -ExcludeNamePatterns @('\.test\.tsx?$')
if (Test-VmrBuildStamp $BuildCacheDir "backend-build" $BackendFingerprint @((Join-Path $VmrRoot "backend\dist\main.js"))) {
  Write-Host "  Backend unchanged since last build - skipping tsc" -ForegroundColor Green
} else {
  Push-Location backend; npx tsc -p tsconfig.json; $tscOk = ($LASTEXITCODE -eq 0); Pop-Location
  if (-not $tscOk) { Write-Host "  Backend build FAILED" -ForegroundColor Red; exit 1 }
  Set-VmrBuildStamp $BuildCacheDir "backend-build" $BackendFingerprint
  Write-Host "  Backend build OK" -ForegroundColor Green
}
$FrontendFingerprint = Get-VmrFingerprint -Paths @(
  (Join-Path $VmrRoot "frontend\app"), (Join-Path $VmrRoot "frontend\components"),
  (Join-Path $VmrRoot "frontend\lib"), (Join-Path $VmrRoot "frontend\public"),
  (Join-Path $VmrRoot "frontend\package.json"), (Join-Path $VmrRoot "frontend\tsconfig.json"),
  (Join-Path $VmrRoot "frontend\next.config.js"), (Join-Path $VmrRoot "frontend\postcss.config.js"),
  (Join-Path $VmrRoot "frontend\proxy.ts")) -ExcludeNamePatterns @('\.test\.tsx?$') -ExtraStrings @($apiBase, "$env:NODE_ENV")
if (Test-VmrBuildStamp $BuildCacheDir "frontend-build" $FrontendFingerprint @((Join-Path $VmrRoot "frontend\.next\BUILD_ID"))) {
  Write-Host "  Frontend unchanged since last build - skipping next build" -ForegroundColor Green
} else {
  Push-Location frontend; npm run build; $feOk = ($LASTEXITCODE -eq 0); Pop-Location
  if (-not $feOk) { Write-Host "  Frontend build FAILED" -ForegroundColor Red; exit 1 }
  Set-VmrBuildStamp $BuildCacheDir "frontend-build" $FrontendFingerprint
  Write-Host "  Frontend build OK" -ForegroundColor Green
}

# Agent binaries. ONE build implementation: scripts/build-agents.ps1 builds,
# VERIFIES and stages all four flavors, and this launcher delegates to it.
#
# This block used to be a second implementation of the same thing. It restated
# the win7 module identity as two regex replacements over the modern go.mod
# (which also rewrote the numbers inside go.mod's own comment, so the generated
# file contradicted itself), copied the modern go.sum and leaned on
# GOFLAGS=-mod=mod instead of resolving the graph properly, piped every byte of
# compiler output to Out-Null, and verified NOTHING. That last part was the
# expensive one: it printed "Win7 agent OK (..., Go 1.20 build)" purely on a
# zero exit code, so pointing it at a modern Go made it print that line in
# green for a Go 1.27 binary - which Windows 7 cannot load, and which
# agentBinaryFile() would still hand to every host below build 10240. A success
# message that cannot fail is worse than no message.
#
# The three outcomes are kept apart deliberately, and none of them is gray:
#   0  every flavor built, verified and staged
#   3  the Win7 flavor was DECLINED - legacy toolchain absent, nothing attempted
#   1  something FAILED - a build, or a verification that rejected an artifact
# "Start continues" either way: the launcher cannot know whether this operator
# has a Windows 7 fleet, and denying them their console over an optional legacy
# flavor would break every operator without the legacy toolchain. What IS
# enforced in code, rather than in prose, is the half that matters - a declined
# or failed Win7 build takes any stale binary out of agent\dist, so the mirror
# can never keep serving a Win7 host an artifact nobody just built.
if (Test-Cmd go) {
  # The build script reports its verdict on a parseable line, NOT only through
  # its exit status. A script invoked with `&` from inside another script does
  # not update the caller's $LASTEXITCODE (verified: it does at the top level of
  # a shell, and it does not from inside a script), so an exit-status-only
  # contract left this branch scoring every run as a failure - and would have
  # scored a clean build as a success just as silently. `&` captures pipeline
  # output at any depth. A missing or unparseable line means no verdict was
  # reached, which is read as failure rather than guessed at.
  $AgentOutcome = "failed"
  $AgentStaged = 0
  try {
    $Status = (& (Join-Path $VmrRoot "scripts\build-agents.ps1")) -join "`n"
    $Line = @($Status -split "`n" | Where-Object { $_ -like "VMR_AGENT_BUILD_STATUS:*" }) | Select-Object -Last 1
    if ($Line -and $Line -match 'outcome=(\w+)\s+staged=(\d+)\s+exit=(\d+)') {
      $AgentOutcome = $Matches[1]
      $AgentStaged = [int]$Matches[2]
    } else {
      Write-Host "  Agent build produced no parseable status line; treating as FAILED." -ForegroundColor Red
    }
  } catch {
    Write-Host "  Agent build raised: $($_.Exception.Message)" -ForegroundColor Red
    $AgentOutcome = "failed"
  }
  if ($AgentOutcome -eq "ok") {
    Write-Host "  Agent binaries OK - $AgentStaged flavors built, verified and staged (agent\dist)" -ForegroundColor Green
  } elseif ($AgentOutcome -eq "declined") {
    Write-Host "  Win7 agent DECLINED: the legacy toolchain is not installed, so the flavor was never attempted." -ForegroundColor Yellow
    Write-Host "  This is NOT a build failure, and it is NOT a success either - no Win7 agent was produced." -ForegroundColor Yellow
    Write-Host "  $AgentStaged of 4 flavors staged. Windows 7 / Server 2008 R2 hosts receive no patching until the legacy toolchain is installed." -ForegroundColor Yellow
  } else {
    Write-Host "  Agent build FAILED (see the output above). No unverified artifact was staged." -ForegroundColor Red
  }
} else { Write-Host "  Agent build DECLINED (Go not on PATH - nothing was attempted; start continues)" -ForegroundColor Yellow }

Write-Host "[5/5] Starting backend and frontend (compiled production builds from step 4)..." -ForegroundColor Yellow
# P2 Task 30: who holds each port RIGHT NOW, recorded before anything starts. A
# pre-existing listener must never be able to satisfy the readiness gate below -
# that is exactly how a failed restart came to print "VMR Running" and exit 0.
$BackendPriorOwner = Get-VmrPortOwner 3001
$FrontendPriorOwner = Get-VmrPortOwner 3000
# Backend output also goes to a timestamped log file: cmd-level redirection
# captures stdout+stderr (npm, node, pino AND plain console.* — the silent-
# abort class, e.g. a swallowed ingest-stage warning, is console output
# that otherwise dies with the window). Newest 7 logs kept; a single boot's
# file grows until the next restart (rotation across boots, not within —
# ship it externally in production if retention matters).
$BackendLogDir = Join-Path $PSScriptRoot "backend\data\logs"
New-Item -ItemType Directory -Force -Path $BackendLogDir | Out-Null
$BackendLog = Join-Path $BackendLogDir ("backend-" + (Get-Date -Format "yyyyMMdd-HHmmssfff") + ".log")
# cmd expands %VAR% inside the quoted redirect target too: a repo under a
# "%TEMP%"-style directory name would silently break the redirection.
if ($BackendLog -like "*%*") {
  Write-Host "ERROR: backend log path contains '%' which cmd would expand in the redirect target: $BackendLog" -ForegroundColor Red
  Write-Host "       Move the repo out of a %-named directory (or launch the backend manually with redirection) and retry." -ForegroundColor Red
  exit 1
}
Get-ChildItem $BackendLogDir -Filter "backend-*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -Skip 7 | Remove-Item -Force -ErrorAction SilentlyContinue
Write-Host "  Backend log: $BackendLog" -ForegroundColor Gray
$backend = Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Backend && npm --prefix backend run start > `"$BackendLog`" 2>&1" -WindowStyle Normal -PassThru
# Both windows open back to back: no fixed sleep between them, and nothing here
# treats "the process was created" as "the service is up". The gate below is the
# only thing that may print success.
$frontend = Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Frontend && npm --prefix frontend run start" -WindowStyle Normal -PassThru

Write-Host "Waiting for the backend (:3001/health) and the console (:3000/login) to pass their readiness checks..." -ForegroundColor Gray
$Verdict = Wait-VmrStartup -TimeoutSec 240 -BackendPriorOwner $BackendPriorOwner -FrontendPriorOwner $FrontendPriorOwner

if (-not $Verdict.Ready) {
  Write-Host ""
  Write-Host "=== STARTUP FAILED: VMR did not come up ===" -ForegroundColor Red
  Write-Host $Verdict.Detail -ForegroundColor Red
  Write-Host "Backend output went to the log file below (its window only shows the exit state); the frontend window is still open with its error:" -ForegroundColor Yellow
  Write-Host "  VMR Backend  (cmd PID $($backend.Id))" -ForegroundColor Yellow
  Write-Host "  VMR Frontend (cmd PID $($frontend.Id))" -ForegroundColor Yellow
  Write-Host "  Backend log file (full output incl. errors): $BackendLog" -ForegroundColor Yellow
  Write-Host "This launcher exits NONZERO - nothing is being claimed as running." -ForegroundColor Yellow
  Write-Host "Read the window above, then run .\stop-windows.ps1 before retrying." -ForegroundColor Yellow
  exit 1
}

Write-Host ""
Write-Host "=== VMR Running on Windows (no WSL) ===" -ForegroundColor Cyan
Write-Host "Both readiness checks PASSED:" -ForegroundColor Green
Write-Host "  backend  $($Verdict.BackendReason)" -ForegroundColor Green
Write-Host "  frontend $($Verdict.FrontendReason)" -ForegroundColor Green
if ($Production) {
  Write-Host "Mode:      PRODUCTION (NODE_ENV=production, origin pinned, TLS required)" -ForegroundColor Green
  Write-Host "Origin:    $env:VMR_PUBLIC_URL" -ForegroundColor Green
} else {
  Write-Host "Mode:      DEVELOPMENT - not a production security boundary" -ForegroundColor Yellow
  Write-Host "Origin:    $env:VMR_PUBLIC_URL" -ForegroundColor Yellow
}
Write-Host "Backend:  http://localhost:3001/health"
Write-Host "Backend log: $BackendLog"
Write-Host "Frontend: http://localhost:3000"
# P1 Task 34: a production seed no longer mints a published password — it prints
# a unique one per account, once, in the seed output above. Printing
# "Admin123!" here in a production boot would be both wrong and an advertisement.
if ($Production) {
  Write-Host "Login:    admin@vmr.local / <the one-time password printed by the seed above>" -ForegroundColor Green
  Write-Host "          change it at first login; the seed is create-only and never resets it" -ForegroundColor Green
} else {
  Write-Host "Login:    admin@vmr.local / Admin123!  (analyst/operator/auditor/viewer)" -ForegroundColor Yellow
  Write-Host "          DEVELOPMENT logins only - not a production security boundary" -ForegroundColor Yellow
}
Write-Host ""
# The backend really is up (the gate proved it), so this is a count and not a
# guess. It stays non-fatal: /api/v1/findings needs auth unless VMR_PUBLIC_READ
# is on, and a 401 there says nothing about whether the service is healthy.
try {
  $f = Invoke-RestMethod -Uri "http://localhost:3001/api/v1/findings" -TimeoutSec 5
  Write-Host "Findings: $($f.findings.Count) total, KEV $($f.stats.kevCount)" -ForegroundColor Green
} catch { Write-Host "Findings check skipped (needs auth unless VMR_PUBLIC_READ=true) - the /health gate above already passed" -ForegroundColor Gray }

Write-Host ""
Write-Host "Windows native - no Docker, no WSL, no Linux, no Python needed. SQLite at backend/prisma/dev.db" -ForegroundColor Cyan
Write-Host "Agent: cd agent/supervisor; go build -o vmr-agent.exe . && .\vmr-agent.exe -config config.json" -ForegroundColor Gray
Write-Host "Stop: close the two windows or run .\stop-windows.ps1" -ForegroundColor Gray
# A script that ends on a native command inherits its $LASTEXITCODE. The build
# steps run npm/go, so a successful boot could still exit 1 with nothing wrong
# (observed 2026-11-25). The gate above is the success decision; state it.
exit 0
