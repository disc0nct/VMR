# Rebuild-VMR - rebuild + restart backend and/or frontend (PS 5.1, ASCII-only)
# Standing rule: after ANY backend or frontend change, rebuild the changed
# side and restart it, so the running servers always match the working tree.
#
# Safe order per side: BUILD first, restart only if the build succeeds.
# A broken build therefore leaves the old instance running, never a dead port.
#
# Safe restart per side (P2 Task 30): STOP and PROVE the port is free, start,
# then prove the READINESS ANSWER CAME FROM THE PROCESS JUST STARTED. A poll
# that accepts any 200 on the port accepts the previous instance's answer, and a
# restart that lost the bind reports itself as a success.
#
# Usage: powershell -File scripts\rebuild.ps1 [-Backend] [-Frontend] [-BuildOnly]
#   no flags = both sides (matches run-windows.ps1 full-stack behavior)
#
# Backend : npx tsc -p tsconfig.json, restart `npm --prefix backend run start`
# Frontend: npm run build,             restart `npm --prefix frontend run start`
# (same commands + window titles as run-windows.ps1; health-checked after)
#
# -BuildOnly: build, then STOP/START NOTHING. For callers that own the service
#   themselves - backend\e2e-test.ps1 boots the single `node dist/main.js` it
#   tests. Without this switch that script got a rebuild-started backend PLUS a
#   second process of its own on the same port: the second lost the bind race
#   and the smoke then tested a process it had not started (OP-013).
param(
  [switch]$Backend,
  [switch]$Frontend,
  [switch]$BuildOnly
)
$ErrorActionPreference = "Stop"
if (-not $Backend -and -not $Frontend) { $Backend = $true; $Frontend = $true }

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

function Fail($msg) { Write-Host "REBUILD FAILED: $msg" -ForegroundColor Red; exit 1 }

# Run a native build command, echo the tail of its output, write a full log, and
# return that command's REAL exit code.
#
# WHY THIS IS NOT JUST `cmd 2>&1 | ... ; if ($LASTEXITCODE -ne 0)`. This script
# runs under `$ErrorActionPreference = "Stop"`, and redirecting a native command's
# stderr into the PowerShell pipeline with `2>&1` turns those lines into ERROR
# RECORDS - which `Stop` promotes to a terminating error on the spot. The script
# therefore died on a DIAGNOSTIC LINE and never reached its own exit-code check.
#
# That is not hypothetical. `next build` prints
#   warning - Unrecognized key(s) in object: 'CSP_DIRECTIVES'
# to stderr and exits 0. rebuild.ps1 reported that successful build as a failed
# one, skipped the restart, and left the previous frontend serving - so a change
# appeared not to take, and the next person rebuilt again.
#
# A native command's stderr is DIAGNOSTIC OUTPUT, not a PowerShell error. The exit
# code is the verdict; whether the build chattered on stderr is not a failure.
# `2>&1` is kept because the log genuinely wants stderr in it, but the preference
# is relaxed across the call so those records stay text.
function Invoke-Build([string]$File, [string[]]$BuildArgs, [string]$LogPath) {
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $File @BuildArgs 2>&1 | Tee-Object -FilePath $LogPath | Select-Object -Last 5 | ForEach-Object { Write-Host "  $_" }
    return $LASTEXITCODE
  } finally { $ErrorActionPreference = $previous }
}

# --- Content-fingerprint build stamps (inline twin of scripts/lib/vmr-build-cache.ps1) ---
# Deliberately INLINE, for the same reason as the lifecycle gates below: the
# contract suites copy this file byte-for-byte into fake roots with no
# scripts/lib (rebuild.ps1's frontend section dot-sourcing vmr-console-env.ps1
# is only reached in the real root). Keep behavior identical to the lib:
# skip only on stamp match AND required outputs present; any doubt builds.
function Get-VmrBuildCacheDir([string]$RepoRoot) {
  return (Join-Path $RepoRoot '.vmr-build-cache')
}

function Get-VmrFingerprint {
  param(
    [string[]]$Paths = @(),
    [string[]]$ExcludeNamePatterns = @(),
    [string[]]$ExcludeDirNames = @('node_modules', '.next', '.git', 'dist'),
    [string[]]$ExtraStrings = @()
  )
  $entries = New-Object System.Collections.Generic.List[object]
  foreach ($p in $Paths) {
    if ([string]::IsNullOrWhiteSpace($p)) { continue }
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $rootItem = Get-Item -LiteralPath $p
    $files = @()
    if ($rootItem.PSIsContainer) {
      $files = @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue)
    } else {
      $files = @($rootItem)
    }
    foreach ($file in $files) {
      $excluded = $false
      foreach ($pat in $ExcludeNamePatterns) {
        if ($file.Name -match $pat) { $excluded = $true; break }
      }
      if ($excluded) { continue }
      if ($rootItem.PSIsContainer) {
        $segments = $file.FullName.Substring($rootItem.FullName.Length) -split '[\\/]'
        foreach ($seg in $segments) {
          if ($ExcludeDirNames -contains $seg) { $excluded = $true; break }
        }
        if ($excluded) { continue }
      }
      $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
      $entries.Add([pscustomobject]@{ Key = $file.FullName; Hash = $hash })
    }
  }
  if ($entries.Count -eq 0 -and $ExtraStrings.Count -eq 0) { return $null }
  $sorted = @($entries | Sort-Object -Property Key)
  $text = (@($sorted | ForEach-Object { "$($_.Key)|$($_.Hash)" }) -join "`n")
  if ($ExtraStrings.Count -gt 0) { $text = $text + "`n--extra--`n" + ($ExtraStrings -join "`n") }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text))
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
  } finally {
    $sha.Dispose()
  }
}

function Test-VmrBuildStamp {
  param(
    [string]$CacheDir,
    [string]$Name,
    $Fingerprint,
    [string[]]$RequiredPaths = @()
  )
  if ([string]::IsNullOrWhiteSpace([string]$Fingerprint)) { return $false }
  $stamp = Join-Path $CacheDir "$Name.stamp"
  if (-not (Test-Path -LiteralPath $stamp)) { return $false }
  try { $current = ([System.IO.File]::ReadAllText($stamp)).Trim() } catch { return $false }
  if ($current -ne $Fingerprint) { return $false }
  foreach ($r in $RequiredPaths) {
    if (-not (Test-Path -LiteralPath $r)) { return $false }
  }
  return $true
}

function Set-VmrBuildStamp {
  param(
    [string]$CacheDir,
    [string]$Name,
    $Fingerprint
  )
  if ([string]::IsNullOrWhiteSpace([string]$Fingerprint)) { return }
  New-Item -ItemType Directory -Path $CacheDir -Force | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $CacheDir "$Name.stamp"), "$Fingerprint`n", [System.Text.Encoding]::ASCII)
}

# --- P2 Task 30: the shared lifecycle postconditions -------------------------
# Deliberately duplicated rather than dot-sourced from stop-windows.ps1:
# backend\e2e-test.contract.test.ps1 copies THIS file byte for byte into a
# disposable fake repo root (and asserts its SHA256 against the shipped file)
# and then drives -BuildOnly and a real restart there. A dot-sourced helper
# would not exist in that root, so these functions have to be self-contained.
# What is shared is the CONTRACT, and scripts\windows-lifecycle.contract.test.ps1
# asserts that every lifecycle script honours it.
function Get-PortOwner($port) {
  try {
    $c = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
    if ($c.Count -gt 0 -and $c[0].OwningProcess) { return [int]$c[0].OwningProcess }
  } catch {}
  # M-minor: Windows 7 / Server 2008 R2 have no NetTCPIP module, and a box that
  # cannot resolve the owner would otherwise NEVER pass the readiness gate after
  # F-11 started requiring an attributable PID. netstat ships with every
  # supported build; parse its LISTENING line as the fallback.
  try {
    $line = & netstat -ano 2>$null | Select-String -Pattern "[:.]$port\s+\S+\s+LISTENING\s+(\d+)\s*$" | Select-Object -First 1
    if ($line -and $line.Matches.Count -gt 0) { return [int]$line.Matches[0].Groups[1].Value }
  } catch {}
  return 0
}

function Test-PortFree($port) {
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

# Stop one side: node PIDs owning its port + its console window + stale
# dev-mode watchers for that side (a leftover `tsx watch` / `next dev`
# would steal the port the moment the production server stops).
#
# The fixed `Start-Sleep -Seconds 2` this used to end with is gone. A sleep is a
# guess, and a guess that loses the race is invisible: the replacement server
# loses the bind, the OLD one keeps answering /health, and the readiness poll
# reported a green restart of a service that had died. It now polls the real
# postcondition and fails the rebuild when a port it could not account for is
# still held.
function Stop-Side($title, $port, $devPattern) {
  Write-Host "Stopping $title (port $port)..."
  Get-Process -Name "node" -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $c = Get-NetTCPConnection -OwningProcess $_.Id -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq $port }
      if ($c) { Write-Host "  killing node PID $($_.Id)"; Stop-Process -Id $_.Id -Force }
    } catch {}
  }
  Get-Process | Where-Object { $_.MainWindowTitle -like "$title*" } | Stop-Process -Force -ErrorAction SilentlyContinue
  Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object {
    $_.CommandLine -match $devPattern
  } | ForEach-Object { Write-Host "  killing stale dev PID $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

  # Wait for the port to ACTUALLY come free, then prove it. A port still held when
  # the wait is over is a hard failure with the holder named - never a
  # "stopped, carry on" that hands the next bind to a stranger.
  $deadline = (Get-Date).AddSeconds(30)
  while ((Get-Date) -lt $deadline -and -not (Test-PortFree $port)) { Start-Sleep -Milliseconds 250 }
  if (-not (Test-PortFree $port)) {
    $owner = Get-PortOwner $port
    $who = "a process this script does not own"
    if ($owner -ne 0) {
      $proc = Get-Process -Id $owner -ErrorAction SilentlyContinue
      if ($proc) { $who = "$($proc.ProcessName) (PID $owner)" }
    }
    Fail "$title could not release port $port - it is still held by $who. Stop that process (or run .\stop-windows.ps1) before rebuilding: a restart that races the bind reports success while serving the old process."
  }
  Write-Host "  port $port released" -ForegroundColor Gray
}

# Readiness. $PriorOwner is whoever held the port BEFORE this rebuild started: a
# listener that predates the rebuild can never be the instance it just started,
# so it must not be able to satisfy this gate. $HttpOk = an HTML surface with no
# JSON status field, where HTTP 200 IS the signal.
function Wait-Url($label, $url, $tries, [switch]$HttpOk, [int]$PriorOwner = 0) {
  $portNum = ([System.Uri]$url).Port
  $reason = "nothing ever bound port $portNum"
  for ($i = 0; $i -lt $tries; $i++) {
    $owner = Get-PortOwner $portNum
    if ($owner -ne 0 -and $PriorOwner -ne 0 -and $owner -eq $PriorOwner) {
      $reason = "port $portNum is still held by the PREVIOUS instance (PID $owner) - the one just started could not bind it"
    } else {
      try {
        if ($HttpOk) {
          # HTML pages (no JSON status field): HTTP 200 IS the health signal.
          # (A JSON .status check here reads $null forever and fails healthy
          # boots - that false FAILED is why this switch exists.)
          $r = Invoke-WebRequest -Uri $url -TimeoutSec 5 -UseBasicParsing
          if ($r.StatusCode -eq 200) {
            if ($owner -eq 0) {
              # F-11: a 200 with an unattributable listener is NOT proof that the
              # instance this script started owns the port. The old form printed
              # "UP (PID 0)" and accepted it, which is how a failed restart can
              # report success while serving the previous process.
              $reason = "$label answered $url with http=200 but the listening PID could not be resolved - refusing to claim a restart it cannot attribute"
              Write-Host "  $reason (retrying...)" -ForegroundColor Yellow
              Start-Sleep -Seconds 5
              continue
            }
            Write-Host "  $label UP ($url, http 200, PID $owner)" -ForegroundColor Green
            return $true
          }
          $reason = "$label answered $url with http=$($r.StatusCode)"
          Write-Host "  $reason (retrying...)" -ForegroundColor Yellow
        } else {
          # Check the /health status field (any HTTP incl. 500 used to count as UP).
          $h = Invoke-RestMethod -Uri $url -TimeoutSec 5
          if ($h.status -eq "ok") {
            if ($owner -eq 0) {
              # Same refusal as the HTML branch: health is not ownership.
              $reason = "$label answered $url with status=ok but the listening PID could not be resolved - refusing to claim a restart it cannot attribute"
              Write-Host "  $reason (retrying...)" -ForegroundColor Yellow
              Start-Sleep -Seconds 5
              continue
            }
            Write-Host "  $label UP ($url, status=ok, PID $owner)" -ForegroundColor Green
            return $true
          }
          $reason = "$label answered $url with status=$($h.status)"
          Write-Host "  $reason (retrying...)" -ForegroundColor Yellow
        }
      } catch {
        if ($owner -ne 0) { $reason = "$label is bound (PID $owner) but $url is not answering its readiness signal yet" }
      }
    }
    Start-Sleep -Seconds 5
  }
  Write-Host "  $label never became ready: $reason" -ForegroundColor Red
  return $false
}

$LogDir = Join-Path $repoRoot "logs"
try { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null } catch {}

if ($Backend) {
  Write-Host "[backend] building (tsc)..."
  $BuildCacheDir = Get-VmrBuildCacheDir $repoRoot
  $BackendFingerprint = Get-VmrFingerprint -Paths @(
    (Join-Path $repoRoot "backend\src"), (Join-Path $repoRoot "backend\tsconfig.json"),
    (Join-Path $repoRoot "backend\package.json"), (Join-Path $repoRoot "backend\prisma\schema.sqlite.prisma")) -ExcludeNamePatterns @('\.test\.tsx?$')
  if (Test-VmrBuildStamp $BuildCacheDir "backend-build" $BackendFingerprint @((Join-Path $repoRoot "backend\dist\main.js"))) {
    Write-Host "  backend unchanged since last build - skipping tsc" -ForegroundColor Green
  } else {
  Push-Location (Join-Path $repoRoot "backend")
  try {
    $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $LogFile = Join-Path $LogDir "rebuild-backend-$Stamp.log"
    $BuildCode = Invoke-Build "npx" @("tsc", "-p", "tsconfig.json") $LogFile
    Write-Host "  full log: $LogFile" -ForegroundColor Gray
    if ($BuildCode -ne 0) { Fail "backend tsc build failed - old instance left running (log: $LogFile)" }
    Set-VmrBuildStamp $BuildCacheDir "backend-build" $BackendFingerprint
  } finally { Pop-Location }
  Write-Host "  backend build OK" -ForegroundColor Green
  }
  if ($BuildOnly) {
    # Build only: the caller owns the process, so nothing is stopped or started
    # here - no second listener on 3001, no window to leak.
    Write-Host "  build-only: not stopping or starting the service (the caller owns it)" -ForegroundColor Gray
  } else {
    # Who holds :3001 right now, BEFORE the stop. Recorded so the readiness gate
    # below can refuse to accept that same PID as "the new service".
    $BackendPriorOwner = Get-PortOwner 3001
    Stop-Side "VMR Backend" 3001 'tsx.*\s+watch'
    # Same timestamped backend log as run-windows.ps1 (stdout+stderr to file,
    # newest 7 kept) so a restart's failures survive the window closing.
    $BackendLogDir = Join-Path $repoRoot "backend\data\logs"
    New-Item -ItemType Directory -Force -Path $BackendLogDir | Out-Null
    $BackendLog = Join-Path $BackendLogDir ("backend-" + (Get-Date -Format "yyyyMMdd-HHmmssfff") + ".log")
    if ($BackendLog -like "*%*") { Fail "backend log path contains '%' which cmd would expand in the redirect target: $BackendLog - move the repo out of a %-named directory" }
    Get-ChildItem $BackendLogDir -Filter "backend-*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -Skip 7 | Remove-Item -Force -ErrorAction SilentlyContinue
    Write-Host "  Backend log: $BackendLog" -ForegroundColor Gray
    Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Backend && npm --prefix backend run start > `"$BackendLog`" 2>&1" -WindowStyle Normal -PassThru | Out-Null
    if (-not (Wait-Url "backend" "http://localhost:3001/health" 18 -PriorOwner $BackendPriorOwner)) { Fail "backend did not come up - check the VMR Backend window or the backend log: $BackendLog" }
  }
}

if ($Frontend) {
  Write-Host "[frontend] building (next build)..."
  # NEXT_PUBLIC_API_URL is read at BUILD time and decides both the fetch() base and
  # the console's CSP `connect-src`. Without it the built policy collapses to
  # `connect-src 'self'` - and because the console (:3000) and the API (:3001) are
  # DIFFERENT origins, the browser then blocks every API call while the backend is
  # up and answering 200. That is a silent, expensive failure: the build succeeds,
  # the restart succeeds, the readiness gate passes, and the console reports its
  # settings as unreadable, which reads as "my change did not take".
  #
  # This is the SAME derivation run-windows.ps1 uses, not a second copy of it -
  # see scripts\lib\vmr-console-env.ps1.
  . (Join-Path $repoRoot 'scripts\lib\vmr-console-env.ps1')
  $DotEnv = Read-DotEnv (Join-Path $repoRoot 'backend\.env')
  $apiBase = Resolve-ConsoleApiBase
  if ([string]::IsNullOrWhiteSpace($apiBase)) {
    Fail "cannot determine the console's API base - a build without it is blocked by its own CSP. Set NEXT_PUBLIC_API_URL or VMR_PUBLIC_URL."
  }
  Set-Item -Path 'Env:NEXT_PUBLIC_API_URL' -Value $apiBase
  Write-Host "  NEXT_PUBLIC_API_URL=$apiBase (baked into the console build; also sets its connect-src)" -ForegroundColor Gray
  $BuildCacheDir = Get-VmrBuildCacheDir $repoRoot
  $FrontendFingerprint = Get-VmrFingerprint -Paths @(
    (Join-Path $repoRoot "frontend\app"), (Join-Path $repoRoot "frontend\components"),
    (Join-Path $repoRoot "frontend\lib"), (Join-Path $repoRoot "frontend\public"),
    (Join-Path $repoRoot "frontend\package.json"), (Join-Path $repoRoot "frontend\tsconfig.json"),
    (Join-Path $repoRoot "frontend\next.config.js"), (Join-Path $repoRoot "frontend\postcss.config.js"),
    (Join-Path $repoRoot "frontend\proxy.ts")) -ExcludeNamePatterns @('\.test\.tsx?$') -ExtraStrings @($apiBase, "$env:NODE_ENV")
  if (Test-VmrBuildStamp $BuildCacheDir "frontend-build" $FrontendFingerprint @((Join-Path $repoRoot "frontend\.next\BUILD_ID"))) {
    Write-Host "  frontend unchanged since last build - skipping next build" -ForegroundColor Green
  } else {
  Push-Location (Join-Path $repoRoot "frontend")
  try {
    $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $LogFile = Join-Path $LogDir "rebuild-frontend-$Stamp.log"
    $BuildCode = Invoke-Build "npm" @("run", "build") $LogFile
    Write-Host "  full log: $LogFile" -ForegroundColor Gray
    if ($BuildCode -ne 0) { Fail "frontend next build failed - old instance left running (log: $LogFile)" }
    Set-VmrBuildStamp $BuildCacheDir "frontend-build" $FrontendFingerprint
  } finally { Pop-Location }
  Write-Host "  frontend build OK" -ForegroundColor Green
  }
  if ($BuildOnly) {
    Write-Host "  build-only: not stopping or starting the service (the caller owns it)" -ForegroundColor Gray
  } else {
    $FrontendPriorOwner = Get-PortOwner 3000
    Stop-Side "VMR Frontend" 3000 'next dev|next\\dist\\bin\\next.* dev'
    Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Frontend && npm --prefix frontend run start" -WindowStyle Normal -PassThru | Out-Null
    # /login is HTML: health = HTTP 200 (see Wait-Url -HttpOk). 36 tries (3min)
    # covers cold Next.js boots on slow disks.
    if (-not (Wait-Url "frontend" "http://localhost:3000/login" 36 -HttpOk -PriorOwner $FrontendPriorOwner)) { Fail "frontend did not come up - check the VMR Frontend window" }
  }
}

if ($BuildOnly) { Write-Host "Build complete (build-only: no service was stopped or started)." -ForegroundColor Green }
else { Write-Host "Rebuild complete." -ForegroundColor Green }
