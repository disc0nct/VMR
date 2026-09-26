# Rebuild-VMR - rebuild + restart backend and/or frontend (PS 5.1, ASCII-only)
# Standing rule: after ANY backend or frontend change, rebuild the changed
# side and restart it, so the running servers always match the working tree.
#
# Safe order per side: BUILD first, restart only if the build succeeds.
# A broken build therefore leaves the old instance running, never a dead port.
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

# Stop one side: node PIDs owning its port + its console window + stale
# dev-mode watchers for that side (a leftover `tsx watch` / `next dev`
# would steal the port the moment the production server stops).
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
  Start-Sleep -Seconds 2
}

function Wait-Url($label, $url, $tries, [switch]$HttpOk) {
  for ($i = 0; $i -lt $tries; $i++) {
    Start-Sleep -Seconds 5
    try {
      if ($HttpOk) {
        # HTML pages (no JSON status field): HTTP 200 IS the health signal.
        # (A JSON .status check here reads $null forever and fails healthy
        # boots - that false FAILED is why this switch exists.)
        $r = Invoke-WebRequest -Uri $url -TimeoutSec 5 -UseBasicParsing
        if ($r.StatusCode -eq 200) {
          Write-Host "  $label UP ($url, http 200)" -ForegroundColor Green
          return $true
        } else {
          Write-Host "  $label responded but http=$($r.StatusCode) (retrying...)" -ForegroundColor Yellow
        }
      } else {
        # Check the /health status field (any HTTP incl. 500 used to count as UP).
        $h = Invoke-RestMethod -Uri $url -TimeoutSec 5
        if ($h.status -eq "ok") {
          Write-Host "  $label UP ($url, status=ok)" -ForegroundColor Green
          return $true
        } else {
          Write-Host "  $label responded but status=$($h.status) (retrying...)" -ForegroundColor Yellow
        }
      }
    } catch {}
  }
  return $false
}

$LogDir = Join-Path $repoRoot "logs"
try { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null } catch {}

if ($Backend) {
  Write-Host "[backend] building (tsc)..."
  Push-Location (Join-Path $repoRoot "backend")
  try {
    $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $LogFile = Join-Path $LogDir "rebuild-backend-$Stamp.log"
    npx tsc -p tsconfig.json 2>&1 | Tee-Object -FilePath $LogFile | Select-Object -Last 5 | ForEach-Object { Write-Host "  $_" }
    Write-Host "  full log: $LogFile" -ForegroundColor Gray
    if ($LASTEXITCODE -ne 0) { Fail "backend tsc build failed - old instance left running (log: $LogFile)" }
  } finally { Pop-Location }
  Write-Host "  backend build OK" -ForegroundColor Green
  if ($BuildOnly) {
    # Build only: the caller owns the process, so nothing is stopped or started
    # here - no second listener on 3001, no window to leak.
    Write-Host "  build-only: not stopping or starting the service (the caller owns it)" -ForegroundColor Gray
  } else {
    Stop-Side "VMR Backend" 3001 'tsx.*\s+watch'
    Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Backend && npm --prefix backend run start" -WindowStyle Normal | Out-Null
    if (-not (Wait-Url "backend" "http://localhost:3001/health" 18)) { Fail "backend did not come up - check the VMR Backend window" }
  }
}

if ($Frontend) {
  Write-Host "[frontend] building (next build)..."
  Push-Location (Join-Path $repoRoot "frontend")
  try {
    $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $LogFile = Join-Path $LogDir "rebuild-frontend-$Stamp.log"
    npm run build 2>&1 | Tee-Object -FilePath $LogFile | Select-Object -Last 5 | ForEach-Object { Write-Host "  $_" }
    Write-Host "  full log: $LogFile" -ForegroundColor Gray
    if ($LASTEXITCODE -ne 0) { Fail "frontend next build failed - old instance left running (log: $LogFile)" }
  } finally { Pop-Location }
  Write-Host "  frontend build OK" -ForegroundColor Green
  if ($BuildOnly) {
    Write-Host "  build-only: not stopping or starting the service (the caller owns it)" -ForegroundColor Gray
  } else {
    Stop-Side "VMR Frontend" 3000 'next dev|next\\dist\\bin\\next.* dev'
    Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Frontend && npm --prefix frontend run start" -WindowStyle Normal | Out-Null
    # /login is HTML: health = HTTP 200 (see Wait-Url -HttpOk). 36 tries (3min)
    # covers cold Next.js boots on slow disks.
    if (-not (Wait-Url "frontend" "http://localhost:3000/login" 36 -HttpOk)) { Fail "frontend did not come up - check the VMR Frontend window" }
  }
}

if ($BuildOnly) { Write-Host "Build complete (build-only: no service was stopped or started)." -ForegroundColor Green }
else { Write-Host "Rebuild complete." -ForegroundColor Green }
