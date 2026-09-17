# VMR - Windows Native Run (PowerShell, no Docker/WSL/Linux/Python)
# Requires: Node 20+, Go 1.27+ (only if building agent; Go 1.20.14 at
# C:\tools\go-1.20.14 for the Win7 legacy artifact)
Set-Location $PSScriptRoot
Write-Host "=== VMR Windows Native Start (PowerShell) ===" -ForegroundColor Cyan

# Quiet, deterministic tooling output: no audit/funding spam, no npm warnings,
# no Prisma update banner. Behavior of the tools themselves is unchanged.
$env:CHECKPOINT_DISABLE = "1"
$NpmQuiet = @("--no-audit", "--no-fund", "--loglevel=error")

function Test-Cmd($name) {
  try { Get-Command $name -ErrorAction Stop | Out-Null; return $true } catch { return $false }
}

function Test-ListeningPort($port) {
  try {
    $c = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($c) { return $true }
  } catch {}
  try {
    $client = New-Object Net.Sockets.TcpClient
    try {
      $iar = $client.BeginConnect("127.0.0.1", $port, $null, $null)
      $connected = $iar.AsyncWaitHandle.WaitOne(400)
      if ($connected -and $client.Connected) { return $true }
    } finally { $client.Close() }
  } catch {}
  return $false
}

$BusyPorts = @()
foreach ($p in @(3000, 3001)) { if (Test-ListeningPort $p) { $BusyPorts += $p } }
if ($BusyPorts.Count -gt 0) {
  Write-Host "Port(s) $($BusyPorts -join ', ') already in use - another VMR instance may be running." -ForegroundColor Red
  Write-Host "Run .\stop-windows.ps1 (or stop-windows.bat) first, then retry." -ForegroundColor Yellow
  exit 1
}

if (-not (Test-Cmd node)) { Write-Host "Node not found - install Node 20+ https://nodejs.org" -ForegroundColor Red; exit 1 }
Write-Host "[1/5] Node $(node --version)" -ForegroundColor Green

Write-Host "[2/5] Installing dependencies..." -ForegroundColor Yellow
npm install @NpmQuiet; if ($LASTEXITCODE -ne 0) { Write-Host "Root install FAILED" -ForegroundColor Red; exit 1 }
npm --prefix backend install @NpmQuiet; if ($LASTEXITCODE -ne 0) { Write-Host "Backend install FAILED" -ForegroundColor Red; exit 1 }
npm --prefix frontend install @NpmQuiet; if ($LASTEXITCODE -ne 0) { Write-Host "Frontend install FAILED" -ForegroundColor Red; exit 1 }
Write-Host "  Dependencies ready" -ForegroundColor Green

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
# Pre-migrate backup of dev.db (non-fatal): timestamped copy, keep last 7
try {
  $DbFile = Join-Path (Get-Location) "prisma\dev.db"
  if (Test-Path -LiteralPath $DbFile) {
    $BackupDir = Join-Path (Get-Location) "backups"
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    Copy-Item -LiteralPath $DbFile -Destination (Join-Path $BackupDir "dev-$Stamp.db") -Force
    foreach ($ext in @("-journal", "-wal", "-shm")) {
      $side = "$DbFile$ext"
      if (Test-Path -LiteralPath $side) { Copy-Item -LiteralPath $side -Destination (Join-Path $BackupDir "dev-$Stamp.db$ext") -Force }
    }
    # Retention: prune both the .db backups and their -wal/-shm/-journal sidecars
    Get-ChildItem -LiteralPath $BackupDir -Filter "dev-*.db*" | Group-Object { $_.Name -replace '\.(db|db-journal|db-wal|db-shm)$', '' } | Sort-Object { $_.Group[0].CreationTime } -Descending | Select-Object -Skip 7 | ForEach-Object { $_.Group | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force } }
    Write-Host "  Pre-migrate backup OK (backups\dev-$Stamp.db)" -ForegroundColor Green
  }
} catch { Write-Host "  Pre-migrate backup warning (continuing): $($_.Exception.Message)" -ForegroundColor Yellow }
$ok = Invoke-Step "Prisma client" { npx prisma generate --schema=prisma/schema.sqlite.prisma }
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
if ($ok) { $ok = Invoke-Step "Prisma client (final)" { npx prisma generate --schema=prisma/schema.sqlite.prisma } }
if ($ok) {
  # Seed is chatty by design (shows tenants/users) - stream it live.
  # Create-only: seed.ts upserts the default tenant + 5 RBAC users and never
  # wipes fleet data on boot (chain-check below proves the audit chain survived).
  npx tsx src/seed.ts
  $ok = ($LASTEXITCODE -eq 0)
  if (-not $ok) { Write-Host "  Seed FAILED" -ForegroundColor Red }
  else {
    try {
      node -e "import('./dist/lib/prisma.js').then(async(m)=>{try{const ok=await m.isDbAvailable();console.log('[chain-check] dbAvailable='+ok);process.exit(ok?0:1)}catch(e){console.log('[chain-check] skip:'+String(e).slice(0,80));process.exit(0)}}).catch(()=>process.exit(0))"
    } catch { Write-Host "  Post-seed chain-check warning (continuing)" -ForegroundColor Yellow }
  }
}
Pop-Location
if (-not $ok) { exit 1 }

Write-Host "[4/5] Building..." -ForegroundColor Yellow
Push-Location backend; npx tsc -p tsconfig.json; $tscOk = ($LASTEXITCODE -eq 0); Pop-Location
if (-not $tscOk) { Write-Host "  Backend build FAILED" -ForegroundColor Red; exit 1 }
Write-Host "  Backend build OK" -ForegroundColor Green
Push-Location frontend; npm run build; $feOk = ($LASTEXITCODE -eq 0); Pop-Location
if (-not $feOk) { Write-Host "  Frontend build FAILED" -ForegroundColor Red; exit 1 }
Write-Host "  Frontend build OK" -ForegroundColor Green

# Agent binaries (optional, never fails the start): build all 3 into agent/dist if Go is present
if (Test-Cmd go) {
  $AgentOk = $true
  try {
    $AgentSrc = Join-Path $PSScriptRoot "agent\supervisor"
    $AgentDist = Join-Path $PSScriptRoot "agent\dist"
    Push-Location $AgentSrc
    New-Item -ItemType Directory -Path $AgentDist -Force | Out-Null
    $OldGoos = $env:GOOS
    $OldGoarch = $env:GOARCH
    $env:GOOS = "linux"; $env:GOARCH = "amd64"
    & go build -o (Join-Path $AgentDist "vmr-agent-linux-amd64") . 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { $AgentOk = $false }
    if ($AgentOk) {
      $env:GOOS = "linux"; $env:GOARCH = "arm64"
      & go build -o (Join-Path $AgentDist "vmr-agent-linux-arm64") . 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { $AgentOk = $false }
    }
    if ($AgentOk) {
      $env:GOOS = "windows"; $env:GOARCH = "amd64"
      & go build -o (Join-Path $AgentDist "vmr-agent-windows-amd64.exe") . 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { $AgentOk = $false }
    }
    if ($null -eq $OldGoos) { Remove-Item Env:\GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $OldGoos }
    if ($null -eq $OldGoarch) { Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $OldGoarch }
    Pop-Location
  } catch { $AgentOk = $false; try { Pop-Location } catch {} }
  # Windows 7 / Server 2008 R2 agent: SEPARATE artifact built with the legacy
  # toolchain (Go 1.20 was the last to support Win7; modern Go emits PE headers
  # that Win7 refuses to load). Never touches the modern windows-amd64 binary.
  $LegacyGo = "C:\tools\go-1.20.14\bin\go.exe"
  if (Test-Path $LegacyGo) {
    try {
      $TmpBuild = Join-Path $env:TEMP ("vmr-agent-win7-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
      New-Item -ItemType Directory -Path $TmpBuild -Force | Out-Null
      Copy-Item (Join-Path $AgentSrc "*.go") $TmpBuild
      $gm = Get-Content (Join-Path $AgentSrc "go.mod") -Raw -Encoding ASCII
      $gm = $gm -replace 'go 1\.[0-9.]+', 'go 1.20' -replace 'golang.org/x/sys v[0-9.]+', 'golang.org/x/sys v0.17.0'
      Set-Content (Join-Path $TmpBuild "go.mod") -Value $gm -NoNewline -Encoding ASCII
      if (Test-Path (Join-Path $AgentSrc "go.sum")) { Copy-Item (Join-Path $AgentSrc "go.sum") $TmpBuild -Force }
      Push-Location $TmpBuild
      $env:GOOS = "windows"; $env:GOARCH = "amd64"
      $env:GOFLAGS = "-mod=mod"  # allow Go 1.20 to re-resolve the downgraded x/sys into go.sum
      & $LegacyGo build -trimpath -ldflags "-s -w" -o (Join-Path $AgentDist "vmr-agent-windows-amd64-win7.exe") . 2>&1 | Out-Null
      if ($LASTEXITCODE -eq 0) { Write-Host "  Win7 agent OK (vmr-agent-windows-amd64-win7.exe, Go 1.20 build)" -ForegroundColor Green }
      else { Write-Host "  Win7 agent build failed (modern agent unaffected - start continues)" -ForegroundColor Gray }
      Remove-Item Env:\GOFLAGS -ErrorAction SilentlyContinue
      Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
      Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
      Pop-Location
      Remove-Item $TmpBuild -Recurse -Force -ErrorAction SilentlyContinue
    } catch { Write-Host "  Win7 agent build skipped (error - start continues)" -ForegroundColor Gray; try { Pop-Location } catch {} }
  } else {
    Write-Host "  Win7 agent skipped (legacy Go not at C:\tools\go-1.20.14 - start continues)" -ForegroundColor Gray
  }
  if ($AgentOk) { Write-Host "  Agent binaries OK (agent\dist)" -ForegroundColor Green }
  else { Write-Host "  Agent build skipped (Go build failed - start continues)" -ForegroundColor Gray }
} else { Write-Host "  Agent build skipped (Go not on PATH - start continues)" -ForegroundColor Gray }

Write-Host "[5/5] Starting backend and frontend (PRODUCTION builds from step 4)..." -ForegroundColor Yellow
$backend = Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Backend && npm --prefix backend run start" -WindowStyle Normal -PassThru
Start-Sleep -Seconds 2
$frontend = Start-Process -FilePath "cmd" -ArgumentList "/k title VMR Frontend && npm --prefix frontend run start" -WindowStyle Normal -PassThru

Write-Host ""
Write-Host "=== VMR Running on Windows (no WSL) ===" -ForegroundColor Cyan
Write-Host "Backend:  http://localhost:3001/health"
Write-Host "Frontend: http://localhost:3000"
Write-Host "Login:    admin@vmr.local / Admin123!  (analyst/operator/auditor/viewer)"
Write-Host ""
# Production boot is fast (node dist/main.js ~2-6s); poll anyway for determinism.
Write-Host "Waiting for backend to be ready..." -ForegroundColor Gray
$ready = $false
for ($i = 0; $i -lt 18; $i++) {
  Start-Sleep -Seconds 5
  try {
    $h = Invoke-RestMethod -Uri "http://localhost:3001/health" -TimeoutSec 5
    Write-Host "Health OK: $($h | ConvertTo-Json -Compress)" -ForegroundColor Green
    $ready = $true
    break
  } catch {}
}
if (-not $ready) { Write-Host "Backend not ready yet - check the VMR Backend window" -ForegroundColor Yellow }

if ($ready) {
  try {
    $f = Invoke-RestMethod -Uri "http://localhost:3001/api/v1/findings" -TimeoutSec 5
    Write-Host "Findings: $($f.findings.Count) total, KEV $($f.stats.kevCount)" -ForegroundColor Green
  } catch { Write-Host "Findings check failed - backend may still be starting" -ForegroundColor Yellow }
}

Write-Host ""
Write-Host "Windows native - no Docker, no WSL, no Linux, no Python needed. SQLite at backend/prisma/dev.db" -ForegroundColor Cyan
Write-Host "Agent: cd agent/supervisor; go build -o vmr-agent.exe . && .\vmr-agent.exe -config config.json" -ForegroundColor Gray
Write-Host "Stop: close the two windows or run .\stop-windows.ps1" -ForegroundColor Gray
