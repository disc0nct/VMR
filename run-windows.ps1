# VMR - Windows Native Run (PowerShell, no Docker/WSL/Linux/Python)
# Requires: Node 20+, Go 1.21+ (only if building agent)
Set-Location $PSScriptRoot
Write-Host "=== VMR Windows Native Start (PowerShell) ===" -ForegroundColor Cyan

# Quiet, deterministic tooling output: no audit/funding spam, no npm warnings,
# no Prisma update banner. Behavior of the tools themselves is unchanged.
$env:CHECKPOINT_DISABLE = "1"
$NpmQuiet = @("--no-audit", "--no-fund", "--loglevel=error")

function Test-Cmd($name) {
  try { Get-Command $name -ErrorAction Stop | Out-Null; return $true } catch { return $false }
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
$ok = Invoke-Step "Prisma client" { npx prisma generate --schema=prisma/schema.sqlite.prisma }
if ($ok) { $ok = Invoke-Step "Migrations" { npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name init --skip-seed } }
if ($ok) { $ok = Invoke-Step "Prisma client (final)" { npx prisma generate --schema=prisma/schema.sqlite.prisma } }
if ($ok) {
  # Seed is chatty by design (shows tenants/users) - stream it live
  npx tsx src/seed.ts
  $ok = ($LASTEXITCODE -eq 0)
  if (-not $ok) { Write-Host "  Seed FAILED" -ForegroundColor Red }
}
Pop-Location
if (-not $ok) { exit 1 }

Write-Host "[4/5] Building..." -ForegroundColor Yellow
Push-Location backend; npx tsc -p tsconfig.json; $tscOk = ($LASTEXITCODE -eq 0); Pop-Location
if (-not $tscOk) { Write-Host "  Backend build FAILED" -ForegroundColor Red; exit 1 }
Write-Host "  Backend build OK" -ForegroundColor Green
Push-Location frontend; npm run build; $feOk = ($LASTEXITCODE -eq 0); Pop-Location
if (-not $feOk) { Write-Host "  Frontend build FAILED" -ForegroundColor Red; exit 1 }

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
