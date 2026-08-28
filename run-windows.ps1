# VMR - Windows Native Run (PowerShell, no Docker/WSL)
# Requires: Node 20+, Python 3.10+
Write-Host "=== VMR Windows Native Start (PowerShell) ===" -ForegroundColor Cyan

function Test-Cmd($name) {
  try { Get-Command $name -ErrorAction Stop | Out-Null; return $true } catch { return $false }
}

if (-not (Test-Cmd node)) { Write-Host "Node not found - install Node 20+ https://nodejs.org" -ForegroundColor Red; exit 1 }
if (-not (Test-Cmd python) -and -not (Test-Cmd python3)) { Write-Host "Python not found - install Python 3.10+ https://python.org" -ForegroundColor Red; exit 1 }

Write-Host "[1/5] Node $(node --version)  Python $(python --version 2>&1 | Select-Object -First 1)" -ForegroundColor Green

Write-Host "[2/5] Installing dependencies..." -ForegroundColor Yellow
npm install; if ($LASTEXITCODE -ne 0) { exit 1 }
npm --prefix backend install; if ($LASTEXITCODE -ne 0) { exit 1 }
npm --prefix frontend install; if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host "[3/5] Setting up SQLite DB (docker-free)..." -ForegroundColor Yellow
Push-Location backend
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name init --skip-seed
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx tsx src/seed.ts
Pop-Location

Write-Host "[4/5] Building..." -ForegroundColor Yellow
Push-Location backend; npx tsc -p tsconfig.json; Pop-Location
Push-Location frontend; npm run build; Pop-Location

Write-Host "[5/5] Starting backend and frontend..." -ForegroundColor Yellow
$backend = Start-Process -FilePath "cmd" -ArgumentList "/k cd backend && npm run dev" -WindowStyle Normal -PassThru
Start-Sleep -Seconds 3
$frontend = Start-Process -FilePath "cmd" -ArgumentList "/k cd frontend && npm run dev" -WindowStyle Normal -PassThru

Write-Host ""
Write-Host "=== VMR Running on Windows (no WSL) ===" -ForegroundColor Cyan
Write-Host "Backend:  http://localhost:3001/health"
Write-Host "Frontend: http://localhost:3000"
Write-Host "Login:    admin@vmr.local / Admin123!  (analyst/operator/auditor/viewer)"
Write-Host "Agent:    python agent/collector/collect.py"
Write-Host ""
Write-Host "Waiting 5s then testing health..." -ForegroundColor Gray
Start-Sleep -Seconds 5
try {
  $h = Invoke-RestMethod -Uri "http://localhost:3001/health" -TimeoutSec 5
  Write-Host "Health OK: $($h | ConvertTo-Json -Compress)" -ForegroundColor Green
} catch { Write-Host "Health not yet ready - check VMR Backend window" -ForegroundColor Yellow }

try {
  $f = Invoke-RestMethod -Uri "http://localhost:3001/api/v1/findings" -TimeoutSec 5
  Write-Host "Findings: $($f.findings.Count) total, KEV $($f.stats.kevCount)" -ForegroundColor Green
} catch { Write-Host "Findings check failed - backend may still be starting" -ForegroundColor Yellow }

Write-Host ""
Write-Host "Windows native - no Docker, no WSL, no Linux needed. SQLite at backend/prisma/dev.db" -ForegroundColor Cyan
Write-Host "Stop: close the two windows or run .\stop-windows.ps1" -ForegroundColor Gray
