@echo off
cd /d %~dp0
REM VMR - Windows Native Run (no Docker, no WSL, no Linux, no Python)
REM Requires: Node 20+, Go 1.21+ (only if building agent), Git
REM All data stored locally in backend/prisma/dev.db (SQLite) + backend/data/evidence

REM Quiet tooling: no audit/funding spam, no npm warnings, no Prisma update banner.
REM Tool behavior itself is unchanged (loglevel=error only hides warnings, not errors).
set CHECKPOINT_DISABLE=1
set NPM_QUIET=--no-audit --no-fund --loglevel=error
set VMR_TMPLOG=%TEMP%\vmr-setup.log

echo === VMR Windows Native Start ===
echo [1/5] Checking Node...
node --version || (echo Node not found - install Node 20+ from https://nodejs.org && exit /b 1)

echo [2/5] Installing dependencies (root + backend + frontend)...
call npm install %NPM_QUIET%
if errorlevel 1 (echo Root install FAILED && exit /b 1)
call npm --prefix backend install %NPM_QUIET%
if errorlevel 1 (echo Backend install FAILED && exit /b 1)
call npm --prefix frontend install %NPM_QUIET%
if errorlevel 1 (echo Frontend install FAILED && exit /b 1)
echo   Dependencies ready

echo [3/5] Setting up SQLite DB (docker-free, Windows native)...
pushd backend
REM Prisma tips/banners go to a log shown only on failure
call npx prisma generate --schema=prisma/schema.sqlite.prisma > "%VMR_TMPLOG%" 2>&1
if errorlevel 1 (type "%VMR_TMPLOG%" & popd & echo Prisma client FAILED & exit /b 1)
echo   Prisma client OK
call npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name init --skip-seed > "%VMR_TMPLOG%" 2>&1
if errorlevel 1 (type "%VMR_TMPLOG%" & popd & echo Migrations FAILED & exit /b 1)
echo   Migrations OK
call npx prisma generate --schema=prisma/schema.sqlite.prisma > "%VMR_TMPLOG%" 2>&1
if errorlevel 1 (type "%VMR_TMPLOG%" & popd & echo Prisma client FAILED & exit /b 1)
call npx tsx src/seed.ts
if errorlevel 1 echo Seed warning - DB may already be seeded
popd

echo [4/5] Building backend and frontend...
pushd backend
call npx tsc -p tsconfig.json
if errorlevel 1 (popd & echo Backend build FAILED & exit /b 1)
popd
echo   Backend build OK
pushd frontend
call npm run build
if errorlevel 1 (popd & echo Frontend build FAILED & exit /b 1)
popd

echo [5/5] Starting VMR in PRODUCTION mode (two windows will open)...
echo    Backend:  http://localhost:3001/health
echo    Frontend: http://localhost:3000
echo    Login:    admin@vmr.local / Admin123!  (also analyst/operator/auditor/viewer)
echo.
echo Opening backend in new window...
start "VMR Backend" cmd /k "cd backend && npm run start"
timeout /t 5 /nobreak >nul
echo Opening frontend in new window...
start "VMR Frontend" cmd /k "cd frontend && npm run start"

echo.
echo === VMR Running on Windows (no WSL) ===
echo Backend logs in "VMR Backend" window, Frontend logs in "VMR Frontend" window.
echo Tip: production builds from step 4 (node dist/main.js + next start) boot in seconds.
echo      After changing code, re-run this script to rebuild.
echo Agent: cd agent\supervisor ^&^& go build -o vmr-agent.exe . ^&^& vmr-agent.exe -config config.json
echo Stop: close both windows or run stop-windows.bat
pause
