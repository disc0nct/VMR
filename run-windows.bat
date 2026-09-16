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

REM Precheck: ports 3000/3001 must be free (else a VMR instance is already running)
for %%P in (3000 3001) do (
  netstat -ano | findstr /R /C:":%%P " | findstr LISTENING >nul 2>&1
  if not errorlevel 1 (
    echo Port %%P is already in use - another VMR instance may be running.
    echo Run stop-windows.bat ^(or stop-windows.ps1^) first, then retry.
    exit /b 1
  )
)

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
REM Pre-migrate backup of dev.db (non-fatal): timestamped copy, keep last 7
for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set VMR_BKSTAMP=%%T
if exist "prisma\dev.db" (
  if not exist "backups" mkdir backups
  copy /y "prisma\dev.db" "backups\dev-%VMR_BKSTAMP%.db" >nul 2>&1
  if errorlevel 1 (echo   Pre-migrate backup warning - continuing) else (echo   Pre-migrate backup OK ^(backups\dev-%VMR_BKSTAMP%.db^))
  if exist "prisma\dev.db-wal" copy /y "prisma\dev.db-wal" "backups\dev-%VMR_BKSTAMP%.db-wal" >nul 2>&1
  if exist "prisma\dev.db-shm" copy /y "prisma\dev.db-shm" "backups\dev-%VMR_BKSTAMP%.db-shm" >nul 2>&1
  if exist "prisma\dev.db-journal" copy /y "prisma\dev.db-journal" "backups\dev-%VMR_BKSTAMP%.db-journal" >nul 2>&1
)
REM Retention outside the block above (unescaped parens are only safe outside blocks): keep last 7 dev-*.db
if exist "backups" powershell -NoProfile -Command "$n=0; Get-ChildItem -LiteralPath 'backups' -Filter 'dev-*.db' | Sort-Object CreationTime -Descending | ForEach-Object { $n++; if ($n -gt 7) { Remove-Item -LiteralPath $_.FullName -Force } }" >nul 2>&1
REM Prisma tips/banners go to a log shown only on failure
call npx prisma generate --schema=prisma/schema.sqlite.prisma > "%VMR_TMPLOG%" 2>&1
if errorlevel 1 (type "%VMR_TMPLOG%" & popd & echo Prisma client FAILED & exit /b 1)
echo   Prisma client OK
call npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma > "%VMR_TMPLOG%" 2>&1
if errorlevel 1 (
  type "%VMR_TMPLOG%"
  echo Migrations FAILED - the SQLite DB has drifted from the migration history.
  echo Fix manually from backend: npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name change
  echo ^(this start script never auto-creates migrations^), then re-run run-windows.bat.
  popd
  exit /b 1
)
echo   Migrations OK
call npx prisma generate --schema=prisma/schema.sqlite.prisma > "%VMR_TMPLOG%" 2>&1
if errorlevel 1 (type "%VMR_TMPLOG%" & popd & echo Prisma client FAILED & exit /b 1)
call npx tsx src/seed.ts
if errorlevel 1 (popd & echo Seed FAILED & exit /b 1)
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

REM Agent binaries (optional, never fails the start)
where go >nul 2>&1
if errorlevel 1 (echo   Agent build skipped ^(Go not on PATH - start continues^)) else (call :BuildAgent)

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
goto :eof

:BuildAgent
pushd agent\supervisor
if not exist "..\dist" mkdir "..\dist" >nul 2>&1
set GOOS=linux
set GOARCH=amd64
call go build -o ..\dist\vmr-agent-linux-amd64 . >nul 2>&1
if errorlevel 1 goto BuildAgentFail
set GOARCH=arm64
call go build -o ..\dist\vmr-agent-linux-arm64 . >nul 2>&1
if errorlevel 1 goto BuildAgentFail
set GOOS=windows
set GOARCH=amd64
call go build -o ..\dist\vmr-agent-windows-amd64.exe . >nul 2>&1
if errorlevel 1 goto BuildAgentFail
set GOOS=
set GOARCH=
popd
rem 4. Win7 / Server 2008 R2 artifact: SEPARATE binary built with the legacy
rem    Go 1.20 toolchain (last Go whose PE headers Win7 loads; a modern-Go
rem    binary silently refuses to start there - the round-5 bricking class).
call :BuildAgentWin7
echo   Agent binaries OK ^(agent\dist^)
goto :eof
:BuildAgentWin7
if not exist "C:\tools\go-1.20.14\bin\go.exe" (
  echo   Win7 agent skipped ^(legacy Go not at C:\tools\go-1.20.14 - modern agent unaffected^)
  goto :eof
)
set VMRROOT=%CD%
set TMPBUILD=%TEMP%\vmr-agent-win7-%RANDOM%%RANDOM%
mkdir "%TMPBUILD%" >nul 2>&1
copy "agent\supervisor\*.go" "%TMPBUILD%\" >nul 2>&1
if exist "agent\supervisor\go.sum" copy "agent\supervisor\go.sum" "%TMPBUILD%\" >nul 2>&1
powershell -NoProfile -Command "(Get-Content 'agent\supervisor\go.mod' -Raw) -replace 'go 1\.[0-9.]+','go 1.20' -replace 'golang.org/x/sys v[0-9.]+','golang.org/x/sys v0.17.0' | Set-Content '%TMPBUILD%\go.mod' -NoNewline -Encoding ASCII" >nul 2>&1
pushd "%TMPBUILD%"
set GOOS=windows
set GOARCH=amd64
set GOFLAGS=-mod=mod
call "C:\tools\go-1.20.14\bin\go.exe" build -trimpath -ldflags "-s -w" -o "%VMRROOT%\agent\dist\vmr-agent-windows-amd64-win7.exe" . >nul 2>&1
if errorlevel 1 (
  echo   Win7 agent build failed ^(modern agent unaffected - start continues^)
) else (
  echo   Win7 agent OK ^(vmr-agent-windows-amd64-win7.exe, Go 1.20 build^)
)
set GOFLAGS=
set GOOS=
set GOARCH=
popd
rd /s /q "%TMPBUILD%" >nul 2>&1
set VMRROOT=
set TMPBUILD=
goto :eof
:BuildAgentFail
set GOOS=
set GOARCH=
popd
echo   Agent build skipped ^(Go build failed - start continues^)
goto :eof
