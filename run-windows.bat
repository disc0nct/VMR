@echo off
REM VMR - Windows Native Run (no Docker, no WSL, no Linux)
REM Requires: Node 20+, Python 3.10+ (for agent collector), Git
REM All data stored locally in backend/prisma/dev.db (SQLite) + backend/data/evidence

echo === VMR Windows Native Start ===
echo [1/5] Checking Node and Python...
node --version || (echo Node not found - install Node 20+ from https://nodejs.org && exit /b 1)
python --version || python3 --version || (echo Python not found - install Python 3.10+ from https://python.org && exit /b 1)

echo [2/5] Installing dependencies (root + backend + frontend)...
call npm install
if errorlevel 1 exit /b 1
call npm --prefix backend install
if errorlevel 1 exit /b 1
call npm --prefix frontend install
if errorlevel 1 exit /b 1

echo [3/5] Setting up SQLite DB (docker-free, Windows native)...
REM Use SQLite for Windows (no postgres, no docker). File at backend/prisma/dev.db
REM If you have Docker Desktop, you can instead use: docker compose up --build
pushd backend
call npx prisma generate --schema=prisma/schema.sqlite.prisma
call npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name init --skip-seed
call npx prisma generate --schema=prisma/schema.sqlite.prisma
call npx tsx src/seed.ts
if errorlevel 1 echo Seed warning - DB may already be seeded
popd

echo [4/5] Building backend and frontend...
pushd backend
call npx tsc -p tsconfig.json
popd
pushd frontend
call npm run build
popd

echo [5/5] Starting VMR (two windows will open)...
echo    Backend:  http://localhost:3001/health  and  http://localhost:3001/api/v1/health
echo    Frontend: http://localhost:3000
echo    Login:    admin@vmr.local / Admin123!  (also analyst/operator/auditor/viewer)
echo.
echo Opening backend in new window...
start "VMR Backend" cmd /k "cd backend && npm run dev"
timeout /t 3 /nobreak >nul
echo Opening frontend in new window...
start "VMR Frontend" cmd /k "cd frontend && npm run dev"

echo.
echo === VMR Running on Windows (no WSL) ===
echo Backend logs in "VMR Backend" window, Frontend logs in "VMR Frontend" window.
echo Test: curl http://localhost:3001/health  or open http://localhost:3000
echo Agent: python agent/collector/collect.py
echo Stop: close both windows or run stop-windows.bat
pause
