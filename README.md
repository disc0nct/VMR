# VMR — Vulnerability Management & Remediation Platform (On-Prem)

**Single-tenant, air-gapped capable, mTLS + RBAC + hash-chained audit. Hybrid design docs in `docs/superpowers/specs/`.**
**Windows-native — no WSL, no Linux, no Docker required (SQLite fallback).**

## Quick start — Windows (no WSL, no Docker) — RECOMMENDED FOR WINDOWS
**You are on Windows. All commands below are Windows-native (PowerShell or CMD). No WSL/Linux.**

```bat
REM Option 1: Double-click (CMD)
run-windows.bat

REM Option 2: PowerShell (recommended, shows health check)
powershell -ExecutionPolicy Bypass -File .\run-windows.ps1
```
What it does (all Windows-native):
1. `npm install` (root + backend + frontend) — no Linux
2. SQLite at `backend/prisma/dev.db` via `prisma/schema.sqlite.prisma` (no postgres, no docker)
3. `npx prisma migrate` + `npx tsx src/seed.ts` (creates default tenant + 3 devices + 4 CVEs)
4. `npx tsc` + `next build` (7 routes)
5. Starts **backend** `http://localhost:3001/health` and **frontend** `http://localhost:3000` in two new CMD windows

**Verify (in a new PowerShell):**
```powershell
Invoke-RestMethod http://localhost:3001/health | ConvertTo-Json
Invoke-RestMethod http://localhost:3001/api/v1/findings | Select-Object -ExpandProperty stats
# Login: admin@vmr.local / Admin123!  (also analyst/operator/auditor/viewer)
python agent/collector/collect.py   # Windows collector — no Linux
```
**Stop:**
```bat
stop-windows.bat
REM or
powershell -File .\stop-windows.ps1
```

## Quick start — Docker (on-prem, Linux/macOS or Docker Desktop)
```bash
docker compose up --build
# backend http://localhost:3001/health
# frontend http://localhost:3000
# minio http://localhost:9001 (vmr / vmrminio123)
# nats http://localhost:8222
```
> On Windows without Docker, use the Windows section above. Docker Desktop on Windows needs WSL — this project does NOT require it.

Default logins (seed):
- admin@vmr.local / Admin123! (SuperAdmin)
- analyst@vmr.local / Analyst123! (Analyst)
- operator@vmr.local / Operator123! (Operator)

## API (on-prem)
- POST /api/v1/auth/login
- POST /api/v1/enroll-token (generate OTK) → POST /api/v1/enroll {otk, csr}
- POST /api/v1/agents/:id/heartbeat → commands[]
- POST /api/v1/agents/:id/inventory
- GET /api/v1/findings?kev=true&risk_min=90
- POST /api/v1/remediations {deviceId, action, params} → approve → schedule → result → verify
- POST /api/v1/intel/import (multipart bundle) — offline CVE bundle

## Agent
See `agent/README.md`. Collector: `python3 agent/collector/collect.py` . Supervisor: `go run ./agent/supervisor --config config.json`

## Docs
- Spec: `docs/superpowers/specs/2026-08-28-vmr-platform-design.md`
- Plan: `docs/superpowers/plans/` (next)
