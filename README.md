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
### Development vs production boot modes

The launcher has two modes. **The default is a local development launcher and is NOT a production security boundary** — it uses compiled production *builds*, but `NODE_ENV` is not `production`, secrets may be defaults, and traffic may be plain HTTP. It prints a warning saying so on every start.

| | Default (dev) | `-Production` |
| --- | --- | --- |
| Command | `.\run-windows.ps1` / `run-windows.bat` | `.\run-windows.ps1 -Production` |
| `NODE_ENV` | not `production` | `production` |
| Origin pinning | `VMR_PUBLIC_URL` defaults to `http://localhost:3001` | must be an absolute **https** bare origin (`SERVER_URL` accepted as an alias) |
| Secrets | may be defaults | `JWT_SECRET` + `ENROLL_TOKEN_SECRET` required, non-default, non-placeholder |
| TLS | not required | `TLS_KEY_PATH` + `TLS_CERT_PATH` must point to existing files |
| Trust material | created on first run | `ca.crt`, `ca.key`, `commands.ed25519.json` must exist |
| On misconfiguration | starts (with a warning) | **refuses to start** with an actionable list, before installing, building, or launching anything |

Settings are read from your environment first, then `backend/.env` — matching dotenv, a pre-set variable is not overridden.

```powershell
REM Real production. Refuses to start until everything below is configured:
REM   VMR_PUBLIC_URL        absolute https:// origin, e.g. https://vmr.example.com
REM   JWT_SECRET            unique random value, 32+ chars
REM   ENROLL_TOKEN_SECRET   unique random value, 32+ chars
REM   TLS_KEY_PATH          path to an existing PEM private key
REM   TLS_CERT_PATH         path to an existing PEM certificate
REM   backend\data\pki      ca.crt + ca.key + commands.ed25519.json
powershell -ExecutionPolicy Bypass -File .\run-windows.ps1 -Production
```

What it does in **both** modes (all Windows-native):
1. `npm install` (root + backend + frontend) — no Linux
2. SQLite at `backend/prisma/dev.db` via `prisma/schema.sqlite.prisma` (no postgres, no docker)
3. `npx prisma migrate` + `npx tsx src/seed.ts` (default tenant + RBAC users + policies; CVE catalog is scanner-built only — no seeded vulns, no demo hosts)
4. `npx tsc` + `next build` (15 routes)
5. Starts **backend** `http://localhost:3001/health` and **frontend** `http://localhost:3000` in two new CMD windows

**Verify (in a new PowerShell):**
```powershell
Invoke-RestMethod http://localhost:3001/health | ConvertTo-Json
Invoke-RestMethod http://localhost:3001/api/v1/findings | Select-Object -ExpandProperty stats
# Logins: admin@vmr.local / Admin123!, analyst@vmr.local / Analyst123!, operator@vmr.local / Operator123!, auditor@vmr.local / Auditor123!, viewer@vmr.local / Viewer123!
```
**Stop:**
```bat
stop-windows.bat
REM or
powershell -File .\stop-windows.ps1
```

## Quick start — Docker (on-prem, Linux/macOS or Docker Desktop)
Two deployment modes, one file. `VMR_DEPLOY_MODE` is mapped straight to `NODE_ENV`, so there is no second switch to disagree with, and the production preflight (`backend/src/lib/deploy-contract.ts`, run by `node dist/main.js` before it listens) refuses to start a production deployment that is not actually one.

```bash
# DEVELOPMENT (default) — plain HTTP on loopback, NOT a production security boundary
VMR_DEPLOY_MODE=development docker compose up --build
# backend http://localhost:3001/health · console http://localhost:3000

# PRODUCTION — one public host, https everywhere, TLS provisioned, secrets generated
sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh
# or, by hand:
#   VMR_DEPLOY_MODE=production \
#   VMR_PUBLIC_URL=https://vmr.example.com:3001 \
#   VMR_CONSOLE_URL=https://vmr.example.com \
#   VMR_PUBLIC_API_URL=https://vmr.example.com:3001/api/v1 \
#   JWT_SECRET=... ENROLL_TOKEN_SECRET=... VAULT_MASTER_KEY=... WEBHOOK_SECRET=... \
#   TLS_CERT_PATH=/tls/vmr.crt TLS_KEY_PATH=/tls/vmr.key \
#   docker compose --profile full --profile tls up -d --build
```

**The deployment contract (one public origin, derived everywhere):**

| Variable | Meaning |
| --- | --- |
| `VMR_DEPLOY_MODE` | `development` (default) or `production`. Mapped to `NODE_ENV`. |
| `VMR_PUBLIC_URL` | the ONE public API origin. `SERVER_URL` is its legacy alias and gets the same value. Read by the agent origin advertisement, installer scripts, offline-bundle pinning and `/health`. |
| `VMR_CONSOLE_URL` | the browser-facing console origin. The CORS allow-list is derived from it, so it never has to be restated in `CORS_ORIGIN`. |
| `VMR_PUBLIC_API_URL` | the API base the console bakes **at build time**; must be exactly `<VMR_PUBLIC_URL>/api/v1`. |
| `JWT_SECRET`, `ENROLL_TOKEN_SECRET`, `VAULT_MASTER_KEY`, `WEBHOOK_SECRET` | generated by `setup-onprem.sh` (`openssl rand -hex 32`). No compose defaults — a shipped default, a `change_me` placeholder or a short value is refused. |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | **container** paths (`./tls` is bind-mounted at `/tls`). The certificate must be readable, match its key, be unexpired and cover the public host, or the boot is refused. |

The `tls` compose profile is the console's TLS terminator (nginx to frontend): the console container speaks plain HTTP, and a production deployment must publish it over https. `setup-onprem.sh` provisions the certificate with the operator host in its `subjectAltName` and health-checks the public origin with `curl --cacert` (never `-k`).

Verify a deployment:
```bash
curl --cacert ./tls/vmr.crt https://vmr.example.com:3001/health   # includes deploy.{mode,publicUrl,consoleUrl,apiBase,tls}
```
> On Windows without Docker, use the Windows section above. Docker Desktop on Windows needs WSL — this project does NOT require it.

Default logins (seed):
- admin@vmr.local / Admin123! (SuperAdmin)
- analyst@vmr.local / Analyst123! (Analyst)
- operator@vmr.local / Operator123! (Operator)
- auditor@vmr.local / Auditor123! (Auditor)
- viewer@vmr.local / Viewer123! (Viewer)

## API (on-prem)
- POST /api/v1/auth/login (MFA-aware: totpCode when enabled) / logout (token revoked)
- POST /api/v1/auth/mfa/setup → mfa/enable → mfa/disable
- POST /api/v1/auth/enroll-token (generate OTK) → POST /api/v1/auth/enroll {otk, csr} (alias POST /api/v1/enroll) → real X.509 device cert
- POST /api/v1/agents/:id/heartbeat?wait=25000 → commands[] (long-poll, sub-second push)
- POST /api/v1/agents/:id/inventory (triggers alias-correlation → findings + auto-remediation policy check)
- GET /api/v1/findings?kev=true&risk_min=90
- POST /api/v1/remediations {deviceId, action, params} → approve → schedule → result → verify (Ed25519-signed)
- POST /api/v1/users (SuperAdmin), /api/v1/policies, /api/v1/scans/trigger
- POST /api/v1/intel/import (multipart bundle, signature enforced in prod)
- GET /api/v1/audit (chainValid = real recompute), /api/v1/reports/compliance/pdf (real PDF)

## CLI (vmrctl)
```
node vmrctl.js login admin@vmr.local Admin123! [--json]
node vmrctl.js status | devices | findings --kev | audit 20 | users
node vmrctl.js enroll-token      # prints agent install one-liners
node vmrctl.js scan <deviceId> | remediate <deviceId> <findingId> | approve <taskId> | dispatch <taskId>
node vmrctl.js intel-import <bundle.json> [sig]    # import offline CVE bundle (SuperAdmin)
```

## Realtime & HA
- Command dispatch is **realtime**: agents long-poll `heartbeat?wait=25000`; approve/dispatch/scan-trigger **push** to connected agents instantly (~1ms measured; worst case one 60s cycle).
- **Redis optional**: set `REDIS_URL` and token-blacklist/rate-limits move to Redis (multi-instance safe). Without it → in-memory (single instance).
- **HA**: run N backend replicas behind a reverse proxy (nginx/traefik) with sticky-free LB; DB is the source of truth; with Redis profile enabled the blacklist/rate-limits are shared. `docker compose --profile full up` adds Redis/NATS/MinIO (NATS is reserved/unwired — no backend client; realtime stays Redis pub/sub + file-journal).
- HTTPS: set `TLS_KEY_PATH`/`TLS_CERT_PATH` env → backend serves TLS natively.

## Agent
Single Go binary — **zero dependencies** (no Python, no runtime). Native collectors for OS/packages/ports/services. Auto-enrolls with real X.509 cert on first boot, auto-installs trivy + osquery in background, auto-starts as systemd/Windows service on boot.

```bash
# Build
go build -o vmr-agent-linux-amd64 ./agent/supervisor
# Or on Windows:
go build -o vmr-agent.exe ./agent/supervisor

# Run (auto-enrolls with token)
./vmr-agent -config config.json
# Or one-liner:
./vmr-agent -server https://vmr.example.com:3001 -token ENROLL_TOKEN
# The origin comes from the deployment contract (VMR_PUBLIC_URL) on every
# installer/enroll-token the backend generates; a plain http origin is only valid
# for the local development deployment, and production refuses to hand one out.
```

Real execution: Windows `wusa/winget/reg/netsh/sc`, Linux `apt/dnf/systemctl/ufw`. Ed25519 fail-closed command verification, offline file-queue, 6h periodic scan + long-poll heartbeat. See `agent/README.md`.

### Posture auditing (Lynis + Apotrope)
Configuration-hardening audits complement CVE scanning: **Lynis** (Linux/macOS) runs daily + on demand and reports its hardening index; **Apotrope** (Windows 10 21H2+/11, MIT) scores CIS controls 0-100. Both tools are distributed from the server mirror (`agent/dist/posture/`, sha-pinned — `scripts/sync-posture.ps1`), run **read-only**, and only their machine-readable reports are ingested (`POST /api/v1/agents/:id/posture`). Findings (test/CIS ids, severities, fix text) live on the device detail page's **Security posture** card with a "Run audit now" button. The platform never executes the auditors' own fix commands; out-of-scope OS builds (Win7, Win10 <21H2) report an explicit skip. Ingestion gate: platform setting `posture_auto_audit` (default on).

## Tests — T01–T10 (PFE Gap Closure)

Matrix exécutée dans `backend/tests/e2e/t01-t10.e2e.test.ts` (10/10, single file, supertest + bearer helpers):

- **T01 Linux detection** — `openssl 3.0.2` → `CVE-2099-00463` (reserved test fixture, formerly cited as CVE-2024-4603) KEV 9.8
- **T02 Windows detection** — `KB5034441` via `trivy fixed`
- **T03 Priorisation** — `risk ≥90` + `slaDue 1d` (KEV)
- **T04/T05 Patch** — `pkg_update`/`patch_install` → `success` + version bump
- **T06 Post-check** — `disk/connectivity` ok → `checks` + `audit`
- **T07 Rescan** — `POST /scans/trigger` + re-inventory sans vuln → finding disparaît
- **T08 Échec precheck** — `freeDiskMb=10` → `423` + `precheck.failed`
- **T09 2-approvals** — KEV crit 4 → 1st `pending_approval`, 2nd `scheduled`
- **T10 Rollback** — `POST /:id/rollback` → `rolled_back` + version revert

```bash
# Backend e2e (exigé 10/10)
npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --reporter=verbose
npm --prefix backend run test:e2e

# Full suite
npx vitest run --reporter=verbose

# Frontend smoke (Playwright, login → findings → remediate → audit CHAIN VALID)
npx playwright test frontend/tests/e2e.spec.ts
```

### Live E2E smoke (Windows) — `backend/e2e-test.ps1`

A separate **live-server** smoke (it boots `node dist/main.js`, enrolls a device, drives a real
remediation, then deletes the device). It is not part of vitest.

```powershell
.\stop-windows.ps1                                   # :3001 must be free
powershell -NoProfile -ExecutionPolicy Bypass -File backend\e2e-test.ps1
```

- **Trust the exit code, not the printed line.** `0` = every declared step ran and passed,
  `1` = a step, an assertion or an error record failed, `2` = aborted before it could judge
  (migration drift, failed build, `:3001` already owned, refused test-only switch). The
  machine-readable line is `E2E_EXIT_STATUS: pass=.. fail=.. errors=.. missing=.. exit=..`.
- An errored step is a **counted** failure, an unclaimed error record is a **counted** error, and
  a declared step that never ran is reported as missing — a run can no longer print
  "36 passed, 0 failed" over a failure, and `errors`/`missing` are in the result even when
  `fail` is 0.
- Preflight: it refuses to run against a database that is behind the migration history
  (that failure otherwise shows up as a misleading `401 Invalid credentials`), and it never
  migrates.
- One owner: the smoke builds with `scripts\rebuild.ps1 -BuildOnly` (build only, starts
  nothing) and then starts, tests and stops exactly one backend process.

Its contract is tested behaviourally by `backend\e2e-test.contract.test.ps1` (Pester, ~12 min,
needs the ports free):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Pester -Script backend\e2e-test.contract.test.ps1 -EnableExit"
```

Screenshots dans `docs/rapport-pfe/rapport.md` (`screenshots/*.jpg` ; les captures before/after T01 n'ont volontairement pas été prises — voir §23).

## Docs
- Spec: `docs/superpowers/specs/2026-08-28-vmr-platform-design.md`
- Plan: `docs/superpowers/plans/2026-09-02-pfe-gap-closure.md`
- Install (on-prem + Windows sqlite): `docs/install.md`
- Runbook (exploitation + RBAC): `docs/runbook.md`
- Rapport PFE (§14-24, lab schema, benchmark, playbooks, T01-T10): `docs/rapport-pfe/rapport.md`
- Playbooks (idempotence proof + .sig): `docs/playbooks/{windows_patch,linux_patch,app_update,rollback,precheck,postcheck}.md`
- Benchmark OSS §15: `docs/benchmark-oss.md`
- Soutenance bundle: `frontend/tests/e2e.spec.ts` + `backend/package.json:test:e2e`
