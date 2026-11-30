# Deployment

How VMR runs: two boot modes (Windows-native or Docker), the scripts around
them, ports, and the production contract. Frontend notes: [`frontend/README.md`](frontend/README.md).

## Windows launcher — `run-windows.ps1` (with `run-windows.bat` as forwarder)

```
powershell -ExecutionPolicy Bypass -File .\run-windows.ps1            # dev (default)
powershell -ExecutionPolicy Bypass -File .\run-windows.ps1 -Production
```

**Local development mode (default).** Runs the compiled production *builds*
(`node dist/main.js` + `next start`) but **`NODE_ENV` is NOT `production`** —
it prints a prominent "DEVELOPMENT MODE — NOT A PRODUCTION SECURITY
BOUNDARY" warning, and pins `VMR_PUBLIC_URL=http://localhost:3001` when unset.
Secrets may be defaults; traffic is plain HTTP. Never describe the default
launcher as production-secure.

**`-Production` mode.** Sets `NODE_ENV=production` and **refuses to start
(before any npm install, before any build, before launching anything)**
unless:

- `VMR_PUBLIC_URL` is an absolute **https** bare origin (no path/query/fragment/credentials); `SERVER_URL` is accepted as an alias and promoted
- `JWT_SECRET` + `ENROLL_TOKEN_SECRET` are set, non-default, not `change_me` placeholders, ≥16 chars
- `TLS_KEY_PATH` + `TLS_CERT_PATH` point to existing files
- the trust dir has `ca.crt`/`ca.key`/`commands.ed25519.json`

Settings are read from the environment first, then `backend/.env` (pre-set
variables are not overridden). The backend deployment contract additionally
requires `VAULT_MASTER_KEY` and validates any authoritative `VAULT_KEYS` ring
before listening; the launcher gate above does not yet validate the ring, so a
ring error surfaces at backend boot rather than before install/build. Static
contract check: `scripts/check-run-windows-contract.ps1`.

**Stopping** — `.\stop-windows.ps1` (defaults to ports 3000, 3001): exits 0
only when the ports are actually free, naming any holder still left.

**Rebuilding after code changes** — `scripts\rebuild.ps1` (build first,
restart only on success, health-check; `-BuildOnly` when the caller owns the
process). A running `node dist/main.js` serves STALE code until rebuilt.

**Ports** — backend `:3001` (HTTP, or HTTPS when `TLS_CERT_PATH`/`TLS_KEY_PATH`
are set — the same port serves both), console `:3000`.

**Health checks** — backend `/health` (served over the TLS scheme when
TLS is configured); the console's honest readiness probe is `GET /login`.

**Node floor** — `>=22.19.0` (root `engines`; images `node:22.19-alpine`),
because `undici` 8 declares `engines.node >= 22.19.0` and the backend imports
it at runtime. `run-windows.ps1` refuses older runtimes before installing.

## Docker — `docker-compose.yml`

Boot order: `postgres(healthy) → migrate(exit 0) → backend(healthy) → frontend(healthy) → console-tls`.

| Service | Profile | Port(s) | Notes |
|---|---|---|---|
| `postgres` | — | `127.0.0.1:5432` | loopback only; `postgres:16-alpine` |
| `redis` | `full` | `127.0.0.1:6379` | optional cache (revocations/rate-limits/vault) and cross-instance realtime fan-out; `requirepass` when `REDIS_PASSWORD` set |
| `minio` | `full` | console `127.0.0.1:9001` | S3 API `:9000` not published (override to change) |
| `migrate` | — | — | one-shot; backend waits on `service_completed_successfully` |
| `backend` | — | `3001:3001` | HTTP or HTTPS on the same port per TLS |
| `frontend` | — | `3000:3000` | readiness = `GET /login` 200 |
| `console-tls` | `tls` | `443` | nginx → frontend, publishes `./tls` |
| `awx` + `awx-db` + `awx-redis` | `awx` | `127.0.0.1:8052` | lab orchestrator |

**Profiles** — `docker compose up --build` (pg + backend + frontend).
`--profile full` adds Redis/MinIO (shared cache/realtime fan-out and evidence).
`--profile tls` adds the console TLS terminator (required in production).
`--profile awx` adds the AWX orchestrator. The lab network is `lab/docker-compose.lab.yml` with
`--profile lab-full`.

**The deployment contract (P1 Task 33)** — every public URL comes from ONE
operator input set: `VMR_DEPLOY_MODE` (maps straight to `NODE_ENV`),
`VMR_PUBLIC_URL` (the one public API origin; `SERVER_URL` legacy alias),
`VMR_CONSOLE_URL` (browser-facing console; drives CORS),
`VMR_PUBLIC_API_URL` (what the console bakes at build; must be
`<VMR_PUBLIC_URL>/api/v1` — the backend refuses mismatches),
`JWT_SECRET` / `ENROLL_TOKEN_SECRET` / `VAULT_MASTER_KEY` / `WEBHOOK_SECRET`,
`VAULT_KEYS` + `VAULT_ACTIVE_KEY_ID` when a ring is configured, and the TLS
paths. **Production refuses to boot** on: shipped/placeholder secrets and short
JWT/enrollment secrets, non-absolute or plain-http public origin, missing or
mismatched TLS, a missing `VAULT_MASTER_KEY`, an invalid authoritative
`VAULT_KEYS` ring (including production repeated-byte keys), or an enabled
webhook without its signing secret. When a durable database and Redis are both
configured, vault cache outages fail closed rather than falling back to
process-local plaintext.
Only `frontend` and `backend` are published off-host; everything else binds
loopback or not at all. See [`backend/src/lib/deploy-contract.ts`](../backend/src/lib/deploy-contract.ts).

### Optional Ask AI deployment fallback

Console/vault-managed personal/team credentials are the supported AI path.
Optional `VMR_AI_*` values are a deployment-managed fallback after enabled
personal/team rows; they do not change the production-precondition table above.
Compose forwards the following to `backend` only:

- `VMR_AI_DISABLED`, `VMR_AI_PROVIDER`, `VMR_AI_BASE_URL`,
  `VMR_AI_NETWORK_MODE`, `VMR_AI_MODEL`, `VMR_AI_API_KEY`;
- `VMR_AI_ALLOW_LOCAL_EGRESS`, `VMR_AI_LOCAL_ORIGINS`,
  `VMR_AI_EGRESS_ALLOWLIST`, `VMR_AI_TIMEOUT_MS`,
  `VMR_AI_MAX_RESPONSE_BYTES`;
- reserved `VMR_AI_MAX_OUTPUT_TOKENS`, `VMR_AI_USER_REQUESTS_PER_MIN`, and
  `VMR_AI_TENANT_MAX_CONCURRENT` (forwarded for compatibility, not read by the
  current server).

Unset values resolve empty. No AI value is a mandatory production secret, no
launcher refusal was added, no `NEXT_PUBLIC_AI_*` flag exists, and Compose starts
no Ollama/vLLM/LM Studio/NIM/model-server service. The backend still requires the
existing `VAULT_MASTER_KEY` production precondition. Optional `VAULT_KEYS` and
`VAULT_ACTIVE_KEY_ID` are also forwarded to the backend and validated only when
configured.

`scripts/production-deployment-contract.test.mjs` resolves the real Compose
service environments and asserts optional AI/ring forwarding separately from
mandatory production secrets. `backend/tests/op031-env-example.test.ts` checks
the shipped env contract and the exact operator kill-switch value.

## `setup-onprem.sh` (Linux Mint 22 / Ubuntu 24.04 / Debian 12)

```
sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh   # full auto, PRODUCTION
sudo bash setup-onprem.sh --dev        # development loopback, NOT production
sudo bash setup-onprem.sh --dry-run    # print plan, change nothing
```

Steps (from the script header): install tooling + Docker Engine → clone/use
the repo → write production env (randomized secrets, `chmod 600`) → derive ONE
deployment contract from `VMR_PUBLIC_HOST` → provision TLS → build & start the
stack via compose → run the one-shot migration + seed → create the MinIO
evidence bucket → verify `/health` and the console over HTTPS with the
certificate validated against the provisioned CA → print URLs + default
logins. Re-runs are upgrades, not re-provisions (`VMR_UPGRADE_ACK=upgrade` /
`destructive`). An acknowledged upgrade preserves recognized secret values but
**rewrites** `.env`, `backend/.env`, and `frontend/.env`; arbitrary manual keys
are not retained. Prefer durable console/vault AI configuration, and reapply any
intentional environment-only AI fallback or vault-ring override through the
protected deployment process after the installer finishes.

See [`docs/install.md`](install.md) for the operator-facing install runbook.
