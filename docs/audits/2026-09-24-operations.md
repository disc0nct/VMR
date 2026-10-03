# VMR Production-Readiness Operations Audit

**COMPLETE — read-only operations/configuration/CI audit; Task 11 canonical triage integrated.**
**Campaign:** VMR Production-Readiness Audit
**Worktree:** `C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness`
**Audit date:** 2026-09-24
**Integration status:** Evidence document complete; source/configuration files were not changed.

This is the tracked operations-lane evidence record. Candidate IDs use the requested `OP-C###` form; Task 11 has normalized the non-merged candidates to `OP-###` and records the two cross-lane aliases in the canonical ledger. No secret values, bearer tokens, enrollment tokens, private-key contents, or live environment-file contents are reproduced here.

## 1. Scope and evidence rules

The following lane requirements were read before analysis:

- `.superpowers/sdd/2026-09-24-production-readiness-audit/task-9-brief.md`
- `AGENTS.md` in the worktree and the primary checkout
- `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md` (approved design)
- `docs/superpowers/plans/2026-09-24-production-readiness-audit.md` (approved implementation plan)
- `docs/audits/2026-09-24-baseline.md`
- `docs/audits/2026-09-24-production-readiness-findings.md` (including BE-001 and BE-002)

All files explicitly listed in the Task 9 brief were read: CI workflow, root and workspace manifests, root lockfile, Go module, Compose file, Playwright configuration, all Windows run/stop/rebuild/build-agent scripts, the Windows E2E script, backend environment example, README, and AGENTS. I additionally inspected the executable/configuration files needed to prove the requested operations claims: `setup-onprem.sh`, both Dockerfiles, Prisma schemas and migrations, root/backend/frontend Vitest configs, test database bootstrap, backup/restore/chain-check scripts, `main.ts`, Prisma/DB/seed/vault/network helpers, `.gitignore`, the shared package manifest, the Playwright spec, the agent README, `vmrctl.js`, `docs/install.md`, and `docs/runbook.md`.

The root lockfile is 13,581 lines and lockfile v3. It was structurally parsed and its workspace sections, direct dependency entries, engine declarations, and deprecation markers were inspected. The root lock is internally synchronized with the manifests; the Docker build issue is that the Docker contexts do not consume it.

### Read-only checks performed

- `git status --short --untracked-files=all`: clean before the scratch report was written.
- `npm audit --package-lock-only --json`: exit 0; zero current npm advisories.
- `npm ls --depth=0 --json` and workspace listing: no missing direct dependency reported by npm.
- PowerShell parser checks for all seven lane scripts: `run-windows.ps1`, `stop-windows.ps1`, `scripts/rebuild.ps1`, `scripts/build-agents.ps1`, `backend/e2e-test.ps1`, `backend/scripts/backup-windows.ps1`, and `backend/scripts/restore-windows.ps1`: all parsed successfully under the available PowerShell runtime.
- `git check-ignore --no-index` against the malformed visual-artifact patterns: none matched, confirming the ignore-file defect below.
- Safe live `GET /health`: returned HTTP success with `status=ok`; the response had no database/readiness field. No authenticated mutation or service lifecycle command was run.
- Docker was not installed in the audit environment, so Compose behavior was proven statically and is explicitly marked where live confirmation was unavailable.

## Docker-unavailable limitation

Docker and Docker Compose were unavailable in the audit environment. The lane therefore did **not** run `docker compose config`, build either image, start or exec a container, apply migrations in a container, inspect a rendered Compose deployment, scan container ports, or exercise an image/volume lifecycle. All Docker, Compose, and `setup-onprem.sh` evidence in this document is static evidence from the checked-in files. It supports claims about configuration drift, declared environment values, published-port syntax, migration commands, and image build inputs; it does not prove actual image build success, host/LAN reachability, restart-loop behavior, certificate behavior, or stale-volume behavior. The anonymous-volume candidate remains rejected below because Docker was unavailable for a lifecycle proof. A later environment with Docker should run the documented disposable Compose/deployment checks before promoting any Docker-runtime conclusion.

## 2. Full command and configuration coverage matrix

| Contract | Executable behavior inspected | Documentation/package/CI comparison | Result |
| --- | --- | --- | --- |
| Windows install/start | `run-windows.ps1:43-47,62-117,178-207`; `run-windows.bat:27-101` use one root install, SQLite migration, seed, builds, then visible CMD windows. | `AGENTS.md:10-13`, `README.md:16-34`, and `docs/install.md:21-41` describe the same broad flow, but the two launchers differ in health/exit behavior. | Partially aligned; see OP-C017 and OP-C021. |
| Root install | Root `package.json:6-19` defines workspaces; CI uses root `npm ci` at `.github/workflows/ci.yml:14-21`. | Dockerfiles use subdirectory contexts and unlocked `npm install`; see OP-C010. | CI contract aligned; Docker contract not aligned. |
| Prisma generation | Windows scripts explicitly select `prisma/schema.sqlite.prisma`; Docker explicitly selects `prisma/schema.prisma`. | `backend/package.json:13-14` and `.github/workflows/ci.yml:23-24,80-81` use the default schema; `AGENTS.md:25` and the approved plan's historical wording are also stale. | Provider drift; see OP-C005. |
| Migration | Windows uses SQLite `migrate deploy`; setup/Docker use the default PostgreSQL schema. | The only migration history is SQLite-locked and contains SQLite SQL; see OP-C002. | PostgreSQL production path is not deployable as written. |
| Seed | `backend/src/seed.ts:6-11` skips and exits 0 if DB is unavailable; `backend/src/seed.ts:114-117` seeds no CVEs. | CI and setup call seed without a guaranteed DB; setup comments still say CVE reference data. | False-success and documentation drift; see OP-C001, OP-C006, OP-C021. |
| Backend build | Windows/rebuild run `tsc -p tsconfig.json`; Docker builds it. | The normal backend CI job typechecks/tests without an emit, while the E2E job runs `npm run build` at `.github/workflows/ci.yml:85`, mapped to `backend/package.json:8`. | CI has an E2E production emit; the normal backend job's missing emit is separate, and the E2E bootstrap defect is OP-C006. |
| Frontend build | `npm run build` / `next build` is used by Windows, rebuild, Docker, and CI. | README route counts and docs are stale; current baseline build classified 17 app routes. | Build contract aligned; route documentation drift in OP-C021. |
| Backend tests | Root/backend/frontend configs keep `fileParallelism: false`; backend global setup copies `dev.db` to `test.db`. | `.github/workflows/ci.yml:28` runs the complete backend suite and `backend/vitest.config.js:39` includes the T01-T10 E2E file; ignored fixture dependence is already BE-002. | T01-T10 is already included in the full suite; isolation/hermeticity concerns remain BE-002 and OP-C006. |
| Playwright | `playwright.config.ts:7-17` pins test directory, one worker, timeout/retries, and base URL; frontend Vitest excludes Playwright. | CI invokes the configured smoke, but does not provision an isolated database or deterministic DB/MSU and audit/remediation fixtures. | Configuration is coherent; the browser smoke is an additional gate, not a complete release gate; see OP-C006. |
| Windows stop | `stop-windows.ps1:2-14` and `stop-windows.bat:3-10` target port owners/watchers. | Neither verifies final port release; scripts catch/ignore several failures. | Operational fragility; see OP-C017. |
| Rebuild | `scripts/rebuild.ps1:77-108` builds first and restarts only after each side's build succeeds. | It uses a fixed two-second stop delay and does not atomically rebuild both sides. | Per-side rule is correct; readiness/partial-stack behavior is noted in OP-C017. |
| Agent builds | CI builds Linux/Windows amd64; Windows launchers build extra flavors; `build-agents.ps1` verifies four flavors. | Go floors disagree across `go.mod`, CI, PS/BAT, AGENTS, and install docs; see OP-C021. | CI and operator scripts do not share one documented build contract. |
| Health/readiness | `/health` and `/api/v1/health` are process/cache checks; `/health` does not test the database. | CI, setup, README, and runbook use these endpoints as deployment readiness. | False-green risk; see OP-C001. |
| Docker production boot | Compose sets `NODE_ENV=production` but provides development secret/TLS defaults. | README/install describe plain-HTTP/default startup; setup defaults to plain HTTP. | Documented default cannot boot; see OP-C003 and OP-C004. |
| Backup/restore | Backup is non-mutating only with a working preview path; restore copies in place. | Install/runbook promise `-WhatIf`, seven complete backups, and a chain-check gate. | Preview/atomicity/exit defects; see OP-C015, OP-C016, OP-C014. |
| Generated artifacts | Most build/database/env paths are ignored, but `.gitignore:46-52` contains mixed UTF-8/UTF-16/NUL data. | Intended visual-artifact patterns do not match. | Confirmed ignore defect; see OP-C019. |
| Dependencies/build warnings | Lockfile has deprecation markers and an engine floor above the declared Node floor. | Docker images and docs still claim Node 20; CI currently uses Node 24. | Node floor issue OP-C011; deprecation-only claims rejected below. |
| Production secrets and boot | `backend/src/main.ts:549-575` refuses default JWT/enroll secrets and requires TLS files; `backend/src/seed.ts:6-11` treats an unavailable database as a successful no-op. | `docker-compose.yml:53-76` and `setup-onprem.sh:178-216` do not provision every production-only vault/webhook secret and do not make the default documented mode bootable. | Fail-open readiness and incomplete production secret provisioning; see OP-C001, OP-C003, OP-C009. |
| CORS, scheme, and environment precedence | `backend/src/main.ts:560-575,596-601` derives HTTPS/CORS behavior from mixed environment values; `backend/src/lib/net.ts:74-115` derives network URLs separately. | `backend/.env.example:14-16`; `frontend/.env.example:3-8`; `README.md:78`; `docs/install.md:76-81`; Compose/setup values are not derived from one public URL source. | Protocol, host, CORS, certificate, and agent URL wiring can drift; see OP-C004. |
| SQLite/PostgreSQL duality | `backend/prisma/schema.sqlite.prisma:5-8` and `backend/prisma/schema.prisma:5-8` declare different providers; `AGENTS.md:16-21` documents the dual schema and JSON representation. | Package/CI default-schema selection and the single migration history are not provider-specific. | Static schema parity is not migration compatibility; see OP-C002 and OP-C005. |
| Migration lock, backups, and restore | `backend/prisma/migrations/migration_lock.toml:1-3` locks the history to SQLite; `backend/scripts/backup-windows.ps1:19-35,56-95` and `backend/scripts/restore-windows.ps1:56-118` implement the Windows backup/restore path. | `docs/install.md:158-164` and `docs/runbook.md:147-152` promise preview, retention, and integrity gates not consistently implemented. | See OP-C002, OP-C014, OP-C015, and OP-C016. |
| Test isolation and E2E lifecycle | `backend/tests/global-setup-isolated-db.mjs:19-49` copies `dev.db` to `test.db`; `AGENTS.md:30-33` makes that isolation load-bearing. | `.github/workflows/ci.yml:67-104` does not provision the same database/fixture lifecycle; `backend/e2e-test.ps1:5-11,18-25,36-45,212-251` has no guaranteed outer cleanup. | Known BE-002 is not duplicated; CI/live-process consequences are OP-C006 and OP-C013. |
| Windows process and exit contracts | `run-windows.ps1:178-207`, `stop-windows.ps1:1-14`, and `scripts/rebuild.ps1:77-108` implement start/stop/rebuild; `backend/e2e-test.ps1:1,15-16,251` does not convert failed assertions to a failing process result. | The BAT launcher, README, and install/runbook describe a stronger success/cleanup contract than the scripts enforce. | See OP-C012, OP-C013, OP-C015, and OP-C017. |
| Encoding, path quoting, and generated artifacts | The seven lane PowerShell scripts parse successfully; `.gitignore:46-52` contains the confirmed mixed-encoding/NUL defect. | Path quoting and normal UTF-8 source handling were inspected, but no reproducible PowerShell 5.1 parse or source corruption failure was found beyond OP-C019. | See OP-C019; the unsupported encoding hypotheses remain rejected/non-promoted. |

## 3. Operations candidate findings (Task 11 triage recorded below)

The following 21 `OP-C###` entries are complete evidence candidates from the read-only operations lane. Task 11 maps the non-merged candidates to `OP-002`–`OP-005` and `OP-007`–`OP-021`; `OP-C001` and `OP-C006` are explicit aliases in the canonical ledger.

### OP-C001 — Production database outage falls open while health remains green

- **Severity:** P1
- **Exact file and line:** `backend/src/lib/prisma.ts:6-30,35-45`; `backend/src/lib/db.ts:19-30`; `backend/src/main.ts:128-132,549-575`; `backend/src/seed.ts:6-11`.
- **Affected user or operational flow:** Starting or operating the backend with a missing/unreachable database, then relying on `/health`, deployment automation, or seed status to decide whether the stack is usable.
- **Reproduction or static proof:** Prisma initialization/connect failure is caught and converted to an in-memory fallback. `withDb()` deliberately invokes its fallback when the database is unavailable or a query fails. The production guard checks only JWT/enroll secrets, TLS files, and a public URL; it never requires a successful database connection. Both health handlers return a success-shaped response without a database/readiness check. `seed.ts` prints a warning and exits 0 when the database is unavailable. A safe live health read returned `status=ok` but no database or readiness field; that observation is not a claim that the current database is down, but it demonstrates the response cannot express database readiness.
- **Root cause:** A demo-mode memory fallback is not gated by `NODE_ENV`; the health contract is liveness-only; seed treats an unavailable production database as a successful no-op.
- **Blast radius:** Production deployments can advertise ready while affected reads/writes use volatile fallback state, lose persistence, fork/truncate the in-memory audit chain, or make setup/CI report success without a seeded database. The impact is limited to paths that use the fallback; it is not proof that every write route fails identically.
- **Recommended fix:** Make production boot fail unless a configured database is reachable and migrated, or require an explicit, loudly logged non-production memory-fallback flag. Split liveness from readiness: `/live` may remain process-only, while `/ready` must check the database and return non-2xx when unavailable. Make seed return nonzero when a requested production seed cannot reach its database.
- **Regression test strategy:** In an isolated process with `NODE_ENV=production` and an unreachable database, assert nonzero exit/no listener and readiness failure. Then stop the database after a valid boot and assert the readiness endpoint fails and a write returns the documented database-unavailable response. Repeat with a valid isolated DB and confirm a 200 readiness response.

### OP-C002 — The only migration history is SQLite-locked but is deployed to PostgreSQL

- **Severity:** P1
- **Exact file and line:** `backend/prisma/migrations/migration_lock.toml:1-3`; `backend/prisma/schema.sqlite.prisma:5-8`; `backend/prisma/schema.prisma:5-8`; `backend/prisma/migrations/20260902000350_init/migration.sql:1-35`; `backend/prisma/migrations/20260828190810_init/migration.sql:1-248`; `setup-onprem.sh:288-300`; `backend/Dockerfile:20-25`; `docker-compose.yml:53-58`; `docs/install.md:70-74`.
- **Affected user or operational flow:** Fresh PostgreSQL installation, PostgreSQL upgrades, and the Docker production migration/seed sequence.
- **Reproduction or static proof:** The migration lock explicitly says `provider = "sqlite"`. The migration SQL contains SQLite-only `PRAGMA` statements, `DATETIME`, and SQLite-shaped `REAL`/index definitions. There is no separate PostgreSQL migration directory. The Docker image generates a PostgreSQL Prisma client, while setup and Docker run `prisma migrate deploy` against the same migration directory. A read-only `npx prisma migrate diff --from-schema-datamodel prisma/schema.sqlite.prisma --to-schema-datamodel prisma/schema.prisma --script` probe exited 1 in Prisma's schema engine with an `AddPrimaryKey on SQLite` internal error; that probe is supplemental, while the SQL and lock mismatch are direct proof.
- **Root cause:** One SQLite-generated migration history is being treated as a portable history for a different provider. Source-schema parity is tested, but migration SQL/provider compatibility is not part of `pg-parity.test.ts` (`backend/src/lib/pg-parity.test.ts:5-14,26-54`).
- **Blast radius:** A clean PostgreSQL deployment can fail before the application is usable; an upgrade can fail or require manual database repair. The static parity suite can pass while the production database remains unmigrated.
- **Recommended fix:** Maintain provider-specific migration histories or a provider-aware migration runner, generate and review PostgreSQL migrations against `schema.prisma`, and pass an explicit migration path/schema in Docker/setup. Add a disposable PostgreSQL migration gate rather than treating the SQLite lock as portable.
- **Regression test strategy:** From an empty disposable PostgreSQL volume, run the documented production deploy/seed path and assert all tables, indexes, and native JSON columns exist; then run an upgrade migration and assert the migration table is consistent. Run the separate SQLite path against a disposable file and assert its migrations still pass.

### OP-C003 — The documented default Docker and installer paths are internally incompatible with production boot guards

- **Severity:** P1
- **Exact file and line:** `docker-compose.yml:1-6,53-75`; `setup-onprem.sh:167-169,178-216,259-267`; `backend/src/main.ts:549-567`; `README.md:36-43`; `docs/install.md:47-55,76-80`.
- **Affected user or operational flow:** `docker compose up --build` and the default `setup-onprem.sh` installation/upgrade flow.
- **Reproduction or static proof:** Compose labels its defaults development-only but sets the backend `NODE_ENV` to production while supplying development secret defaults and empty TLS paths. The production guard rejects the development JWT/enroll defaults and requires existing TLS key/certificate files. The setup script generates strong non-default secrets but intentionally leaves TLS disabled by default, then starts a production-mode backend. README/install instructions present plain HTTP/default startup as the quick path.
- **Root cause:** Dev-safe defaults, a production fail-closed boot policy, and the documented quick-start path were not made mutually consistent; there is no explicit dev profile or preflight that requires the production variables before starting.
- **Blast radius:** Docker users and the standard Linux installer can hit a restart loop/exit before the console is available. Operators may weaken secrets or disable the production guard to work around it, creating a larger security exposure.
- **Recommended fix:** Split explicit development and production Compose profiles, or make production startup require a preflighted env file with non-default secrets and TLS. Make setup either provision a usable HTTPS pair by default for production or explicitly label its HTTP mode as development-only. Update the quick-start instructions to match the actual supported mode.
- **Regression test strategy:** From a clean checkout, run the exact README command and the exact default setup command in disposable environments. Assert the documented mode either starts with the expected protocol or fails before container creation with an actionable message; assert a production profile never uses development secret defaults.

### OP-C004 — TLS mode is only partially wired through frontend, CORS, agent URLs, certificates, and health checks

- **Severity:** P1
- **Exact file and line:** `docker-compose.yml:70-75,96-102`; `setup-onprem.sh:121-169,200-238,317-358`; `backend/src/main.ts:560-575,596-601`; `backend/src/lib/net.ts:74-115`; `backend/.env.example:14-16`; `frontend/.env.example:3-8`; `README.md:78`; `docs/install.md:76-81`.
- **Affected user or operational flow:** Installing with `--tls`, serving a remote console, generating agent install commands, and health-checking a TLS deployment.
- **Reproduction or static proof:** The backend switches to HTTPS when TLS files exist, but Compose hard-codes `http://` for `SERVER_URL`, `CORS_ORIGIN`, and the frontend build/runtime API URL. Setup writes HTTP values into backend/frontend env files and only appends TLS paths; it never derives all public URLs from a shared scheme. The self-signed certificate SAN contains the configured certificate CN plus localhost/127.0.0.1, not necessarily the operator's `VMR_PUBLIC_HOST` IP/FQDN. Setup's TLS readiness probe uses `curl -k`, so it can pass despite a hostname mismatch. The environment example says TLS can be avoided when a proxy terminates TLS, but `main.ts` has no proxy-termination exception.
- **Root cause:** Protocol, public host, certificate names, CORS, baked frontend API URL, and agent URL generation are maintained independently rather than derived from one deployment contract.
- **Blast radius:** Browser API calls can target the wrong protocol or be rejected by CORS; generated agent installers can point at HTTP; remote clients can fail hostname verification; reverse-proxy deployments are blocked or misdocumented. This affects the documented TLS path, not only a cosmetic banner.
- **Recommended fix:** Define one public URL/scheme source, derive Compose build args and environment values from it, include the actual public host in SANs, use certificate-validating health checks, and either implement an explicit trusted-proxy mode or remove the proxy exception from documentation. Update CLI/agent defaults and migration instructions with the same source.
- **Regression test strategy:** Run a disposable TLS deployment with both an IP and an FQDN, build the frontend, log in through a browser/API, test CORS, fetch a generated agent installer, and validate `/health` with normal certificate verification. Assert no HTTP public URL remains and that proxy mode is either tested or explicitly unsupported.

### OP-C005 — Package scripts and CI use the default PostgreSQL Prisma schema in the SQLite workflow

- **Severity:** P1
- **Exact file and line:** `backend/package.json:13-14`; `.github/workflows/ci.yml:23-29,80-84`; `AGENTS.md:19,25`; `docs/superpowers/plans/2026-09-24-production-readiness-audit.md:141-150`; `.superpowers/sdd/2026-09-24-production-readiness-audit/progress.md:36-40`; correct contrasting command in `run-windows.ps1:81-94`.
- **Affected user or operational flow:** `npm run prisma:generate`, `npm run prisma:migrate`, the CI backend job, and the CI E2E job.
- **Reproduction or static proof:** The workspace scripts omit `--schema=prisma/schema.sqlite.prisma`; `prisma:migrate` is `prisma migrate dev`, not a guarded deploy command. CI uses bare `npx prisma generate` and bare `npx prisma migrate deploy`. From `backend/`, Prisma resolves the default `schema.prisma`, which is PostgreSQL. The approved plan explicitly records that the default command generated a PostgreSQL client and caused false Windows test failures; the campaign progress ledger records the same result. The Windows launcher shows the intended explicit SQLite form.
- **Root cause:** Provider selection is implicit in a shared package script and duplicated in CI instead of being encoded in provider-specific commands.
- **Blast radius:** Developers can generate the wrong client, run tests against an incompatible provider, or invoke `migrate dev` against an unintended database. CI can fail before meaningful tests or produce a false result while appearing configured.
- **Recommended fix:** Add explicit `prisma:generate:sqlite`, `prisma:generate:postgres`, and provider-specific migration commands; use `migrate deploy` only in a controlled deployment path and reserve `migrate dev` for an explicitly local workflow. Make CI select the provider per job and assert the generated client/provider.
- **Regression test strategy:** From a clean checkout, run every package script under a disposable SQLite DB and a disposable PostgreSQL DB. Assert generation targets the intended schema, migration commands cannot run without the expected provider/DB, and the CI commands match the documented command exactly.

### OP-C006 — The CI E2E job lacks a deterministic database-backed release gate

- **Severity:** P1
- **Exact file and line:** `.github/workflows/ci.yml:28,67-104`; `backend/vitest.config.js:17-20,39`; `backend/package.json:8,11-15`; `README.md:100-124`; `AGENTS.md:23-28`; `frontend/tests/e2e.spec.ts:44-90`; `backend/src/seed.ts:114-117`.
- **Affected user or operational flow:** Pull-request/push release confidence, the full backend suite (including T01-T10), the E2E job's production build, and the Playwright smoke.
- **Reproduction or static proof:** The normal backend job runs the complete Vitest suite at `.github/workflows/ci.yml:28`; the backend include glob at `backend/vitest.config.js:39` includes `tests/e2e/t01-t10.e2e.test.ts`, so T01-T10 is already exercised as part of that suite. The E2E job runs `npm run build` at `.github/workflows/ci.yml:85`, and `backend/package.json:8` maps that script to the production TypeScript emit. The remaining defect is bootstrap/data determinism: the E2E job never sets `DATABASE_URL`, creates an isolated database, or provisions ignored DB/MSU fixtures; on a clean checkout, `npx prisma migrate deploy` at `.github/workflows/ci.yml:83` fails before the backend can boot, rather than naturally falling back to memory. If a database is supplied, the clean seed still creates no CVEs (`backend/src/seed.ts:114-117`), and the Playwright test only creates remediation when a finding already exists (`frontend/tests/e2e.spec.ts:44-77`) while requiring an existing audit event (`frontend/tests/e2e.spec.ts:83-90`).
- **Root cause:** The `e2e` job owns a separate stack bootstrap but does not provision an isolated database/fixture state; its browser smoke is not a complete release-level E2E gate because its data assumptions are conditional.
- **Blast radius:** On a clean CI checkout the migration step can fail for missing database configuration. With a manually supplied database, the browser flow can exercise incomplete or non-deterministic data and cannot serve as a complete release gate. This does not claim a false-green memory-mode E2E run, nor does it erase the separate full-suite/T01-T10 and E2E production-build coverage.
- **Recommended fix:** Provision an isolated database and deterministic DB/MSU fixtures in the E2E job (or use an explicit disposable-DB bootstrap); run provider-specific migration and seed, assert DB-backed readiness, create deterministic findings/audit/remediation fixtures, and retain the full backend suite (including T01-T10) and E2E production emit as separate gates. Keep Playwright as an additional browser gate, not a substitute, and clean up unconditionally.
- **Regression test strategy:** From a clean checkout with ignored assets absent, assert that the full backend suite includes and executes T01-T10, and that the E2E migration fails clearly without an explicit database while the production emit remains covered by the E2E job. Run Playwright against deterministic fixtures, assert no writes to `dev.db`, and verify that a missing `DATABASE_URL` fails at migration with a nonzero result rather than entering a memory fallback. This finding's fixture-provisioning portion is cross-referenced to BE-002 rather than counted as a second fixture-hermeticity defect.

### OP-C007 — The production installer overwrites existing configuration and has a destructive external-clone path

- **Severity:** P1
- **Exact file and line:** `setup-onprem.sh:68-82,187-224`; `docker-compose.yml:14-19,53-75`.
- **Affected user or operational flow:** Re-running the on-prem setup script or invoking it with `REPO_URL` from outside the checkout.
- **Reproduction or static proof:** In external-clone mode the script executes `rm -rf "$VMR_DIR"` before cloning. In every in-repo run it unconditionally overwrites top-level, backend, and frontend env files with newly generated random secrets and URLs. There is no merge, backup, existing-value check, or explicit destructive-force gate. Existing Docker volumes are retained by a normal Compose restart, so changing the Postgres/MinIO credentials in env files does not rotate the credentials inside already-initialized volumes.
- **Root cause:** The installer assumes a fresh installation and treats env files as disposable generated output.
- **Blast radius:** A routine re-run can invalidate JWTs, break access to an existing Postgres/MinIO volume, overwrite operator-specific settings, or destroy a configured checkout/data directory in the external-clone path.
- **Recommended fix:** Refuse a nonempty target unless an explicit force/upgrade mode is selected; preserve and validate existing secrets; rotate credentials through a database/storage-aware procedure; back up env/data before replacement; clone to a temporary directory and switch atomically only after validation.
- **Regression test strategy:** In a disposable installation, run setup twice and assert the second run preserves data, credentials, and custom settings. Separately provide an existing external target and assert the script aborts without deleting it unless an explicit destructive acknowledgment is present.

### OP-C008 — Compose exposes data services and the installer leaves known bootstrap credentials usable

- **Severity:** P1
- **Exact file and line:** `docker-compose.yml:14-19,22-27,35-50,111-145`; `setup-onprem.sh:178-198,360-368`; `backend/src/seed.ts:24-30`; `README.md:46-51`.
- **Affected user or operational flow:** Any deployment where the host is reachable beyond the local console, especially the documented full/on-prem profile.
- **Reproduction or static proof:** Compose publishes Postgres, Redis, NATS, and MinIO ports with host-wide port mappings rather than loopback/internal-only bindings. The default profile uses development credentials; the full profile leaves Redis/NATS without authentication and uses a weak/default MinIO credential path. The seed creates five fixed-password users, and the installer/README print those bootstrap logins. The production guard does not force a password change after seeding.
- **Root cause:** Development-safe service defaults and bootstrap users are exposed through a path presented as on-prem/production, without a network-exposure or credential-rotation gate.
- **Blast radius:** A reachable host or LAN can expose the database, cache/command services, evidence object store, or a known bootstrap account. The impact is conditional on host firewall/network reachability, but the Compose syntax itself does not restrict reachability.
- **Recommended fix:** Bind infrastructure ports to loopback or an internal network, require authentication/strong generated credentials, remove unused public service ports, and force a unique bootstrap password/change before production readiness. Keep lab-only services in an explicitly isolated profile.
- **Regression test strategy:** Run `docker compose config` and a host/LAN port scan for a disposable deployment; assert no unauthenticated infrastructure port is reachable from an untrusted interface and that documented bootstrap credentials cannot be used after production setup.

### OP-C009 — Production-only vault/webhook secrets are not provisioned or documented consistently

- **Severity:** P2
- **Exact file and line:** `backend/src/lib/vault.ts:24-35,61-68`; `backend/.env.example:98-109`; `docker-compose.yml:57-76`; `setup-onprem.sh:178-216`.
- **Affected user or operational flow:** Production secret-vault reads/writes, webhook delivery/test flows, and the documented environment contract.
- **Reproduction or static proof:** The vault refuses to derive its production encryption key from JWT and requires `VAULT_MASTER_KEY`; webhook secret access requires a production secret. Compose and the setup-generated env files do not generate or pass either value. The env example and runbook still describe the vault key as an optional JWT-derived fallback.
- **Root cause:** The production secret dependency set is not centralized or provisioned by the installer; documentation retained the old lab fallback contract.
- **Blast radius:** Operators can complete the documented install but later receive runtime failures when using vault-backed settings or webhooks, or may weaken the key separation to work around the failure.
- **Recommended fix:** Generate independent high-entropy vault/webhook secrets during production setup, pass them through the top-level secret store, require them at boot for enabled features, and update the examples/runbook with rotation and backup requirements.
- **Regression test strategy:** In a disposable production-mode environment, boot with and without each required secret and assert an actionable fail-closed result; with provisioned values, exercise vault and webhook flows and verify no plaintext is logged.

### OP-C010 — Docker images bypass the tracked root lockfile and install floating dependency graphs

- **Severity:** P2
- **Exact file and line:** `backend/Dockerfile:17-25`; `frontend/Dockerfile:7-11`; `docker-compose.yml:53-55,92-98`; root `package.json:6-23`; `package-lock.json:1-25`.
- **Affected user or operational flow:** Every backend/frontend Docker image build and production deployment.
- **Reproduction or static proof:** Compose uses `./backend` and `./frontend` as build contexts. Each Dockerfile copies only its local `package.json` and runs `npm install`; the tracked root `package-lock.json` is not in either context or copied into the image. CI's root `npm ci` therefore does not govern image contents.
- **Root cause:** The workspace/lockfile contract is not preserved when the build context is narrowed to a child directory.
- **Blast radius:** A Docker rebuild can resolve different versions from the tested root graph, producing non-reproducible images, build-only failures, or unreviewed dependency/security changes.
- **Recommended fix:** Build from the repository root with workspace-aware lockfile input, or copy the exact lock/workspace manifests into an intentionally designed context and use `npm ci`. Pin base images and add a CI image build that uses the same lock contract.
- **Regression test strategy:** Modify a dependency resolution in a disposable branch, build both images with network access restricted after cache population, and assert installed versions exactly match the root lock graph. Run the production image build as a required CI step.

### OP-C011 — The declared Node 20 floor conflicts with the locked `undici` engine floor and Node 20 images

- **Severity:** P2
- **Exact file and line:** root `package.json:21-23`; `backend/Dockerfile:1`; `frontend/Dockerfile:1`; `backend/package.json:39`; `package-lock.json:12900-12907`; `backend/src/lib/msu-egress.ts:1,61-67`.
- **Affected user or operational flow:** Installing/building/running the documented Node 20 deployment, especially proxy-aware MSU egress.
- **Reproduction or static proof:** The lockfile resolves direct `undici` 8.10.2 with `engines.node >=22.19.0`. The root engine and docs claim Node 20 is sufficient, while both Dockerfiles use `node:20-alpine`. `msu-egress.ts` imports `undici` at module load and is reached through lifecycle routes. Current CI and the local baseline run Node 24, so the declared minimum is untested.
- **Root cause:** A transitive/direct dependency floor was not propagated to the root engine, container images, or documentation.
- **Blast radius:** Node 20 installs can emit engine warnings and may fail at import/runtime on the minimum supported version; operators may receive a Docker image that cannot run the declared dependency.
- **Recommended fix:** Either pin a Node-20-compatible `undici` line or raise the project/container floor to the dependency's actual requirement. Add a Node 20/22 build-and-start matrix if Node 20 remains supported.
- **Regression test strategy:** Run `npm ci`, backend build, and a startup/import probe in each declared Node image. Assert no engine incompatibility and that the MSU egress module loads with the supported runtime.

### OP-C012 — The Windows live E2E script returns success after failed assertions

- **Severity:** P1
- **Exact file and line:** `backend/e2e-test.ps1:1,15-16,251`; documented invocation in `AGENTS.md:28` and `README.md:114-118`.
- **Affected user or operational flow:** Manual/automated invocation of `backend/e2e-test.ps1` and any release job that trusts its process exit code.
- **Reproduction or static proof:** The script increments `$F` for failed `T` checks, but its final line only prints the pass/fail counts. It never executes `exit 1` when `$F` is nonzero. `$ErrorActionPreference` is `Continue`, so cmdlet/API errors do not automatically produce a failing process status.
- **Root cause:** Test-result state is not translated into a process exit contract.
- **Blast radius:** A failed live smoke can be reported as a successful script to an operator or automation, allowing a broken release to advance.
- **Recommended fix:** Use strict error handling for required operations, make unexpected exceptions fail immediately, and exit nonzero when any assertion fails. Keep a single final cleanup/result path.
- **Regression test strategy:** Run the script with a controlled failing assertion or mocked request error in a disposable environment; assert nonzero exit and preserved diagnostics, then assert a fully passing run exits zero.

### OP-C013 — The live E2E script starts a second backend and has no failure-safe cleanup

- **Severity:** P1
- **Exact file and line:** `backend/e2e-test.ps1:5-11,18-25,36-45,212-251`; `scripts/rebuild.ps1:77-90`.
- **Affected user or operational flow:** The documented live E2E smoke, especially any run that fails after enrollment, MFA, or inventory creation.
- **Reproduction or static proof:** The E2E script first calls `rebuild.ps1 -Backend`; that script stops the old backend, starts a new backend, and waits for health. The E2E script then starts another hidden `node dist/main.js` on the same port. There is no outer `try/finally`; early exits at login/startup failure and ordinary errors can bypass the device deletion, MFA disable, temp-file removal, and process cleanup at the end. The script's `$ErrorActionPreference` is `Continue`.
- **Root cause:** A live-server bootstrap layer is stacked on a rebuild operation that already owns the service, and resource cleanup is implemented as a normal tail path rather than an invariant.
- **Blast radius:** Port conflicts, tests against an unintended process, leftover E2E devices/tasks/users/MFA state, and polluted live `dev.db` after an interrupted run.
- **Recommended fix:** Make rebuild support a build-only/no-start mode or let E2E own exactly one process; wrap the entire flow in `try/finally`; use unique fixture IDs and guaranteed temp cleanup; prefer an isolated DB for destructive assertions.
- **Regression test strategy:** Inject a failure before enrollment, after enrollment, during MFA, and during cleanup. Assert exactly one backend owner remains or is intentionally stopped, the fixture device/user/MFA state is absent, and no temporary enrollment payload remains.

### OP-C014 — The post-restore audit checker is not a fail-closed integrity gate

- **Severity:** P1
- **Exact file and line:** `backend/scripts/chain-check.ts:7-13,16-40`; `run-windows.ps1:103-105`; `backend/scripts/restore-windows.ps1:109-118`; canonical verifier behavior in `backend/src/modules/audit/routes.ts:482-493`.
- **Affected user or operational flow:** Audit-chain validation after restore, the Windows start script's claimed chain check, and operator release/rollback decisions.
- **Reproduction or static proof:** `chain-check.ts` prints a mismatch count but never sets a failing exit code when `bad > 0`. Its payload helper receives the prior computed/stored hash and does not compare the row's persisted `prevHash` field to that prior value; a link-field-only edit can therefore evade this standalone checker. The Windows start script's inline check tests only database availability, not chain integrity. Restore prints post-restore instructions and exits successfully without running or gating the checker.
- **Root cause:** A separate, weaker verifier duplicates the canonical chain logic and is treated as an operator check without a machine-readable failure contract.
- **Blast radius:** A corrupted or link-broken backup can be reported as successfully restored/checked, undermining audit evidence and compliance decisions.
- **Recommended fix:** Reuse the canonical verifier, explicitly validate the stored link field, return nonzero for any mismatch or query error, and make restore/start workflows fail or block promotion when the check is not clean.
- **Regression test strategy:** Against an isolated DB, mutate only a stored link field and then a hash, run `chain-check.ts`, and assert nonzero for both; run it on a valid chain and assert zero. This is separate from BE-001's full-chain timeout/performance risk and should not be merged with it without triage.

### OP-C015 — Windows backup preview and retention contracts differ between launchers

- **Severity:** P2
- **Exact file and line:** `backend/scripts/backup-windows.ps1:19-35,56-95`; `run-windows.ps1:64-80`; `run-windows.bat:36-47`; `docs/install.md:158-164`; `docs/runbook.md:147-152`.
- **Affected user or operational flow:** Backup preview, pre-migration backup creation, and retention of SQLite WAL/journal sidecars.
- **Reproduction or static proof:** In the full backup script, `-WhatIf` suppresses the call to `stop-windows.ps1`, but the subsequent hot-copy guard still throws if ports 3000/3001 are listening; preview therefore fails on a normal running stack instead of showing a plan. The PowerShell launcher prunes grouped `dev-*.db*` sidecars, while the BAT launcher prunes only `dev-*.db` files and leaves old sidecars behind. The docs promise a working `-WhatIf` preview and seven retained backups.
- **Root cause:** `ShouldProcess` handling is split from the safety precondition, and the two Windows launchers implement retention independently.
- **Blast radius:** Operators cannot reliably preview a backup, old sidecars accumulate indefinitely, and a partially copied sidecar set can be mistaken for a complete retained backup.
- **Recommended fix:** Implement a shared backup routine with an explicit preview branch before the hot-copy guard, group/prune main and sidecar files together, verify each copy, and make both launchers call the same implementation.
- **Regression test strategy:** Run the documented `-WhatIf` command with a disposable listener and assert a non-writing successful preview. Run repeated pre-migration backups in a fixture directory and assert exactly seven complete timestamp groups remain.

### OP-C016 — Restore copies a backup in place without an atomic snapshot or integrity gate

- **Severity:** P1
- **Exact file and line:** `backend/scripts/restore-windows.ps1:56-118`; `backend/scripts/backup-windows.ps1:70-93`.
- **Affected user or operational flow:** Restoring `dev.db`, PKI, and evidence after a failure or migration rollback.
- **Reproduction or static proof:** Restore extracts into a temporary directory, then copies each recognized file directly over live destinations in a loop. It does not remove stale destination files absent from the archive, validate a signed/hash manifest, atomically swap directories, or roll back a partial copy. The backup manifest contains descriptive metadata but no per-file hashes. A failure after the first file leaves a mixed old/new live state; a successful exit only means the loop completed, not that the resulting snapshot is coherent.
- **Root cause:** Restore is implemented as an in-place merge rather than a validated, transactional snapshot installation.
- **Blast radius:** Interrupted or maliciously altered archives can leave stale evidence/PKI, mismatched database files, or a partially restored audit chain while the script reports success.
- **Recommended fix:** Validate archive paths, manifest membership, and hashes before touching live data; stage and verify the complete snapshot; use an atomic directory/database swap with rollback; run the fail-closed chain checker before declaring success.
- **Regression test strategy:** Test an archive with a missing file, altered hash, path anomaly, and injected mid-copy failure. Assert nonzero exit and that the original live snapshot remains intact or is automatically rolled back.

### OP-C017 — Windows start/stop/rebuild scripts can report success without verified service state

- **Severity:** P2
- **Exact file and line:** `run-windows.ps1:178-207`; `run-windows.bat:83-101`; `stop-windows.ps1:1-14`; `scripts/rebuild.ps1:29-41,88-108`.
- **Affected user or operational flow:** Starting, stopping, and rebuilding the Windows production services.
- **Reproduction or static proof:** The PowerShell launcher warns but does not exit nonzero if backend readiness times out, and it never checks frontend readiness. The BAT launcher performs no health check before printing a running banner. The stop script catches/ignores process-query and stop failures and never verifies that ports are free. Rebuild uses a fixed two-second sleep and starts a new window after the stop routine without a port-free/old-PID postcondition.
- **Root cause:** Process ownership and readiness are not represented by a shared, verified state machine; several failures are deliberately swallowed.
- **Blast radius:** Operators can receive a false “running/stopped/rebuilt” result, encounter stale/duplicate processes, or lose time diagnosing a port race.
- **Recommended fix:** Share a scoped stop routine, wait for port release and process exit, poll both backend and frontend readiness, retain process handles, and propagate any readiness/stop failure as a nonzero script result.
- **Regression test strategy:** Use disposable child processes and controlled failures to simulate a delayed exit, port race, and frontend-only failure. Assert the scripts do not print success, start a duplicate owner, or return zero.

### OP-C018 — Setup lacks a dedicated migrate-before-start bootstrap phase

- **Severity:** P2
- **Exact file and line:** `setup-onprem.sh:259-291,317-338`; `docker-compose.yml:83-103`.
- **Affected user or operational flow:** `setup-onprem.sh` Docker startup and first-run migration/seed.
- **Reproduction or static proof:** The script runs `docker compose up -d --build`, waits only for Postgres, and then executes `docker compose exec backend npx prisma generate` and `migrate deploy`. Compose has no dedicated one-shot migration service or migration-success dependency; the application can start before the schema is ready. Waiting on database-aware backend readiness before the first migration would be circular if application startup or readiness depends on the migrated schema.
- **Root cause:** First-run migration is performed as an administrative command against an already-started application rather than as an explicit bootstrap phase with a defined ordering boundary.
- **Blast radius:** A clean database can have the application start or retry while migration is pending, and setup can fail or leave a partially configured stack. A naive fix that gates migration on application readiness can instead deadlock the first-run bootstrap.
- **Recommended fix:** Add a dedicated one-shot migration service/job that depends on Postgres readiness, runs the provider-specific generate/migrate step (and seed as appropriate), and gates application startup on migration success. Then health-gate backend/frontend startup; do not use database-aware backend readiness as the precondition for the first migration.
- **Regression test strategy:** In a disposable Compose project, delay Postgres and migration independently and assert that the migration job waits only for database readiness, the application does not start until migration exits successfully, and only then does health-gated application startup proceed. Inject a migration failure and assert the application is not started.

### OP-C019 — `.gitignore` contains mixed UTF-8/UTF-16/NUL data and fails to ignore intended visual artifacts

- **Severity:** P2
- **Exact file and line:** `.gitignore:46-52` (raw bytes; the intended visual-artifact rules are encoded as UTF-16 fragments without a BOM).
- **Affected user or operational flow:** Preventing generated screenshots, visual fixtures, and Playwright artifacts from entering Git/package reviews.
- **Reproduction or static proof:** A byte inspection shows the first part of the file is normal UTF-8/CRLF, followed by NUL-interleaved UTF-16LE text for the intended `enroll-visual.spec.ts`, PNG, Playwright config, and visual-output patterns. `git check-ignore --no-index` returned no match for representative intended names, including a PNG and a visual output path.
- **Root cause:** A file rewrite used mixed encodings, so Git's line-based ignore parser sees NUL-containing pattern lines instead of the intended names.
- **Blast radius:** Generated screenshots or temporary Playwright configuration can be accidentally tracked, dirtying the tree and potentially shipping host evidence in source control. Other normal ignore rules remain effective; the issue is limited to the malformed tail patterns.
- **Recommended fix:** Rewrite `.gitignore` as UTF-8 without BOM using a byte-safe editor, preserve the intended patterns, and add a repository check that asserts representative generated paths are ignored.
- **Regression test strategy:** Run `git check-ignore -v --no-index` for every intended visual pattern and assert a matching `.gitignore` rule; inspect the file for NUL bytes.

### OP-C020 — The documented Windows verification command omits authentication required by the executable

- **Severity:** P2
- **Exact file and line:** `README.md:23-27`; `docs/install.md:28-32`; `backend/src/main.ts:141,504-507`; `AGENTS.md:39`.
- **Affected user or operational flow:** The first post-install verification shown to a Windows operator.
- **Reproduction or static proof:** README/install call `GET /api/v1/findings` without an Authorization header. The backend defines `PUBLIC_READ` only when `VMR_PUBLIC_READ` is exactly `true`; with the default configuration, GETs pass through JWT authentication. The docs present the unauthenticated command as a successful health/verification check.
- **Root cause:** Documentation inherited a public-read development assumption after the production read gate became opt-in.
- **Blast radius:** A new operator sees a 401 and may conclude the install failed, or may enable public reads on a production deployment to make the documented command work.
- **Recommended fix:** Show a login/token/header sequence, or explicitly label the public-read override as development-only and never recommend it for production. Update both README and install docs from the same executable contract.
- **Regression test strategy:** Run the exact documented command with a clean default environment and assert it either succeeds with a valid token or clearly states the required authentication step; assert unauthenticated access remains denied when public reads are off.

### OP-C021 — Operational documentation has unresolved version, route-count, seed, command, and NATS drift

- **Severity:** P3
- **Exact file and line:** `AGENTS.md:4,24-33`; `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md:197-218`; `docs/superpowers/plans/2026-09-24-production-readiness-audit.md:141-150`; `agent/supervisor/go.mod:3-7`; `.github/workflows/ci.yml:54-65`; `run-windows.ps1:1-3`; `run-windows.bat:3-5`; `docs/install.md:3,7`; `setup-onprem.sh:12,294-300`; `backend/src/seed.ts:114-117`; `README.md:16-21,80-95`; `docs/runbook.md:154-158`; `backend/tests/e2e/t01-t10.e2e.test.ts:12`; `docker-compose.yml:30-34`; `backend/src/lib/nats.ts:22-30,56-102,109-139`; `backend/src/worker/command-bus.ts:20-77`; `backend/src/modules/remediation/routes.ts:2058-2069`; `backend/src/modules/scan/routes.ts:111-117`.
- **Affected user or operational flow:** Selecting a supported toolchain, interpreting seed results, running agent builds, judging route/test coverage, and understanding whether NATS transport is available or active.
- **Reproduction or static proof:** The Go module, CI, and PowerShell launcher use Go 1.27, while AGENTS/install/plan still state 1.25 and the BAT launcher says 1.21+. Setup comments and summary say four/CVE reference data, while seed and README explicitly seed zero CVEs. README/install state 15 routes and the runbook states 12, while the current production build classified 17 app routes. The backend E2E file documents a Jest-only `--runInBand` flag although the repository contract uses Vitest's `--fileParallelism false`. The operational NATS wording is stale: `backend/src/lib/nats.ts:22-30,56-102,109-139` implements a conditional lazy transport, `backend/src/worker/command-bus.ts:20-77` selects it when enabled and otherwise uses the local path, and the remediation/scan dispatch paths call that bus (`backend/src/modules/remediation/routes.ts:2058-2069`; `backend/src/modules/scan/routes.ts:111-117`). With the default empty `NATS_URL`, this transport is inactive by default; it is not an unconditional active client.
- **Root cause:** Multiple operational documents were updated independently and were not included in a documentation/CI consistency check.
- **Blast radius:** Operators can install an unsupported toolchain, expect seeded vulnerabilities that are intentionally absent, misjudge route coverage, run a command with the wrong test-runner flag, or incorrectly conclude that NATS is absent rather than conditionally available. These are documentation/maintenance defects rather than a demonstrated runtime security failure.
- **Recommended fix:** Establish one generated/checked command-and-toolchain contract, update all documents together, and add a lightweight docs lint or CI grep for version/route/seed/test flags and the conditional NATS configuration contract.
- **Regression test strategy:** On a clean checkout, compare documented Go/Node floors and commands with manifests/workflows; grep for stale route counts/seed wording/invalid test flags and fail CI on a match.

## 4. Configuration and documentation drift matrix (non-finding observations)

These rows are recorded even where no separate severity-bearing candidate was assigned.

| Area | Evidence | Assessment |
| --- | --- | --- |
| Root workspace install | `package.json:6-19`, `.gitignore:24-25`, `.github/workflows/ci.yml:14-21` | Root lock/install is correctly centralized for CI and Windows scripts. The wording “root + backend + frontend” in `README.md:17` and `docs/install.md:23` is imprecise but not independently harmful. |
| Playwright/Vitest separation | `playwright.config.ts:7-17`, `frontend/vitest.config.ts:5-12`, root/backend Vitest excludes | The Playwright spec is excluded from Vitest and included by Playwright as intended. No inclusion defect confirmed. |
| Test parallelism | root/backend/frontend Vitest configs | All three keep `fileParallelism: false`; no parallelism regression found. |
| Root lock synchronization | `package-lock.json:1-25,13576-13579`, manifests, `npm ls` | Direct workspace dependencies are represented and npm reported no missing direct package. The Docker contexts still bypass this lock (OP-C010). |
| Dependency audit | `package-lock.json:414,2420,2478,7498,8501,10259,10312,11513`; `npm audit --package-lock-only --json` | Deprecation markers exist, but the current audit returned zero advisories. No current vulnerability finding is assigned solely from those labels. |
| CI action versions | `.github/workflows/ci.yml:13,16,34,35,54,73,74` | Major-version action tags are current-looking but not SHA-pinned. Pinning is a hardening recommendation, not a reproduced failure. |
| Generated agent metadata | `agent/dist/posture/posture-meta.json`, `agent/dist/trivy/trivy-meta.json` | These files are tracked inside an ignored directory intentionally as mirror metadata; binaries and other generated output remain ignored. No leak finding assigned. |
| PowerShell syntax | all seven lane `.ps1` files | Parser checks passed on the available PowerShell runtime. No PS 5.1 syntax failure confirmed. Encoding risks were not promoted without a reproducible Unicode corruption case. |
| Backup non-fatal pre-migration copy | `run-windows.ps1:64-80`, `docs/install.md:24` | The non-fatal behavior is explicitly documented. The stronger full-backup guard and preview defect are tracked separately (OP-C015), not double-counted. |
| NATS conditional transport | `backend/src/lib/nats.ts:22-30,56-102,109-139`; `backend/src/worker/command-bus.ts:20-77`; `backend/src/modules/remediation/routes.ts:2058-2069`; `backend/src/modules/scan/routes.ts:111-117`; `docker-compose.yml:30-34`; `AGENTS.md:14`; `setup-onprem.sh:261-265` still describe the transport as reserved/inactive. | A conditional NATS transport exists and is selected when `NATS_URL` is nonempty; the default empty value leaves it inactive. Public service exposure remains OP-C008; no false active-delivery finding is assigned. |
| Live health response | safe `GET /health` on the already-running service | The response was successful, but the absent DB/readiness field is the confirmed contract gap in OP-C001; `cache=memory` alone is not treated as proof of database failure. |
| Docker anonymous volumes | `docker-compose.yml:88-104` | Potential stale-volume behavior was not promoted because Docker was unavailable for a lifecycle proof; it remains a follow-up check, not a confirmed finding. |

## 5. Rejected candidates (12)

| Candidate | Reason rejected | Evidence |
| --- | --- | --- |
| Current npm audit vulnerabilities from the lockfile | `npm audit --package-lock-only --json` exited 0 with zero advisories. Deprecation metadata alone is not proof of an exploitable vulnerability. | `package-lock.json:414,2420,2478,7498,8501,10259,10312,11513`; audit result recorded above. |
| Playwright spec is accidentally executed by Vitest | Frontend and root Vitest configs explicitly exclude the Playwright path; the Playwright config selects it separately. | `frontend/vitest.config.ts:8-12`; root `vitest.config.js:21-32`; `playwright.config.ts:7-17`. |
| File-parallel test execution is enabled | All root/backend/frontend configs set `fileParallelism: false`, and the approved plan requires that setting. | `vitest.config.js:3-7`; `backend/vitest.config.js:17-20`; `frontend/vitest.config.ts:3-7`. |
| Root lockfile is missing declared workspace dependencies | Programmatic manifest-to-lock comparison and `npm ls` found no missing direct package. | `package-lock.json:1-68,13576-13579`; `npm ls --depth=0 --json` exit 0. |
| Tracked `agent/dist` metadata is an accidental generated-artifact leak | The two tracked files are small mirror metadata records; the directory is ignored for binaries and generated payloads. No secret or binary was exposed. | `agent/dist/posture/posture-meta.json:1-10`; `agent/dist/trivy/trivy-meta.json:1-4`; `.gitignore:17`. |
| NATS delivery is silently active without explicit configuration | A conditional transport exists and is called by the command bus and dispatch paths, but `NATS_URL` is empty by default, so the transport is inactive in the default deployment; the evidence does not show an unconditional active delivery path. | `backend/src/lib/nats.ts:22-30,56-102,109-139`; `backend/src/worker/command-bus.ts:20-77`; `backend/src/modules/remediation/routes.ts:2058-2069`; `backend/src/modules/scan/routes.ts:111-117`; `backend/package.json:32`; `docker-compose.yml:30-34`. |
| PowerShell 5.1 cannot parse the lane scripts | All seven scripts parsed successfully with the available PowerShell parser. Encoding concerns remain an operational consideration but lacked a reproducible corruption proof. | Read-only parser check; script paths listed in the brief. |
| Backup pre-migration copy is itself a confirmed data-loss defect | The launcher explicitly documents the copy as non-fatal; the confirmed issues are the broken `-WhatIf` path, divergent retention, and in-place restore semantics. | `run-windows.ps1:64-80`; `docs/install.md:24`; OP-C015/OP-C016. |
| Anonymous Docker volumes definitely serve stale builds | The volume declarations create a credible risk, but Docker was unavailable and no container lifecycle proof was performed. | `docker-compose.yml:88-104`; follow-up only. |
| `cache=memory` in `/health` proves the database is down | The cache field describes Redis/token/rate-limit cache, not the Prisma database. The confirmed issue is that health has no DB/readiness field, not that the current service is database-down. | `backend/src/main.ts:128-131`; `backend/src/lib/cache.ts:1-12,142-144`. |
| BE-001 is an operations finding | BE-001 is already a backend audit-chain timeout/performance finding. This lane did not duplicate it; OP-C014 concerns verifier correctness/exit semantics. | [BE-001 evidence block](2026-09-24-production-readiness-findings.md#be-001-evidence-block); `backend/src/modules/audit/chain.test.ts:25-41,57-59`. |
| BE-002 is a new operations finding | BE-002 already owns ignored `dev.db`/MSU fixture hermeticity. OP-C006 references that root cause for CI provisioning but does not count it again. | [BE-002 evidence block](2026-09-24-production-readiness-findings.md#be-002-evidence-block); `backend/tests/global-setup-isolated-db.mjs:19-49`. |

## 6. Cross-lane deduplication notes for the parent (pre-Task 11)

- **BE-001:** Preserve as the full-chain recomputation timeout/large-chain performance issue. Do not merge it solely because OP-C014 also mentions chain verification; the root causes and fixes differ. If the backend lane confirms the same `prevHash` omission in the canonical verifier, merge that portion with OP-C014 under one stable ID.
- **BE-002:** Preserve as the ignored DB/MSU fixture/bootstrap hermeticity issue. OP-C006's missing CI provisioning is a CI consequence of that known root cause; the parent should merge the fixture portion rather than create a third finding.
- **Backend fallback candidates:** OP-C001 overlaps the backend lane's likely memory-fallback/DB outage review. It is listed here because the operations contract also requires fail-closed production boot, seed status, and readiness semantics. The parent should choose one primary ID and preserve the health/seed blast radius.
- **Audit-chain correctness:** OP-C014 is an operations/restore-gate candidate, but the canonical `verifyChainDetailed` implementation is backend-owned. Cross-check the backend report before final ID assignment.

## 7. Final lane conclusion (pre-Task 11)

The highest-risk candidate areas are the provider-incompatible migration history (OP-C002), fail-open database/readiness behavior (OP-C001), non-bootable documented production defaults (OP-C003), incomplete TLS wiring (OP-C004), and incomplete CI/E2E release contracts (OP-C005/OP-C006/OP-C012/OP-C013). The Windows scripts are syntactically valid and test isolation flags are intact, but their success/cleanup semantics and backup/restore gates require the listed regression strategies before production promotion.

At lane completion, all 21 `OP-C###` candidates and all 12 rejected candidates were retained here as lane evidence. None had yet been promoted to the canonical findings ledger; the Task 11 addendum below records the final deduplication, reproduction, severity ranking, and allocation decisions. The auditor performed no live mutation and no source/configuration mutation. This tracked documentation integration is the only implementation work for Task 9.

**Candidate count:** 21 (`OP-C001` through `OP-C021`)
**Rejected candidate count:** 12
**Auditor live-mutation count:** 0
**Auditor source/configuration mutation count:** 0
**Canonical ledger promotion at lane completion:** 0; superseded by the Task 11 canonicalization addendum below.

## Task 11 Canonicalization Addendum

Task 11 now owns confirmation, stable IDs, deduplication, severity, and queue membership. The detailed `OP-C001`–`OP-C021` evidence remains in this lane document. Direct operations mappings are `OP-C002`–`OP-C005` and `OP-C007`–`OP-C021`; `OP-C001` is merged into `BE-012` for the shared configured-database fallback/readiness root cause, and `OP-C006` is merged into `BE-002` for the shared ignored-fixture/CI bootstrap boundary. `RT-C001` is merged into `OP-012` for the shared E2E false-success root cause. The canonical operations queue contains 19 open rows: 10 P1, 8 P2, and 1 P3. The allocator is `OP-022`; merged IDs are not reused.

The 12 operations rejected candidates remain rejected. Docker-unavailable, browser, worker-log, E2E stderr, scan-terminal, and no-cross-tenant-live-probe limitations remain explicit in the canonical ledger and runtime report. Task 11 changed documentation only.
