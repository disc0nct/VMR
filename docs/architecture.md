# Architecture

How VMR is built: an on-prem vulnerability management and remediation platform — a Next.js console, an Express/Prisma API, and a Go agent on every managed host. Versions verified against `package.json`, `backend/package.json`, `frontend/package.json`, and `agent/supervisor/go.mod`.

## Stack

| Layer | Technology |
|---|---|
| Console | Next 16 (App Router), React 19.2, HeroUI 3.2 (React Aria + Tailwind 4), Tailwind CSS 4.3, Recharts 3.10, lucide-react + react-icons |
| API | Express 4.19, Prisma 5.14, Zod 3.23, pino 9, helmet 7, jsonwebtoken 9, bcryptjs, undici 8, pdfkit, archiver |
| Agent | Go 1.27, single static binary, one dependency (`golang.org/x/sys`) |
| Data | SQLite (Windows/dev) **or** PostgreSQL 16; Redis and MinIO optional |
| Contracts | TypeScript in `shared/` + mirrored Go; no runtime between them |
| Runtime | Node `>=22.19.0` (root `engines`, which the workspaces inherit; images `node:22.23.5-alpine`) |

**Why the Node floor is 22.19.0:** `undici` declares `engines.node >= 22.19.0` and the backend imports it at runtime for outbound fetches. `run-windows.ps1` refuses an older runtime before it starts installing, so the failure is a named refusal rather than a mid-install surprise.

**Two databases, one codebase.** `backend/prisma/schema.sqlite.prisma` (native `String` columns for JSON) and `backend/prisma/schema.prisma` (Postgres, native `Json`) are kept in step by hand. Anything that persists JSON goes through `isSqliteUrl()` (`lib/db.ts:170`) or `lib/json-field.ts`; `lib/pg-parity.test.ts` fails the build on a JSON-text `WHERE` that only works on SQLite.

## Repository layout

| Path | Holds |
|---|---|
| `backend/` | API, workers, Prisma schemas + migrations, scripts, tests |
| `frontend/` | Console (App Router), shared UI components, node-env test harness |
| `agent/` | `supervisor/` (Go service), `collector/` (Python fallback collector), gitignored `dist/` artifacts |
| `shared/` | Cross-language domain contracts — type contracts plus the canonical serializers/validators; no build step |
| `scripts/` | Launcher/rebuild/build-agent/sync scripts and their contract tests |
| `docs/` | Runbooks, field tests, and the four decision layers below |
| `ansible/`, `deploy/`, `lab/` | Signed playbooks, nginx TLS template, Vagrant lab |

Root `package.json` is an npm workspace over `backend`, `frontend`, `agent/supervisor`, `shared`. The root `package-lock.json` is the **single tracked lockfile**; `npm ci` is only ever run from the root.

**Where design truth lives** (four different questions, four places):

| Directory | Answers |
|---|---|
| `docs/audits/` | "What is known to be wrong?" — the findings ledger; the per-row Status column is authoritative |
| `docs/adr/` | "What did we ship, and what is still stubbed?" |
| `docs/decisions/` | "What is TRUE, and which test fails if it stops being true?" — every decision names its guard |
| `docs/superpowers/plans/` | "What is the remediation task?" — worked examples are illustrations, not fixtures |

## Runtime topology

Three processes, two of them on the server host:

1. **Console** — Next on `:3000`. Serves HTML/JS only; every read and write goes to the API.
2. **API** — Express on `:3001` (HTTP in development, HTTPS when `TLS_KEY_PATH`/`TLS_CERT_PATH` exist).
3. **Agent** — one binary per managed host, long-polling the API. Never dialled inbound.

Optional stores: Redis (cross-instance realtime fan-out and shared cache) and S3-compatible storage such as MinIO (evidence and exports). Both are additive: with the env var unset the in-process/file path is unchanged (`lib/realtime.ts`, `worker/command-bus.ts`). Command delivery itself is always the local long-poll; Redis can only wake a waiter on another API instance.

**One launcher, two boot modes.** `run-windows.ps1` (with `run-windows.bat` as a thin forwarder) does install → migrate → build → start both processes in separate windows. Default is **local development**: compiled production *builds*, but `NODE_ENV` is not `production`, secrets may be defaults, and traffic is plain HTTP — it prints that it is not a security boundary. `-Production` sets `NODE_ENV=production` and refuses launcher-prerequisite misconfiguration before install/build/launch. The backend then applies the fuller deployment contract before listening and may still refuse for vault, webhook, API-base, or TLS-pair/SAN problems. `scripts/rebuild.ps1` is the post-change path: build first, restart only on success, health-check, and `-BuildOnly` when the caller owns the process.

Docker is the Linux alternative: `docker compose up --build` runs Postgres + backend + frontend; `--profile full` adds Redis/MinIO, `--profile tls` adds the nginx console terminator, `--profile awx` adds a local AWX for orchestrator testing.

## Backend (`backend/src/`)

`main.ts` is the only entry point. Worker modules self-schedule when imported at the top of the file; top-level code then resolves the deployment contract **before** binding a port, mounts the routers, and starts listening.

| Path | Holds |
|---|---|
| `modules/` | 17 domain routers: `auth`, `inventory`, `vuln`, `lifecycle`, `remediation`, `policy`, `scan`, `report`, `audit`, `integration`, `intel`, `agent`, `posture`, `users`, `settings`, `status`, `ai` |
| `lib/` | Every cross-cutting derivation and contract — see below |
| `worker/` | Background workers: 16 self-scheduled on import, plus `trivy-release` (started explicitly, 12 h poll) and `lifecycle-feed` (7 d, registered from `modules/lifecycle/routes.ts:20`) - see the table below |
| `middleware/` | `auth.ts` (JWT + RBAC), `async-handler.ts`, `rateLimit.ts`, `errorHandler.ts` |
| `security/` | Adversarial regression suites (paranoia tests), not runtime code |

**`lib/` is grouped by responsibility, not by feature:**

- **Database boundary** — `db.ts` (mutation/read boundary), `prisma.ts`, `json-field.ts`, `denormalize.ts`.
- **Single derivations** — `statuses.ts` (finding lifecycle), `finding-package.ts`, `finding-risk.ts` / `risk.ts`, `asset-exposure.ts` (fresh listener evidence), `device-context.ts` (context/model projection), `risk-recompute.ts` (bounded post-commit keyset recompute), `version.ts` (dialect-aware compare), `windows-os.ts`, `policy.ts`, `tenant.ts`, `agent-binary.ts`.
- **Security** — `pki.ts` (CA, command key, CRL), `mtls.ts`, `csrf.ts`, `csp.ts`, `vault.ts` / `vault-transit.ts`, `session.ts`, `totp.ts`, `cap.ts`, `idempotency.ts`, `errors.ts`, `deploy-contract.ts`.
- **Wire contracts** — `command-envelope.ts`, `result-proof.ts`, `remediation-contract.ts`, `artifact-manifest.ts`.
- **Operations** — `operation-run.ts`, `audit-chain.ts`, `realtime.ts`, `agent-mirror.ts`, `msu-*.ts`, `offline-pkg-sources.ts`, `metrics.ts` (dependency-free Prometheus registry), `status.ts` (bounded operational snapshot).

### Mounts (`backend/src/main.ts`)

`/api/v1/auth`, `/devices`, `/findings`, `/lifecycle`, `/remediations`, `/policies`, `/scans`, `/reports`, `/audit`, `/integrations`, `/intel`, `/agent/offline-pkg`, `/agent`, `/agent/est`, `/posture`, `/users`, `/settings`, `/status`, `/ai`; `/agents` is the legacy alias of the device router and `/enroll` is an enrollment-only alias (deliberately not the whole auth router). `/metrics` sits outside the `/api/v1` JWT gate and uses its own fail-closed bearer token. Unmatched `/api/v1/*` answers a JSON 404, never Express' HTML page.

### Request pipeline (`main.ts`)

1. **helmet** — HSTS + CSP (`main.ts:110`).
2. **CORS** — allow-list derived from the deployment contract; loopback console origins are always allowed, `CORS_ORIGIN` can only add (`main.ts:129`). A disallowed origin gets a clean 403, not a headerless 500.
3. **CSRF origin verdict** — only fires when a session *cookie* is the credential; Bearer/cert clients are untouched (`main.ts:149`).
4. **Body limits** — a 25 MB pre-parser matched before the global 1 MB parser, for the two inventory/posture POSTs (a real trivy scan is ~23 MB) (`main.ts:164`).
5. **pino-http**, then **rate limiting**.
6. **The `/api/v1` gate** (`main.ts:563`) — agent paths, the exact pre-auth allow-list, then JWT + RBAC.
7. **Routers**, then the one **error funnel** (`errorHandler.ts`) producing the flat `{ error, code }` envelope.

### Authentication and authorization

Three credentials, one gate:

| Credential | Used by | How it is proved |
|---|---|---|
| User JWT (+ HttpOnly session cookie) | Console, `vmrctl` | HS256 signature, revocation check, live session row (`lib/session.ts`) |
| Device identity | Agent | `X-VMR-Cert-Fingerprint` pinned to the enrolled `Device.certFingerprint`, or a verified TLS client cert when `MTLS_CA_PATH` is set; unknown IDs fall through to a 404 |
| Enroll token | First contact | Pre-auth route, IP-guarded, single-use claim (`EnrollmentClaim`) |

- **The agent-path JWT fallback is narrower than a user session**: it requires a write role, a live session, and a JWT whose tenant matches the device's tenant. A read-only Viewer/Auditor token gets 403, not a device identity (`main.ts:431-513`).
- **Device failure semantics are deliberate**: unknown device → route 404 (no existence disclosure); resolvable task with an unknown device → 401; unreadable DB, CRL, or tenant state → **503** and retry. A failed read is never reported as "not revoked", "not found", or "no policies".
- **Writes require a write role**: `SuperAdmin | TenantAdmin | Analyst | Operator`; `Auditor` and `Viewer` are read-only. Reads require a valid session unless `VMR_PUBLIC_READ=true`.
- **The session cookie** is `HttpOnly`, 8 h, `SameSite=Lax` everywhere, `Secure` only when the transport is genuinely https (`modules/auth/routes.ts:254`). `Lax` is correct even for `:3000 → :3001` because SameSite is computed on the registrable domain, not the port; `None` would attach the cookie to cross-site writes and reopen CSRF for every cookie-authenticated write route.
- **RBAC has one table in the console** (`components/rbac.tsx:84`). The nav, the forbidden-page redirect, and the "Requires X" copy all read the same `PERM_MAP`; there is no second per-link role array to drift.

### Durable writes

`lib/db.ts` draws the line every mutation goes through:

- `withDbWrite(fn, fallback)` — no `DATABASE_URL` runs the memory arm as explicit demo mode; a **configured** primary that throws answers `503 DB_UNAVAILABLE` and the fallback is **never** consulted. (The older form consulted memory on any primary failure, so a dropped ingest answered `200 accepted:true`.)
- `withDurableWrite(fn, audit, fallback)` — the audit append is inside the same interactive transaction, so a mutation and its trail commit or roll back together. A deliberate `VmrError` keeps its own status; only an unexpected throw becomes a retryable 503.
- `appendAudit` is fail-closed. The memory chain is reachable only in demo mode; a failed durable append throws and is counted in `auditDegradedState()`, which `GET /audit/verify` exposes.

### Data model

42 Prisma models, grouped by role:

| Group | Models |
|---|---|
| Tenancy & identity | `Tenant`, `User`, `Device`, `Agent`, `EnrollmentClaim`, `DeviceResultKey`, `SecretVault`, `PlatformSetting` |
| Vulnerability state | `Vulnerability`, `Software`, `Finding`, `Patch`, `MsrcClaim`, `LifecycleRelease`, `EolException` |
| Remediation | `RemediationTask`, `CommandNonce`, `CommandResultReceipt`, `OperationRun`, `OperationOutbox` |
| Scans & posture | `Scan`, `PostureAudit`, `PostureFinding`, `PostureAuditRequest`, `PostureRemediation` |
| Policy & reporting | `Policy`, `MaintenanceBlackout`, `ComplianceReport` |
| Integrity & archives | `AuditEvent`, `AuditCheckpoint`, `AuditArchiveSegment`, `TicketLink`, `TicketLinkEvent`, `ReportSchedule`, `IdempotencyKey`, `SchemaRepairAudit` |
| Ask AI | `AiCredential`, `AiTenantConfig`, `AiUsageDaily`, `AiModelPrice`, `AiThread`, `AiThreadMessage` |

Device context is operator-owned and additive: `owner`, lowercase-slug
`environment`, nullable tri-state `internetFacing` (null=unknown), and `portsAt`.
`portsAt` is stamped only when a ports snapshot is persisted. Risk model v2 is
opt-in through `RISK_MODEL_V2`; it uses only fresh (<=7 days), non-loopback TCP
listeners for observed exposure, never services or inferred internet reachability.
Every existing-row risk recompute uses `nextSlaDue` (earlier of existing and
computed), so model/context changes can tighten but never postpone a deadline.
The device detail payload carries `assetExposure` and the current `riskModel`.

Two conventions matter more than the list. **Denormalized index columns** (`Finding.evidenceKind/evidencePkg/evidenceKb`, `RemediationTask.targetCve/targetPkg`) are stamped at every writer by `lib/finding-index.ts`, self-healed at boot by `lib/denormalize.ts`, and backfilled by `backend/scripts/round6-denormalize.ts`; queries use those scalar columns, never JSON text. **Policy reads go through `lib/policy.ts`** with two scopes: permissive policies (`auto_remediate`, orchestrator routing) are `override` — own tenant only, fail closed; restrictive policies (`freeze`, `maintenance_window`, `exclusion`) are `union` — own tenant plus `default`, because a tenant may add restrictions but not remove the global safety net.

### Flow 1 — inventory to findings

1. Agent POSTs `/api/v1/agents/:id/inventory` (25 MB parser, device identity).
2. The route validates cheaply, writes the payload to `backend/data/ingest-queue/<jobId>.json`, journals the job, and returns **202** (`modules/inventory/routes.ts:2096`, `worker/ingest-queue.ts:158`). The old inline path blocked 80–330 s and exhausted the Prisma pool on concurrent large scans.
3. `worker/ingest-queue.ts` drains with low concurrency and exponential backoff. Ownership across processes is a **file lease**, not an in-memory set; a worker that lost its lease publishes nothing. Every transition is journalled *before* the state it describes becomes visible, so replay after a crash cannot invent or lose a terminal event.
4. `processInventoryJob` (`modules/inventory/routes.ts:1161`) upserts software, correlates findings, ingests trivy rows, runs the version-compare absence resolver for **every** inventory (trivy optional), and stamps the denormalized index.
5. Post-ingest hooks: Windows OS evaluation closes MSRC `*` findings through the KB oracle; `maybeAutoRemediate` (`modules/inventory/routes.ts:260`) evaluates policy per created finding and hands off to `dispatchTaskCore`; one `autoVerifySuccessTasks` pass at the end closes tasks the fresh inventory proves were already fixed (`modules/inventory/routes.ts:2020`).

### Flow 2 — remediation to a signed result

1. A task is created from a finding or in bulk. Duplicate open work for the same device/action/target is refused (`DUPLICATE_OPEN_TASK`); freeze, maintenance window, exclusion, and auto-remediate policy are evaluated at dispatch, before a command envelope is minted. The task row may already exist and stays `scheduled` when a gate refuses.
2. Approval/scheduling calls `dispatchTaskCore` (`modules/remediation/routes.ts:2696`) — shared by the manual route and the auto-dispatch worker so both gates live in one place.
3. Dispatch builds a `CommandEnvelopeV1` (`shared/types.ts:70`): fixed top-level field order, lexicographic nested keys, ECMAScript number rendering, `payloadHash = sha256(canonical bytes)`, `signature = ed25519:<base64url>` over the same bytes. There is deliberately no unsigned form.
4. Delivery is **local-long-poll authoritative**: the agent is already long-polling `heartbeat?wait=25000`, so a local waiter takes the command in under a second. Redis is an optional second hop for another API instance's waiter; `delivered:false` means "still queued", not "lost" (`worker/command-bus.ts`).
5. The agent verifies the signature, action allow-list, and nonce format, applies the action's timeout budget, executes, journals the attempt, and posts a **device-signed result proof v2** (`shared/result-proof.ts`: domain-separated `field=value` lines binding task, device, tenant, action, nonce, result kind, exit codes, reboot flag, completion time, and `pkgPreflightHash`). V2 appends `pkgPreflightHash` as one final signed field. The hash is SHA-256 over canonical UTF-8 JSON of `pkgPreflight`: object keys recursively sorted by UTF-8 byte order, JSON string escaping, no whitespace, arrays in order, safe integers, and `-0 → 0`; it is empty when absent.
6. The server verifies the proof against the enrolled result key and independently compares the top-level `exitCode` with the signed value. Supplied optional top-level `resultKind`, `simulated`, `kernelState`, `rawExitCode`, and `rebootRequired` must exactly match `resultProof` at the route precheck; blank and null `kernelState` normalize identically, and omitted optional fields are derived from the proof. The route passes the supplied or derived values to the command store, which independently compares them with the signed body. The server records a `CommandResultReceipt` and stamps `attestation` (`device | none | operator-claimed`) plus `proofVerifiedAt`. Only `device` is evidence; an operator-typed result is a claim, and the console renders that distinction from one shared vocabulary (`shared/remediation-contract.ts`). Structured candidate facts require a v2 proof and a durable, non-simulated execution receipt whose stored preflight, signature, and exit code match.
7. Result acceptance and timeout claiming share a per-task lock (plus a PostgreSQL row lock). If the timeout wins, the later result is refused because the task is no longer open. If the receipt wins, the timeout transaction sees it and vetoes the claim; an exact authenticated replay can resume an open task. New receipts persist the authenticating public key; receipts created before migration `20261126090000_result_receipt_key` do not, so replay after device result-key rotation may be unverifiable.

### Flow 3 — the audit chain

`appendAudit` writes a row whose `hashChain` is sha256 over a canonical payload that includes the **previous row's hash**, and whose persisted `prevHash` is that same value. The verifier checks both halves — content and link — because a link-only edit used to walk straight past a content-only recompute (`lib/audit-chain.ts:170`, `:327`). Three consumers share one implementation: `GET /api/v1/audit/verify`, `backend/scripts/chain-check.ts` (the post-restore operator gate), and the contract test that keeps the gate fail-closed. Legacy payload shapes are tolerated explicitly and reported as `legacyTolerated`, never silently.

`worker/audit-checkpoint.ts` signs contiguous UTC windows of that chain. `worker/audit-archive.ts` then seals unarchived checkpoint windows into byte-exact signed JSONL (`lib/audit-archive.ts`) and verifies them independently (`lib/audit-archive-verify.ts`). Archives are copy-on-write: no audit row is deleted and database retention is unchanged. `GET /api/v1/audit/verify` stays full-chain by default; explicit `?mode=incremental` verifies the full archived prefix plus the unsealed tail, and reports `sealedPrefixContentVerified: true` only when every archive through the anchor actually verified. See `docs/decisions/2026-11-29-audit-archive.md`.

### Flow 4 — Ask AI pointer to normalized SSE

1. The console sends a bounded finding/device pointer, message/history, allowlisted page path, and session id — never record JSON or a system prompt.
2. Every `/api/v1/ai` route requires a live Analyst/Operator/TenantAdmin/SuperAdmin session even under public-read mode. Chat/test apply the operator kill switch and tenant feature flags, then enforce request/concurrency limits. The read-only preview route is **not** gated by `assistantEnabled` or `VMR_AI_DISABLED`, and the console does not request it while the assistant is hidden.
3. Credential resolution is enabled personal → enabled team → optional `VMR_AI_*` fallback. Secret-box v2 AI AAD binds tenant, scope, and provider; a key and endpoint resolve as one unit.
4. The server re-resolves the pointer in the caller's tenant and projects `off`, `metadata_only`, or explicit-admin `full` context. Raw command output, secrets, enrollment material, and host IP stay excluded.
5. `GET /ai/context-preview` re-runs that resolution for the pre-send disclosure and returns a manifest: pointer, label, policy, truncation, included **field names**, and server-built grounding links — never values. It sets `Cache-Control: no-store` on every outcome and shares the model-discovery 10/user/minute bucket; it makes no provider call, durable write, or audit row.
6. The server builds its own system prompt, role-filtered navigation/remediation knowledge, and a random-boundary JSON data envelope. No tools/functions are exposed.
7. Every provider request uses the pinned direct dialer: HTTPS for public hosts, call-time DNS/IP pinning plus peer re-check, no redirects, timeout/byte caps, and exact operator origins for local mode.
8. An owner-scoped `threadId` is accepted only when `historyEnabled` is true and the caller opted in. Before SSE headers the server locks the parent thread, enforces the 500-message ceiling, and commits the encrypted user message plus a hidden leased assistant placeholder. Successful completion fills that placeholder and emits `done.persisted:true`; post-stream failure keeps the answer and emits `false`; stop/error deletes the placeholder and retains the user row. Retry reuses the stored user row and reserves only an assistant placeholder; regenerate leases the existing assistant row in place and restores/keeps it on failure or Stop. Thread titles and text use secret-box v2 `ai-thread:` AADs; list reads are keyset-paginated at 100, detail reads the newest messages within 500 rows and a 1 MiB pre-decrypt byte budget, ascending, with `truncated` naming omitted older turns, and hourly maintenance reaps expired reservations before deleting threads older than 30 days.
9. OpenAI-compatible (including NVIDIA NIM) or Anthropic adapters normalize upstream output to VMR `meta/delta/done/error` SSE. `meta.contextPreview` carries that turn's manifest, and each answer's citations come only from that meta — model text is never parsed for links. Resumed threads render each assistant row's stored manifest. The completion path cannot mutate fleet/domain state; it records token usage plus opt-in thread rows, and never a default server-side transcript.

Model discovery (`GET /ai/models`), context preview (`GET /ai/context-preview`), and history (`GET|POST|DELETE /ai/threads`) use the same saved-credential/authentication boundary, `Cache-Control: no-store` before auth/validation, and non-cacheable error paths. See [`modules/ai.md`](modules/ai.md) and [`flows/ai-ask.md`](flows/ai-ask.md).

## Background workers

Imported for side effects by `main.ts`'s worker block; each is registered with `worker-registry.ts`, which stops them before Prisma disconnects on shutdown and bounds the drain. Registry-scheduled ticks record process-local runs, failures, duration, last success, last tick and derived lag; the ingest worker instruments its raw timer through the same `runWorkerTick` boundary. `worker/trivy-release.ts` is started explicitly rather than self-scheduled, because it exists to watch for a release artifact; it still polls the release feed on a 12 h interval. `worker/lifecycle-feed.ts` also self-registers from `modules/lifecycle/routes.ts` on a 7 d interval.

Two legacy timers remain deliberately outside that ownership: the 15 s liveness sweeper (`lib/liveness.ts`) and the 24 h compliance snapshot cron (`modules/report/routes.ts`). `/api/v1/status` names them under `unownedTimers` with `drained:false`; it never implies the registry drains them.

| Worker | Cadence | Job |
|---|---|---|
| `slaChecker` | 1 h (`SLA_CHECK_INTERVAL_MS`) | Mark overdue findings (earlier of SLA and CISA KEV due), honour EOL exceptions; audit real vs stub delivery |
| `exception-expiry` | 15 min (`EXCEPTION_EXPIRY_INTERVAL_MS`) | Reopen `dismissed`/`risk_accepted` findings whose `dismissedUntil` has passed |
| `ingest-queue` | event-driven + tick | Drain the inventory backlog, file-lease ownership |
| `task-timeouts` | 60 s | Fail dispatched/executing tasks whose agent went silent |
| `auto-dispatch` | 60 s | Move approved/scheduled work to the fleet |
| `scan-scheduler` | 5 min | Compute each device's next cron occurrence from `scan_freq` |
| `scan-watchdog` | 5 min | Budget overruns and offline alerts (30 min / 10 min / 6 h cooldown) |
| `abandoned-runs-sweep` | 5 min (`ABANDONED_RUN_SWEEP_INTERVAL_MS`) | Close `OperationRun` rows whose owner died |
| `audit-checkpoint` | 15 min (`AUDIT_CHECKPOINT_INTERVAL_MS`; `off` disables) | Sign contiguous UTC windows of the global audit chain into `AuditCheckpoint`; declines when the keyring is not provisioned |
| `audit-archive` | 5 min (`AUDIT_ARCHIVE_INTERVAL_MS`; `off` disables) | Seal pending checkpoint windows into signed copy-on-write JSONL archives under `AUDIT_ARCHIVE_DIR`; bounded `AUDIT_ARCHIVE_MAX_PER_PASS` (default 4, max 96); declines when the keyring or directory is missing |
| `report-scheduler` | 5 min (`REPORT_SCHEDULER_INTERVAL_MS`; `off` disables) | Email due per-tenant reports through the `smtp` credential; advances the anchor on success and on a recorded failure |
| `epss-refresh` | configurable | Pull EPSS scores |
| `msrc-refresh` | 10 min | Pull Microsoft security updates + KB oracle |
| `posture-sweep` | 24 h | Retain the latest posture audit per device |
| `offline-bundle-gc` | 24 h | Delete unreferenced bundles, never active ones |
| `ai-thread-retention` | startup + 1 h | Reap expired assistant reservations, then delete threads older than 30 days; counts only in logs |
| `trivy-release` | 12 h (explicit start) | Watch for a new trivy release artifact and refresh the mirror |
| `lifecycle-feed` | 7 d (registered from `modules/lifecycle/routes.ts:20`) | Refresh the lifecycle/EOL feed |

## Frontend (`frontend/`)

| Route | Page |
|---|---|
| `/` | Dashboard: device status, findings summary, remediation kanban, top CVEs, hosts |
| `/findings` | Findings table + filter bar + triage drawer + evidence |
| `/remediations` | Task queue, status tabs, bulk actions, result proof, fallback bundles |
| `/posture` | Posture score, catalog findings, audits, posture remediations |
| `/devices`, `/devices/[id]` | Fleet list; per-host inventory, editable owner/environment/internet-facing context, exposure/model summary, findings, posture, installed software, remediation tasks, evidence |
| `/scans` | Scan history (targeted rescan is triggered from the device page) |
| `/status` | Analyst+ operational snapshot: registered workers, queue/lease age, scan and dispatch latency, ingest failures, explicit stale/error/empty states, manual refresh |
| `/eol` | Lifecycle / end-of-life releases (nav label "Lifecycle") |
| `/policies`, `/users`, `/audit`, `/reports`, `/integrations`, `/settings` | Configuration and evidence surfaces |
| `/login` | Login, MFA, and deep-link resume via `?next=` |

Frontend feature docs (routes, API client, UI system) live in [`docs/frontend/`](frontend/).

**Providers** (outer to inner): `ThemeProvider` → `AuthProvider` → `PageContextProvider` → page, with the persistent `AiAssistant` mounted inside that authenticated tree. Conversation/stream state therefore survives navigation while selected-record pointers remain page-local. `ThemeProvider` applies the saved/OS theme before first paint via an inline script in `layout.tsx`, so there is no light flash. `AuthProvider` deliberately starts with `user = null` on both server and client and loads localStorage in an effect; initializing from storage causes a hydration mismatch on every authenticated page (`components/auth.tsx:43`).

**The auth gate is `proxy.ts`**, Next 16's replacement for `middleware.ts`. It checks only for the *presence* of the `vmr_token` cookie and redirects anonymous traffic to `/login?next=<full path+query>`; token verification stays backend-side, where it already happens on every route. Trusting cookie *content* here would be a second implementation that drifts from the first.

**One shell, one permission table.** `components/shell.tsx` renders the sidebar/topbar and asks `canViewPage(action)` for each entry; the same predicate drives the forbidden-page redirect (`components/rbac.tsx:453`). Sidebar collapse state is applied pre-paint (`data-sb="collapsed"`).

**API client** (`components/api.ts`): base URL resolves at call time — runtime `/runtime-config.js` override → build-time `NEXT_PUBLIC_API_URL` → `http://localhost:3001/api/v1`. `API` is a lazy `Proxy` so a runtime override set after import still applies; a frozen import-time constant is what once shipped production images pointed at localhost. `authHeaders()` attaches the Bearer token; `credentials: "include"` lets the HttpOnly cookie ride along. A runtime override must use the same origin baked into the console CSP; moving to a new API origin requires rebuilding the frontend (or deliberately changing its CSP). AI uses this same VMR API transport and never adds a provider origin to the console.

**UI system**: HeroUI v3 compound components (`Card.Header`, `Table.Content`, …) over Tailwind v4 tokens (`--surface`, `--text-muted`, `--accent`, …). Pages use those components directly; `components/ui.tsx` adds the shared primitives (`Button`, `Card`, `Stat`, `Meter`, `EmptyState`, `ErrorState`, `RefreshButton`, `Badge`, `Segments`, `Skeleton`, `CopyButton`, `SectionLabel`, and the `riskColor` helper). Resizable tables use `Table.ResizableContainer` + `Table.ColumnResizer` with widths persisted per page. Long tables clamp text with explicit `-webkit-box` mechanics when a `block` utility would otherwise win the cascade.

**Tests run in `node` — there is no jsdom and no @testing-library.** `lib/hook-host.ts` mounts the real component (state, refs, effects, cleanups) and returns the real element tree, so `expect(renderedText).toContain(...)` is a behavioural assertion. Source-text assertions are explicitly rejected as evidence. A Playwright spec runs only if it is listed in `playwright.config.ts`'s `testMatch` (currently seven specs — `e2e`, `audit-paging`, `accessibility-actions`, `console-a11y`, `posture-actions`, `responsive-tabs`, `ai-panel` — one worker); `spec-collection.test.ts` fails the build on any spec that is not collected (its `DEFERRED` allowlist is empty).

## Agent (`agent/supervisor/`)

A single Go binary per target (Windows amd64, Linux amd64/arm64). The Win7 artifact is built with an isolated Go 1.20 toolchain so the modern binary can keep its newer one (`LEGACY-BUILD.md`).

- **Enrollment**: `-server` plus `-token`/`-tokenEnv` (prefer the env var — flags leak to process history). The agent exchanges the single-use token for a device id, result key, and pinned server key, then persists `device_id`/config with owner-only permissions. A stub identity is never persisted; the process exits and retries instead of running deaf.
- **Identity**: the client pins the server key/SPKI and refuses redirects that leave the origin (`pinnedRedirectPolicy`, `main.go:363`). It presents its device fingerprint on every request and rotates its certificate through EST when configured.
- **Main loop** (`main.go:10596`): long-poll heartbeat (`wait=25000`) → ~30 s effective cycle, 5 s idle sleep, exponential 30–480 s backoff with jitter on failure. Scan (6 h) and posture (24 h) tickers run **concurrently** in goroutines so a multi-minute trivy pass never delays command delivery.
- **Command handling**: verify the Ed25519 envelope, check the action against `commandAllowedActions` (the real gate — 23 actions; the server accepts a 20-action subset, a declared asymmetry pinned by `action_vocabulary_contract_test.go`), apply the per-action timeout budget (`backend/src/modules/remediation/timeouts.ts`, contract-tested from Go), then execute. Nonce replay is refused server-side: each dispatch reserves a `CommandNonce`, so a replayed signature cannot claim a second attempt. Diagnostic output is head/tail-bounded and redacted (`redactDiagnosticText`), with the Go patterns guard-compared against the TypeScript vocabulary in `redaction_contract_test.go`.
- **Offline durability**: command results go to a disk queue with expiry and a size cap; the drain retries transient failures and drops permanent 4xx ones, so a server outage does not lose a completed remediation.
- **Collectors**: native inventory (packages, OS build, services, ports), trivy scanning with a server-mirrored DB, posture via lynis/apotrope, and MSU/KB staging for Windows patching.
- **Hardening**: Windows service lifecycle, stop-signal handling that reports in-flight work, process-tree termination scoped to the action, and a host lease to prevent duplicate supervisors. A binary-hash check runs at startup but is **informational only** — it logs a hash prefix for debugging and has no pinned baseline to compare against, so it is not tamper protection.

## Cross-language contracts

These are the places where an implementation exists twice and *must* agree byte for byte. Each has an executable guard, because a comment cannot fail.

| Contract | TypeScript | Mirror | Guard |
|---|---|---|---|
| Command envelope | `shared/command-envelope.ts` → `lib/command-envelope.ts` | `agent/supervisor/command_envelope.go` | Golden hash/signature fixtures in both languages |
| Result proof | `shared/result-proof.ts` → `lib/result-proof.ts` | `agent/supervisor/result_proof.go` | Contract tests + receipt verification |
| Remediation vocabulary | `shared/remediation-contract.ts` | `backend/src/lib/remediation-contract.ts`, `frontend/lib/remediation-contract.ts` | Contract test drives the console with the server's real output |
| Action vocabulary | `shared/types.ts` | Go `commandAllowedActions` | `action_vocabulary_contract_test.go` |
| Diagnostic redaction | `lib/diagnostic-redaction.ts` | Go `redactDiagnosticText` | Compares the live compiled regexes in both directions |
| Finding package identity | `backend/src/lib/finding-package.ts` | `frontend/lib/finding-package.ts` | Package-identity tests on both sides |
| Version comparison | `lib/version.ts` | Go `versiondialect.go` | Cross-language dialect rows for rpm and debian (pip/npm are covered by separate unit tests) |

The shared files are readable statements of the rule; the mirrors are the implementations. A mirror that cannot import the statement is the reason the guard exists.

## Configuration and deployment

The deployment contract (`lib/deploy-contract.ts`) is resolved once at boot and is the single source for CORS, `/health`, installer origins, and the production refusal. One public origin, no second derivation. The one deliberate exception is the console enrollment list (`lib/net.ts enrollmentAddresses`): it reports which addresses a target host could reach, never which origins an agent may trust — that stays the single configured origin. The exception is bounded: it widens only outside production, and never for an `https` configured origin (a plaintext LAN entry would reintroduce the downgrade AG-007 closes). The widened list and the `widening` fact published with it come from that one function, so the wizard never has to infer a trust decision from a label. The bound is on the *offered* list only: outside production an explicit `?serverUrl=` is honoured by `resolveServerUrl` whatever the scheme, as it always has been — the wizard's job is to offer reachable addresses, not to second-guess the resolver.

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | SQLite file or Postgres URL; unset = demo memory arm |
| `JWT_SECRET`, `ENROLL_TOKEN_SECRET` | Session and enrollment signing; production refuses defaults/short/`change_me` |
| `VMR_PUBLIC_URL` | The one public API origin (`SERVER_URL` is its alias) |
| `VMR_CONSOLE_URL`, `VMR_PUBLIC_API_URL` | Console origin for CORS; baked console API base (must equal `<public>/api/v1`) |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | HTTPS listener; production requires existing, matching, SAN-covering files |
| `VAULT_MASTER_KEY` | Legacy/no-ring vault key; production requires it |
| `VAULT_KEYS`, `VAULT_ACTIVE_KEY_ID` | Optional authoritative key ring and sealing-key id; backend production preflight validates every ring entry |
| `VMR_AI_DISABLED` | Optional operator kill switch; exact `1` overrides tenant flags for chat/test and assistant visibility |
| `VMR_AI_PROVIDER`, `VMR_AI_BASE_URL`, `VMR_AI_NETWORK_MODE`, `VMR_AI_MODEL`, `VMR_AI_API_KEY` | Optional deployment-managed AI credential fallback after personal/team rows; cloud fallback requires a key |
| `VMR_AI_ALLOW_LOCAL_EGRESS`, `VMR_AI_LOCAL_ORIGINS`, `VMR_AI_EGRESS_ALLOWLIST` | Operator-only local/custom-egress policy; exact local origins and custom cloud hostnames |
| `VMR_AI_TIMEOUT_MS`, `VMR_AI_MAX_RESPONSE_BYTES` | Optional positive timeout/byte caps (defaults 120000 ms / 262144 bytes) |
| `VMR_AI_MAX_OUTPUT_TOKENS`, `VMR_AI_USER_REQUESTS_PER_MIN`, `VMR_AI_TENANT_MAX_CONCURRENT` | Reserved/forwarded only; current code uses fixed 1024 output tokens, 10 chat requests/user/min, and 4 concurrent completions/tenant |
| `MTLS_CA_PATH`, `VMR_CRL_DP_URL` | Optional client-cert request and CRL distribution point (default off) |
| `REDIS_URL`, `S3_ENDPOINT` / `S3_BUCKET` | Optional shared cache/realtime fan-out and evidence backends; with both `DATABASE_URL` and `REDIS_URL` configured, a Redis outage fails vault cache operations closed |
| `VMR_PUBLIC_READ`, `CORS_ORIGIN` | Read-gate opt-out; additional console origins |
| `RISK_MODEL_V2` | Exposure-aware risk scoring; default off, only `1`/case-insensitive `true` enables. Review `backend/scripts/risk-model-diff.ts` before enabling |

**Production refuses to boot** on: shipped/placeholder secrets and short
JWT/enrollment secrets, a non-absolute or plain-http public origin, a missing
console origin, a console/API scheme mismatch, a baked API URL that does not
match, missing or mismatched TLS, a missing `VAULT_MASTER_KEY`, an invalid
authoritative `VAULT_KEYS` ring (including production repeated-byte keys), or an
enabled webhook without its signing secret. The backend applies these checks
before it listens. `run-windows.ps1 -Production` runs a separate prerequisite
gate **before** install/build, but that launcher gate does not yet validate
`VAULT_KEYS`; ring errors therefore surface at backend boot.
`scripts/check-run-windows-contract.ps1` static-checks the launcher gate.

Integration credentials are stored as `SecretVault` rows keyed
`integration:<provider>:<field>` and are managed by the SuperAdmin
`/api/v1/settings/integrations` routes. Adapters read the vault first and use the
documented environment variable only when the row is absent; the authenticated
`POST /api/v1/settings/vault/rotate` route is the key-ring rewrap entry point.

AI credentials are separate `AiCredential` rows, never `SecretVault` or
`PlatformSetting`. They use secret-box v2 with AAD
`ai:<tenantId>:<scopeKey>:<provider>`, no plaintext cache, and the same rotation
route through `rewrapAiCredentials`. Optional `VMR_AI_*` values are fallbacks
only after enabled personal/team rows. Compose forwards them to the backend
only; it starts no model server and defines no `NEXT_PUBLIC_AI_*` flag.

Docker is the Linux path: Postgres + `migrate` + backend + frontend, with `full`/`tls`/`awx` profiles. `setup-onprem.sh` generates secrets, provisions `./tls`, writes `.env`, then starts the profile set (`--profile full --profile tls`; the non-TLS path exists only when TLS is declined). Acknowledged upgrades preserve recognized secret values but rewrite `.env`, `backend/.env`, and `frontend/.env`; unrecognized manual keys are not retained, so durable console/vault AI configuration is the supported installer path. `ansible/` carries signed playbooks (precheck, patch, postcheck, rollback, validation) used by the AWX orchestrator path.

## Verification architecture

The test layout is part of the architecture because several rules exist to stop a green run from lying:

- **Backend** — `vitest` with `fileParallelism: false`. Parallel workers fork the audit hash-chain and flake on SQLite. Test databases are **provisioned from migrations** into a per-run file, never copied from `dev.db`; `dev.db` is hashed before and after and the run aborts if it changed.
- **Frontend** — `vitest` in `node` via `hook-host.ts`, `tsc --noEmit`, `eslint`, then `next build`. Playwright is a separate runner; its `testMatch` lists seven specs (`workers: 1`, fixtures gated by `VMR_E2E_FIXTURES=1`, AI smoke on the guarded fixture).
- **Agent** — `go vet`, `go test -count=1`, and cross-compiles for Linux/Windows so a platform-specific break is caught before release.
- **Live smoke** — `backend/e2e-test.ps1` boots the real `dist/main.js`, enrolls a device, and reports exit 0 only when failures, unclaimed errors, and missing steps are all zero. Its result is the **process exit code** plus a machine-readable `E2E_EXIT_STATUS` line, not a printed sentence.
- **PowerShell contract suites** — five suites in CI (`e2e-test`, backup/restore, agent build, trivy sync, Windows lifecycle). They run on Windows because they exercise real scripts and real ports; each asserts a non-zero test count and zero skips, so a preflight abort cannot read as green.
- **Documentation contract** — `scripts/documentation-contract.test.mjs` executes the launcher, parses real parameter blocks, and dispatches the real `vmrctl` behind every documented command.
- **API contract** — `docs/api/openapi.json` is generated from the live Express tree (`npm --prefix backend run openapi:generate`); `openapi:check` fails on drift, and backend/frontend/Go contract tests pin the clients to the spec.
- **Supply chain** — the separate `supply-chain.yml` workflow gates production npm advisories at CRITICAL, the Go module via `govulncheck`, and Trivy filesystem/image findings at fixed-CRITICAL (OS packages for images), retaining full evidence artifacts; see [`security.md`](security.md#supply-chain-gates-and-evidence).

Two rules follow from the failure modes this repository has actually hit. **A test that cannot fail is worse than no test**: every new test is proved against a revert, and a negative claim needs a positive control in the same test ("no poller ran" passes if the poller never started). **A skipped destructive test is a lost wipe**: destructive suites go through one gate that *refuses* rather than skips, and assert that every declared destructive case actually executed.

## Known boundaries

Stated so a reader does not infer capability from a file name:

- **SQLite is the shipped Windows path**; Postgres is the Docker/HA path and is exercised by parity tests, not by the default launcher.
- **Redis/MinIO are optional.** With them unset, realtime is in-process plus a file journal, and command delivery is the local long-poll. Redis is only a second hop for another API instance's waiter. Rate limiting already uses Redis when `REDIS_URL` is set; otherwise it is process-local.
- **mTLS is migration mode by default**: the server may *request* a client certificate, but the app-layer fingerprint pin remains authoritative. Enforced tenants are an explicit opt-in.
- **AWX is optional, and its absence is not papered over.** When policy selects AWX and the launch is refused, the task stays `scheduled` and the operator gets a flat `{error, code}` with an `awx` discriminator — the command is never re-routed onto the agent behind the operator's back. A signed dry run that cannot be evaluated refuses with `503 DRY_RUN_UNAVAILABLE` rather than claiming success.
- **Win7 support** is a separate legacy build (Go 1.20) with its own artifact; the modern binary targets current Windows/Linux.
- **Ask AI is backend-only provider egress.** The pinned direct transport does not inherit `HTTPS_PROXY`; the console CSP never gains a provider origin. Conversation history is off by default and, when a tenant enables it and a user opts in, stores only encrypted owner-scoped threads for 30 days — never an admin-browsable transcript. The monthly token cap is soft, and without Redis the AI rate/concurrency state is per-instance.
- **What is stubbed vs shipped** is recorded per phase in `docs/adr/`; capability claims belong there, not in a comment.
