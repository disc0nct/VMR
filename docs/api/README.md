# VMR API — Route Map

Full route inventory of the Express backend (`backend/src/modules/**/routes.ts`), mounted under `/api/v1` by `backend/src/main.ts`.

The machine-readable contract is [`openapi.json`](./openapi.json), generated from the live Express tree. The block below is generated with it; the domain tables further down are hand-maintained prose and may lag behind the tree.

<!-- openapi:route-count:start -->
<!-- Generated from the mounted Express app. Edit the generator, never this block. -->

| Mount | Operations |
| --- | --- |
| `/api/v1/agent` | 23 |
| `/api/v1/agent/est` | 2 |
| `/api/v1/agent/offline-pkg` | 1 |
| `/api/v1/agents` | 10 |
| `/api/v1/ai` | 19 |
| `/api/v1/audit` | 11 |
| `/api/v1/auth` | 10 |
| `/api/v1/devices` | 10 |
| `/api/v1/enroll` | 3 |
| `/api/v1/findings` | 10 |
| `/api/v1/integrations` | 20 |
| `/api/v1/intel` | 4 |
| `/api/v1/lifecycle` | 15 |
| `/api/v1/policies` | 6 |
| `/api/v1/posture` | 10 |
| `/api/v1/remediations` | 19 |
| `/api/v1/reports` | 13 |
| `/api/v1/scans` | 3 |
| `/api/v1/settings` | 16 |
| `/api/v1/status` | 1 |
| `/api/v1/users` | 4 |
| `/metrics` | 1 |
| `app` | 2 |
| **Total** | **213** |
<!-- openapi:route-count:end -->

## Machine-readable contract

[`openapi.json`](./openapi.json) is OpenAPI 3.1 generated from the **live Express route tree**, not from a hand-written route list. Mounts are identity-checked in `backend/scripts/openapi/mounts.ts` (each live layer must be the imported router at the declared prefix), so a moved or duplicated mount fails generation instead of being documented under the wrong prefix.

- Regenerate: `npm --prefix backend run openapi:generate`
- Verify without writing: `npm --prefix backend run openapi:check` (fails on any byte drift, including the route-count block above)
- Every operation carries `x-vmr-auth` (`class`, `enforcedAt`, `writeRoles`/`requiredRoles`) and a `4XX`/`5XX` reference to the one flat `{error, code}` envelope.
- Request bodies are `JsonObject` unless the route exports a Zod schema (`x-vmr-validation: zod`) or declares multipart. Success bodies are `JsonObject` unless the handler shape was read and named; no Zod-to-OpenAPI generator and no invented key lists.
- Contract tests: `backend/tests/openapi.contract.test.ts` (mounted tree ↔ document, both directions; mount identities; refs; operationIds; roles; README counts), `frontend/lib/openapi-paths.contract.test.ts` (console path tripwire), `backend/tests/vmrctl-openapi.contract.test.ts` (CLI path tripwire), and `agent/supervisor/openapi_contract_test.go` (agent paths and action enum).

## How to read the table

- **Auth** column: `pre` = unauthenticated by design (enrollment/login bootstrap); `user` = user JWT + role check; `agent` = device identity (mTLS fingerprint / enroll token / device JWT fallback); `none` = open endpoint.
- Router-level RBAC noted inline: `read` = any authenticated role, `write` = SuperAdmin/TenantAdmin/Analyst/Operator (Auditor/Viewer excluded).
- The global gate (`backend/src/main.ts`): `agents/:id/(heartbeat|inventory|result|posture)`, `POST devices/:id/(inventory|posture)` and `remediations/:id/result` use device identity; exact `PRE_AUTH_ROUTES` are pre-auth; `POST /auth/logout` is pre-auth by design; other GETs require a JWT unless `VMR_PUBLIC_READ=true` (a development-only opt-in that makes read endpoints anonymous). Most `/agent/*` bootstrap/download routes are anonymous by design, but the discovery manifests (`server-urls`, `msu-catalog`, `trivy|posture|managers|packages/manifest`) require a device fingerprint or an authenticated JWT; `openapi.json` records each decision in `x-vmr-auth`.

## Mounted routers

| Router (module) | Mount |
|---|---|
| `authRouter` | `/api/v1/auth` |
| `enrollRouter` (auth) | `/api/v1/enroll` |
| `inventoryRouter` | `/api/v1/devices` **and** `/api/v1/agents` |
| `vulnRouter` | `/api/v1/findings` |
| `lifecycleRouter` | `/api/v1/lifecycle` |
| `remediationRouter` + `offlinePkgRouter` | `/api/v1/remediations`, `/api/v1/agent/offline-pkg` |
| `policyRouter` | `/api/v1/policies` |
| `scanRouter` | `/api/v1/scans` |
| `reportRouter` | `/api/v1/reports` |
| `auditRouter` | `/api/v1/audit` |
| `integrationRouter` | `/api/v1/integrations` |
| `intelRouter` | `/api/v1/intel` |
| `agentRouter` | `/api/v1/agent` |
| `estRouter` (agent/est.ts) | `/api/v1/agent/est` |
| `postureRouter` | `/api/v1/posture` |
| `usersRouter` | `/api/v1/users` |
| `settingsRouter` | `/api/v1/settings` |
| `statusRouter` | `/api/v1/status` |

App-level routes: `GET /api/v1/health` (no auth); `GET /metrics` (outside `/api/v1`, fail-closed `METRICS_TOKEN` bearer — query-string credentials are never accepted).

## Route map by domain

### Auth (`/api/v1/auth`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/login` | pre | Email + password; optional TOTP code when MFA is enabled. 5/5-min per-IP+email brute-force guard. |
| POST | `/logout` | pre | Revokes the presented credential and clears the `vmr_token` cookie. |
| POST | `/mfa/setup` | user, write | Disabled account: stages a new TOTP seed. Enabled account: password or current TOTP required; stages only `mfaPendingSecret`. |
| POST | `/mfa/enable` | user, write | Verifies the pending/active TOTP seed and conditionally promotes it. |
| POST | `/mfa/disable` | user, write | Password required; clears active and pending seeds. |
| GET | `/me` | user, read | Current session user. |
| POST | `/enroll-token` | user, write | Issues an enroll token for device enrollment. |
| POST | `/enroll` | pre (enroll-IP guard) | Device enrollment (CSR + basic info). |
| POST | `/enroll/validate` | pre | Validates an enroll token. |
| POST | `/verify-cert` | pre (enroll-IP guard) | Pin a device by cert fingerprint. |

### Enrollment alias (`/api/v1/enroll`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/` | pre (enroll-IP guard) | Enrollment entry point (alias surface). |
| POST | `/enroll` | pre (enroll-IP guard) | Enrollment entry point. |
| POST | `/enroll/validate` | pre | Validates an enroll token. |

### Devices — inventory (`/api/v1/devices` and `/api/v1/agents`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Device list; each row carries the stable `hostId` display label. |
| GET | `/:id` | read | Device detail (os, `hostId`, online state, last heartbeat, software, ports, services, self-update status). |
| POST | `/` | user, write | Create device. |
| PUT | `/:id` | user, write | Update device (e.g. hostname). |
| DELETE | `/:id` | user, write | Delete device (cascades agent/software/findings/tasks/scans). |
| GET | `/ingest/:jobId` | read | Inventory ingest job status. |
| GET | `/:id/posture` | read | Stored posture audit for the device. |
| POST | `/:id/inventory` | agent | Device pushes full inventory payload. |
| POST | `/:id/posture` | agent | Device pushes posture audit. |
| POST | `/:id/heartbeat` | agent | Device heartbeat (long-poll, `?wait=25000`); carries pushed commands. |

### Findings (`/api/v1/findings`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Findings list (filters: severity, kev, q, deviceId, group, includeDismissed, …). |
| GET | `/:id` | read | Finding detail. |
| GET | `/vulns/kev-by-device` | read | KEV-listed findings grouped/ranked per device. |
| GET | `/vulns/list` | read | Plain vulnerability catalog view. |
| POST | `/bulk` | user, write | Bulk-apply status transitions to findings. |
| POST | `/:id/triage` | user, write | Triage a finding. |
| POST | `/correlate` | user, write | Correlate findings with a software package. |

### Lifecycle (`/api/v1/lifecycle`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | user, read | JSON index of lifecycle subpaths. |
| GET | `/releases` | user, read | LifecycleRelease catalog (`?product=`). |
| GET | `/feed` | user, read | endoflife.date sync freshness. |
| GET | `/summary` | user, read | Fleet lifecycle rollup (EOL share, exception coverage). |
| GET | `/horizons` | user, read | Approaching-EOL devices (`?within=90|180|365`). |
| GET | `/kb-lookup/:cveId` | user, read | Windows update KB for a CVE (cached, `?deviceId=` ranking). |
| GET | `/exceptions` | user, read | EOL exceptions (`?deviceId=`). |
| POST | `/exceptions` | user, write | File a per-device EOL exception. |
| POST | `/exceptions/:id/approve` | user, write | Second-human quorum approval of an exception. |
| POST | `/evaluate/:deviceId` | user, write | Manual Windows-OS lifecycle evaluation. |
| GET | `/kb-fetch/job/:jobId` | user, write | Poll an MSU fetch job by durable id. |
| GET | `/kb-fetch/:kb` | user, write | Poll MSU fetch status by KB. |
| POST | `/kb-fetch/:kb` | user, write | Accept an MSU fetch (202 + durable job). |
| POST | `/msrc/refresh` | user, write | Trigger MSRC feed refresh. |
| POST | `/msu-upload` | user, write | Air-gap MSU upload (2 GB cap). |

### Remediation (`/api/v1/remediations`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Remediation task list. |
| GET | `/counts` | read | Task counts per device. |
| GET | `/breaker` | read | Auto-remediation circuit breaker state. |
| GET | `/digest` | read | Remediation digest. |
| GET | `/:id` | read | Task detail. |
| POST | `/preview` | Operator+ | Signed dry-run preview of a dispatch. |
| POST | `/bulk-create` | Operator+ | Create multiple tasks. |
| POST | `/breaker/reset` | user, write | Reset the auto-remediation circuit breaker. |
| POST | `/` | user, write | Create a remediation task. |
| POST | `/:id/approve` | user, write | Approve a task for dispatch. |
| POST | `/:id/reject` | user, write | Reject a task. |
| POST | `/:id/cancel` | user, write | Cancel a task. |
| POST | `/bulk` | user, write | Bulk actions over task ids (`dispatch`, `delete`). |
| POST | `/:id/schedule` | user, write | Schedule a task dispatch. |
| POST | `/:id/result` | agent | Device reports a terminal result (device identity). |
| POST | `/:id/rollback` | user, write | Roll a task back. |
| POST | `/:id/retry` | user, write | Retry a failed task. |
| POST | `/:id/verify` | user, write | Mark a task verified. |
| POST | `/:id/fallback-resolve` | user, write | Resolve via fallback path. |

### Offline packages (`/api/v1/agent/offline-pkg`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/:sha256` | agent | Serve a mirrored deb/rpm/apk/arch package by pinned sha256. |

### Policies (`/api/v1/policies`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Policy list. |
| GET | `/orchestrator/status` | read | AWX orchestrator status. |
| POST | `/` | user, write | Create a policy. |
| PATCH | `/:id` | user, write | Update a policy. |
| DELETE | `/:id` | user, write | Delete a policy. |
| POST | `/:id/trigger` | user, write | Trigger a policy. |

### Scans (`/api/v1/scans`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Scan history. |
| GET | `/:id` | read | Scan detail. |
| POST | `/trigger` | user, write | Trigger a fleet scan. |

### Reports (`/api/v1/reports`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/summary` | read | Report summary. |
| GET | `/compliance` | read | Compliance rollup. |
| GET | `/trends` | read | Trend series. |
| GET | `/evidence/:deviceId/:findingId/diff` | read | Evidence diff for one device/finding. |
| GET | `/evidence/bundle.zip` | read | Evidence bundle download. |
| GET | `/export/csv` | write | Findings CSV export (`vmr-findings-all.csv`). |
| GET | `/compliance/pdf` | read | Compliance PDF export. |
| POST | `/evidence` | read | Post/update evidence. |
| POST | `/compliance/persist` | read | Persist a compliance period. |
| GET | `/schedule` | read | Tenant report schedule, next run (UTC), SMTP status. |
| PUT | `/schedule` | write (SuperAdmin/TenantAdmin) | Create/update the per-tenant schedule. |
| POST | `/schedule/test` | write (SuperAdmin/TenantAdmin) | Send a test email; 409 when SMTP is unconfigured. |
| POST | `/schedule/run` | write (SuperAdmin/TenantAdmin) | Send the stored report now. |

### Audit (`/api/v1/audit`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Audit events. |
| GET | `/verify` | user, read (Auditor) | Full-chain hash verification by default; `?mode=incremental` verifies the fully archived checkpoint prefix + unsealed tail and never claims `sealedPrefixContentVerified` without a verified archive chain. |
| GET | `/checkpoints` | read | Signed checkpoint metadata, keyring status, and the explicit sealed-prefix limitation. |
| GET | `/checkpoints/verify` | read | Checkpoint continuity + unsealed tail verification; tail bodies are counted, never returned. |
| POST | `/checkpoints/run` | user, write (SuperAdmin) | Run a bounded checkpoint pass; optional `graceMs` (default 1h). |
| GET | `/archives` | read | Global copy-on-write archive metadata; never tenant-filtered. |
| POST | `/archives/run` | user, write (SuperAdmin) | Seal pending checkpoint windows; optional `maxPerPass` 1..96. |
| GET | `/archives/:checkpointSeq/download` | read | Exact archive (`?artifact=archive`) or signed manifest (`?artifact=manifest`) bytes with safe attachment headers. |
| GET | `/archives/:checkpointSeq/anchor` | read | Verified signed checkpoint/manifest anchor; never event bodies. |
| POST | `/` | user, write (SuperAdmin) | Append an audit event (SuperAdmin). |

### Integrations (`/api/v1/integrations`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Integration summary. |
| GET | `/webhooks` | read | Webhook list. |
| GET | `/siem/test` | read | SIEM connection test. |
| GET | `/ticketing/test` | read | Ticketing connection test, including the newest linked ticket for the caller's tenant. |
| GET | `/ticketing/tickets` | read | Per-finding ticket links (tenant-scoped; `findingId` filter). |
| GET | `/dispatches` | read | Dispatch history. |
| GET | `/logs` | read | Integration logs. |
| GET | `/providers` | read | Available providers. |
| GET | `/:provider/test` | read | Test a specific provider. |
| GET | `/n8n/workflow` | read | n8n workflow definition. |
| POST | `/webhooks` | user, write | Create a webhook. |
| POST | `/webhooks/:id/test` | user, write | Test a webhook. |
| POST | `/ticketing/jira` | user, write | Ticket a finding in Jira (ad-hoc, no link). |
| POST | `/ticketing/:provider/tickets` | user, write | Create and link one ticket per (finding, provider); retries dedupe. |
| POST | `/ticketing/tickets/:id/comment` | user, write | Push a bounded text comment to the linked ticket. |
| POST | `/ticketing/tickets/:id/close` | user, write | Close the ticket (Jira needs `JIRA_CLOSE_TRANSITION_ID`; ServiceNow uses `SNOW_CLOSE_STATE`, default 7). |
| POST | `/ticketing/webhook/:provider` | HMAC (pre-auth) | Signed inbound delivery; updates the LINK, never the finding lifecycle. |
| POST | `/awx/dispatch` | user, write | AWX dispatch. |
| POST | `/:provider/dispatch` | user, write | Dispatch to a specific provider. |
| POST | `/n8n/test` | user, write | Test the n8n integration. |

### Intel (`/api/v1/intel`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/status` | read | Intel/security status summary. |
| GET | `/kev` | read | KEV feed entries (paginated). |
| POST | `/import` | user, write | Import a threat-intel bundle (multipart). |
| POST | `/refresh` | user, write | Trigger a feed refresh. |

### Agent (`/api/v1/agent`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/install.ps1` | none | Windows installer script. |
| GET | `/install-win7.ps1` | none | Legacy (Win7) installer script. |
| GET | `/install.sh` | none | Linux installer script. |
| GET | `/server-urls` | device identity | Server URL list (enrollment allow-list). |
| GET | `/collector.py` | none | Pre-enrollment inventory collector. |
| GET | `/install-manifest` | none | Signed install manifest. |
| GET | `/download/:file` | device identity | Download a staged agent binary/tool. |
| GET | `/downloads` | device identity | List staged downloads. |
| GET | `/msu/:kb` | device identity | Stream a mirrored MSU file. |
| GET | `/msu-catalog` | device identity | MSU catalog. |
| GET | `/health` | none | Agent binary health check. |
| GET | `/trivy/manifest`, `/trivy/binary`, `/trivy/db` | device identity | Trivy tool mirror. |
| GET | `/posture/manifest`, `/posture/lynis`, `/posture/apotrope` | device identity | Posture tool mirror. |
| GET | `/managers/manifest`, `/managers/:kind` | device identity | Built-in package-manager mirror. |
| GET | `/packages/manifest`, `/packages/:app` | device identity | Offline package mirror. |
| POST | `/result-key/challenge` | agent | Result-key enrollment challenge. |
| POST | `/result-key` | agent | Redeem result-key challenge (AG-003). |

### EST (`/api/v1/agent/est`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/simpleenroll` | none (enroll-IP guard) | mTLS-style enrollment via CSR (`clientCert` presented). |
| POST | `/simplereenroll` | none (enroll-IP guard) | Certificate renewal. |

### Posture (`/api/v1/posture`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/devices/:id/remediations` | read | Posture-remediations for a device. |
| GET | `/remediations` | read | Posture remediation list. |
| GET | `/catalog` | read | Posture check catalog. |
| GET | `/findings` | read | Posture findings. |
| GET | `/devices/:id/history` | read | Posture audit history for a device. |
| GET | `/uncatalogued-top` | read | Highest-severity uncatalogued posture findings. |
| POST | `/devices/:id/audit-request` | agent | Device requests a posture audit. |
| POST | `/devices/:id/remediations` | agent | Device posts posture remediations. |
| POST | `/remediations/:id/approve` | user, write | Approve a posture remediation. |
| POST | `/remediations/:id/reject` | user, write | Reject a posture remediation. |

### Users (`/api/v1/users`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | User list. |
| POST | `/` | user, write | Create a user. |
| PATCH | `/:id` | user, write | Update a user. |
| DELETE | `/:id` | user, write | Delete a user. |

### Settings (`/api/v1/settings`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | read | Settings summary. |
| GET | `/auto-remediation` | read | Auto-remediation policy config. |
| GET | `/trivy` | read | Trivy settings. |
| GET | `/trivy/install/status` | read | Trivy install status. |
| GET | `/posture` | read | Posture settings. |
| GET | `/posture/install/status` | read | Posture tool install status. |
| GET | `/reset-preview` | user, write | Preview of a settings reset. |
| PUT | `/` | user, write (SuperAdmin) | Update settings. |
| POST | `/trivy/check`, `/trivy/install` | user, write (SuperAdmin) | Trivy version check / install. |
| POST | `/posture/install` | user, write (SuperAdmin) | Install the posture tool. |
| POST | `/packages/stage` | user, write (SuperAdmin) | Stage an offline package installer. |
| GET | `/integrations` | user, read (SuperAdmin) | Integration credential status; secret values are never returned. |
| PUT | `/integrations/:provider` | user, write (SuperAdmin) | Set/clear vault-backed integration credentials; empty clears to env fallback. |
| POST | `/vault/rotate` | user, write (SuperAdmin) | Rewrap all `SecretVault` rows under the active key ring; 409 `VAULT_ROTATION_INCOMPLETE` if any row failed or conflicted. |
| POST | `/reset` | user, write (SuperAdmin) | Reset settings. |

## Route count by domain

| Domain | Routes |
|---|---|
| Auth (`/api/v1/auth`) | 10 |
| Enrollment alias (`/api/v1/enroll`) | 3 |
| Devices (`/api/v1/devices` + `/api/v1/agents`) | 10 |
| Findings (`/api/v1/findings`) | 10 |
| Lifecycle (`/api/v1/lifecycle`) | 15 |
| Remediation (`/api/v1/remediations`) | 19 |
| Offline packages (`/api/v1/agent/offline-pkg`) | 1 |
| Policies (`/api/v1/policies`) | 6 |
| Scans (`/api/v1/scans`) | 3 |
| Reports (`/api/v1/reports`) | 13 |
| Audit (`/api/v1/audit`) | 11 |
| Integrations (`/api/v1/integrations`) | 20 |
| Intel (`/api/v1/intel`) | 4 |
| Agent (`/api/v1/agent`) | 23 |
| EST (`/api/v1/agent/est`) | 2 |
| Posture (`/api/v1/posture`) | 10 |
| Users (`/api/v1/users`) | 4 |
| Settings (`/api/v1/settings`) | 16 |
| Status (`/api/v1/status`) | 1 |
| Ask AI (`/api/v1/ai`) | 19 |
| **Total (domains listed here)** | **200** |

The generated block above counts operations per mount (213 total): it lists the `/api/v1/agents` alias mount separately from `/api/v1/devices` (+10), and also counts `/metrics` and two app-level handlers (+3), which are not domain modules in this prose table (200 + 10 + 3 = 213).
