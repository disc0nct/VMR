# VMR Production-Readiness Findings

## Campaign Metadata

- **Campaign:** VMR Production-Readiness Audit
- **Campaign date:** 2026-09-24/25
- **Scope:** frontend/UI, backend/API/ORM, workers, agent protocol, operations/configuration, and cross-stack runtime verification
- **Approved design:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`
- **Implementation plan:** `docs/superpowers/plans/2026-09-24-production-readiness-audit.md`
- **Task 11 base:** `2e7254e3bddd193974a05e9b85e35bf210f3fa98`
- **Canonical ledger date:** 2026-09-25
- **Evidence contract:** Every confirmed row has severity, exact file/line, flow, reachable-path proof, root cause, blast radius, recommended fix, regression strategy, lane source links, and verification status.
- **Canonical status rule:** Confirmed findings remain `open`; no Task 11 action changes source, configuration, tests, live services, or live data.
- **ID policy:** IDs are never reused. Merged aliases retain their lane IDs in the disposition index; the first available ID after all assigned/merged reservations is shown below.

| Prefix | Subsystem | Assigned/merged reservation | First available ID |
| --- | --- | --- | --- |
| `FE` | Frontend | `FE-001`–`FE-024` | `FE-025` |
| `BE` | Backend/API/ORM | `BE-001`–`BE-034` | `BE-035` |
| `WK` | Workers | `WK-001`–`WK-027` (with merged alias rows) | `WK-028` |
| `AG` | Agent | `AG-001`–`AG-030` (with merged alias rows) | `AG-031` |
| `OP` | Operations | `OP-001`–`OP-021` (with merged alias rows) | `OP-022` |

The former `OP-001` allocator was stale. Task 11 assigns operations IDs through `OP-021`; `OP-022` is now the first unused operations ID. Backend Task 6 review contradictions that were not represented by a lane block are `BE-031`–`BE-034`.

## Severity Summary

| Severity | Definition | Confirmed | Open | Fixed | Rejected lane candidates | Deferred contract/runtime records |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| P0 | Security breach, data loss/corruption, unsafe external action, or platform-wide outage. | 6 | 6 | 0 | 0 | 0 |
| P1 | Incorrect state or remediation, silent failure, race, persistent inconsistency, or user-blocking runtime fault. | 77 | 77 | 0 | 0 | 0 |
| P2 | Significant UI/UX inconsistency, performance bottleneck, observability gap, or operational fragility. | 47 | 47 | 0 | 0 | 0 |
| P3 | Maintainability, documentation, or cosmetic polish. | 1 | 1 | 0 | 0 | 0 |

Confirmed canonical rows: **131**. All are open. The summary excludes 58 lane-rejected candidates and the explicitly listed contract/runtime records; those are not silently promoted.

## Confirmed Findings

The table is the queue index. The authoritative proof record for each row is the matching evidence block below; merged lane reports are preserved as aliases in that block and in the disposition index.

| ID | Severity | Subsystem | Status | File | Flow | Root Cause | Fix Commit | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `BE-001` | P2 | Backend/API/ORM | open | backend/src/modules/audit/chain.test.ts:25-41,57-59; backend/src/modules/audit/routes.ts:305-325 | An Auditor or any authenticated caller of `GET /api/v1/audit/verify` waits for a full audit-chain recomputation; the two default-timeout tests exercise the same production path. | Full-chain recomputation is proportional to event count while the production-sized fixture and endpoint tests have no stable performance budget. | not-applicable-before-fix | [evidence block](#be-001-evidence-block) |
| `BE-002` | P1 | Backend/API/ORM | open | backend/tests/global-setup-isolated-db.mjs:19-49; backend/tests/msu-fetch.integration.test.ts:40-44,66-73,103-105 | A clean worktree, CI backend job, or E2E job must obtain a seeded SQLite baseline, signed MSU fixtures, and deterministic DB-backed fixtures before meaningful tests and release checks run. | Required database, fixture, and release-test inputs are operator-staged ignored files or implicit data assumptions rather than deterministic provisioned inputs. | not-applicable-before-fix | [evidence block](#be-002-evidence-block) |
| `BE-003` | P0 | Backend/API/ORM | open | backend/src/modules/agent/routes.ts:13-57,125-166,298-307,417-432; backend/src/lib/net.ts:92-115,121-131 | An operator follows an anonymous bootstrap URL, runs the generated Windows or Linux installer as Administrator/root, and the script downloads the agent binary from the URL supplied in `?serverUrl=`. | URL syntax validation is treated as origin authorization. The query parameter is allowed to override the configured/public server origin, and the installer has no signed manifest or host allow-list. | not-applicable-before-fix | [evidence block](#be-003-evidence-block) |
| `BE-004` | P1 | Backend/API/ORM | open | backend/src/modules/integration/routes.ts:19-59,397-483; backend/src/modules/integration/dispatcher.ts:172-182,249-307 | An authenticated integration operator registers/tests a webhook or n8n URL, and the backend makes a server-side request while signing/sending finding data. | The guard validates a DNS answer, not the address used by the actual connection, and the address classifier is incomplete for IPv4-mapped IPv6 and other resolver representations. | not-applicable-before-fix | [evidence block](#be-004-evidence-block) |
| `BE-005` | P1 | Backend/API/ORM | open | backend/src/middleware/auth.ts:69-90; backend/src/modules/auth/routes.ts:201-226,254-264,306-317 | An 8-hour JWT issued before a user is deleted, disabled, or demoted continues to authorize API requests and agent-path JWT fallback operations. | Authentication is stateless and blacklist-only; no session version, user-status lookup, role-change invalidation, or cookie-token revocation path exists. | not-applicable-before-fix | [evidence block](#be-005-evidence-block) |
| `BE-006` | P1 | Backend/API/ORM | open | backend/src/lib/tenant.ts:25-52; backend/src/modules/vuln/routes.ts:238-244,591-700,706-745 | A valid request whose tenant claim cannot be resolved, or a tenant lookup that transiently fails, reaches a list, aggregate, scan, webhook, or n8n probe path that treats a null tenant as “no tenant filter.” An integrati… | Null is overloaded as both “platform view” and “unknown caller tenant,” and the integration ownership model treats an absent webhook owner as an intentional global match. Conditional predicates and truthy tenant checks… | not-applicable-before-fix | [evidence block](#be-006-evidence-block) |
| `BE-007` | P1 | Backend/API/ORM | open | backend/src/modules/inventory/routes.ts:2273-2327 | Any authenticated write-role user creates a dashboard-managed device through `POST /api/v1/devices` or its `/api/v1/agents` compatibility mount. | The create route predates or bypasses the tenant-aware device write contract and has no caller-derived tenant or existence/authorization check. | not-applicable-before-fix | [evidence block](#be-007-evidence-block) |
| `BE-008` | P1 | Backend/API/ORM | open | backend/src/modules/remediation/routes.ts:58-69,846-872,945-958,1111-1125,2663-2720,2792-2794; backend/prisma/schema.sqlite.prisma:254-282 | A tenant operator creates a remediation for an allowed device while supplying a finding ID belonging to another device/tenant; later approval, result, verification, rollback, and status-promotion code follows that forei… | The task model treats `findingId` as an unconstrained label rather than a relation whose device/tenant must match the task target. | not-applicable-before-fix | [evidence block](#be-008-evidence-block) |
| `BE-009` | P1 | Backend/API/ORM | open | backend/src/main.ts:218-255,354-358; backend/src/lib/pki.ts:220-255 | An agent presents an enrolled certificate/fingerprint after the CRL file or remote CRL distribution point is missing, unreadable, malformed, or temporarily unavailable. | Revocation is treated as an optional enrichment with a negative default rather than a security decision with a positive/deny-on-unknown state. | not-applicable-before-fix | [evidence block](#be-009-evidence-block) |
| `BE-010` | P1 | Backend/API/ORM | open | backend/src/modules/auth/routes.ts:353-390; backend/src/lib/pki.ts:81-115 | A holder of a valid enrollment token calls the regular `POST /api/v1/auth/enroll` or `/api/v1/enroll` path and receives a device certificate. | There are two enrollment implementations with different validation depth; the regular route calls the lower-level issuer instead of the shared strict validator. | not-applicable-before-fix | [evidence block](#be-010-evidence-block) |
| `BE-011` | P1 | Backend/API/ORM | open | backend/src/modules/auth/routes.ts:293-303,385-429 | An operator enables or disables MFA, or an agent enrolls while the database is unavailable/partially failing. | Security-sensitive success responses are emitted after best-effort writes without a durable receipt or an explicit unavailable state. | not-applicable-before-fix | [evidence block](#be-011-evidence-block) |
| `BE-012` | P1 | Backend/API/ORM | open | backend/src/lib/db.ts:19-29,39-45; backend/src/modules/policy/routes.ts:62-94,97-127,130-145,165-203 | A configured SQLite/PostgreSQL database is reachable at request start but fails during a write, or a route uses `withDb()` for a mutation. The API can return a success-shaped response backed by process memory, or a fall… | One helper serves both reads and writes, and its fallback contract is selected from availability rather than operation type. Production/demo fallback is not gated at the call boundary, and route authors have continued t… | not-applicable-before-fix | [evidence block](#be-012-evidence-block) |
| `BE-013` | P1 | Backend/API/ORM | open | backend/src/modules/audit/routes.ts:245-274; backend/src/modules/remediation/routes.ts:413-418,1227-1231 | A state-changing operation succeeds while its audit append encounters a database outage, lock exhaustion, or non-lock Prisma error. | Audit durability is treated as best effort even though the append-only hash chain is a security/audit invariant; memory fallback is used for non-demo modes as well. | not-applicable-before-fix | [evidence block](#be-013-evidence-block) |
| `BE-014` | P1 | Backend/API/ORM | open | backend/src/lib/idempotency.ts:29-56,59-96; backend/src/modules/remediation/routes.ts:884-890,945-963 | Two concurrent remediation-create requests carry the same `Idempotency-Key` and identical payload. | Idempotency is implemented as an advisory lookup after the side effect rather than as a unique claim/transactional reservation. | not-applicable-before-fix | [evidence block](#be-014-evidence-block) |
| `BE-015` | P1 | Backend/API/ORM | open | backend/src/modules/remediation/routes.ts:1023-1050,1172-1207,1289-1314,1411-1431,2540-2574 | Concurrent approval, rejection, deletion, or retry requests act on one remediation task while a scheduler, agent result, cancel operation, or another backend process changes it. | Status checks are performed before writes, and the JSON approval/terminal transitions have no database-level version or unique operation key. The local mutex is not a distributed synchronization mechanism. | not-applicable-before-fix | [evidence block](#be-015-evidence-block) |
| `BE-016` | P1 | Backend/API/ORM | open | backend/src/modules/lifecycle/routes.ts:361-389,404-441; backend/src/modules/posture/routes.ts:327-389 | Two operators approve the same EOL exception or two-person posture remediation at nearly the same time. | A JSON text column is used as a mutable set with no portable atomic merge, revision, or normalized unique constraint. SQLite/PostgreSQL JSON representation differences make an in-memory merge especially unsuitable as th… | not-applicable-before-fix | [evidence block](#be-016-evidence-block) |
| `BE-017` | P1 | Backend/API/ORM | open | backend/src/modules/inventory/routes.ts:46-79; backend/src/lib/statuses.ts:7-12,27-28 | A scanner correlation path sees a previously verified/failed finding while an operator concurrently dismisses, false-positives, or accepts risk for it. | A read-time status decision is converted into an unconditional write; the canonical status set is used for selection but not for compare-and-set enforcement. | not-applicable-before-fix | [evidence block](#be-017-evidence-block) |
| `BE-018` | P1 | Backend/API/ORM | open | backend/src/modules/users/routes.ts:50-75,80-91 | SuperAdmin demotion/deletion occurs while another SuperAdmin changes role or deletes an account. | The invariant is implemented as an application-level count followed by an independent write, with no transaction/serializable predicate and no explicit self-delete rule. | not-applicable-before-fix | [evidence block](#be-018-evidence-block) |
| `BE-019` | P1 | Backend/API/ORM | open | backend/src/modules/policy/routes.ts:165-203; backend/src/modules/remediation/routes.ts:1518-1522,2030-2047 | A policy operator or remediation approver schedules an AWX execution whose numeric job template, target host/limit, or extra variables are taken from request data rather than a server-bound task/device contract. | AWX is treated as a generic dispatch adapter, while authorization is performed only on the API task/policy and not on the final numeric template, inventory target, or variable set. The playbook value is also passed as a… | not-applicable-before-fix | [evidence block](#be-019-evidence-block) |
| `BE-020` | P1 | Backend/API/ORM | open | backend/src/modules/remediation/awx.ts:187-212; backend/src/modules/remediation/routes.ts:2047-2062 | AWX is configured but returns a non-2xx response or an error-shaped response instead of accepting a job. | Transport/launch success is inferred from a resolved promise and ignored `ok` field rather than an explicit launch receipt. | not-applicable-before-fix | [evidence block](#be-020-evidence-block) |
| `BE-021` | P1 | Backend/API/ORM | open | backend/src/modules/settings/routes.ts:337-373; backend/src/modules/inventory/routes.ts:887-1697,1858-1923 | Fleet reset, inventory ingestion, posture ingestion, or evidence persistence is interrupted/fails after only part of its records have been written. | Business invariants span multiple tables/files, but route boundaries and helper APIs do not define one commit/rollback unit or durable run state. | not-applicable-before-fix | [evidence block](#be-021-evidence-block) |
| `BE-022` | P1 | Backend/API/ORM | open | backend/src/modules/report/routes.ts:465-505,548-566,767-772,778-867 | A tenant operator requests compliance history or persists a snapshot, and a scheduled/manual snapshot runs without an explicit tenant context. | A global cron/snapshot helper was introduced without a tenant-keyed scheduler or an explicit platform-only contract, while the read path assumes the report table is globally safe. | not-applicable-before-fix | [evidence block](#be-022-evidence-block) |
| `BE-023` | P1 | Backend/API/ORM | open | backend/src/modules/report/evidence.ts:169-198; backend/src/modules/report/routes.ts:736-755 | An authorized caller requests an evidence bundle for one device, and the server walks the evidence tree and selects files whose absolute path contains the supplied device ID. | Authorization is checked on one identifier while file selection uses a loose substring predicate over a recursive filesystem walk. | not-applicable-before-fix | [evidence block](#be-023-evidence-block) |
| `BE-024` | P1 | Backend/API/ORM | open | backend/src/main.ts:52-68,545; backend/src/modules/auth/routes.ts:172-216 | A database, filesystem, JSON, or external-service operation throws from an async Express 4 handler that does not catch or forward the rejection. | Async route functions are registered directly on Express 4 and the application relies on scattered local try/catch blocks rather than a single rejected-promise boundary. | not-applicable-before-fix | [evidence block](#be-024-evidence-block) |
| `BE-025` | P2 | Backend/API/ORM | open | backend/src/modules/integration/routes.ts:182-185,200-203,314-316,371-373,486-487; backend/src/modules/lifecycle/routes.ts:506-517 | An integration adapter, upstream fetch, MSRC refresh, or package-stage write fails and the route returns exception text directly. | Error normalization is applied only at the global funnel; route-level catch blocks construct ad hoc response bodies. | not-applicable-before-fix | [evidence block](#be-025-evidence-block) |
| `BE-026` | P2 | Backend/API/ORM | open | backend/src/modules/remediation/routes.ts:441-482; backend/src/modules/report/routes.ts:613-644 | A large fleet, evidence tree, mirrored binary, package upload, or explicitly confirmed fleet scan is viewed/staged/requested through a normal authenticated request. | Resource limits are implemented per endpoint rather than through shared query, streaming, concurrency, and byte-budget policies. Several nominal page limits are applied after the expensive read, and fleet-wide work is t… | not-applicable-before-fix | [evidence block](#be-026-evidence-block) |
| `BE-027` | P1 | Backend/API/ORM | open | backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql:1-11 | A database containing duplicate `(deviceId,vulnerabilityId)` findings is upgraded with the migration intended to enforce one finding per device/vulnerability. | The migration comment and executable migration diverged; the schema change was treated as self-cleaning without a data migration. | not-applicable-before-fix | [evidence block](#be-027-evidence-block) |
| `BE-028` | P1 | Backend/API/ORM | open | backend/src/main.ts:138,361-493,495-509,538; backend/src/modules/auth/routes.ts:241-303,306-317,436-490 | A caller reaches the entire `authRouter` through `/api/v1/enroll` rather than only the enrollment handlers. Anonymous callers can reach certificate verification; a valid read-only `Viewer`/`Auditor` token can reach MFA… | The broad `agentPath` regex is used as an authentication bypass for a prefix, while the application mounts a multi-purpose authRouter under that prefix. Route-local MFA helpers validate token authenticity but not author… | not-applicable-before-fix | [evidence block](#be-028-evidence-block) |
| `BE-029` | P1 | Backend/API/ORM | open | backend/src/modules/remediation/routes.ts:2713-2720,2792-2795,2905-2907 | An operator calls `POST /api/v1/remediations/:id/verify` for a successful task whose linked finding is already `dismissed`, `false_positive`, or `risk_accepted`. | The response derives the finding status from the local `verified` boolean instead of the persisted `findingRecord` and the conditional update count. | not-applicable-before-fix | [evidence block](#be-029-evidence-block) |
| `BE-030` | P1 | Backend/API/ORM | open | backend/src/modules/lifecycle/routes.ts:506-517; backend/src/worker/msrc-refresh.ts:22-24,73-102 | An Operator or scheduled lifecycle action calls `POST /api/v1/lifecycle/msrc/refresh` while the configured database is unavailable or the worker cannot reach it. | The worker uses an untyped all-zero return for an unavailable dependency, and the route treats every resolved stats object as a successful refresh. | not-applicable-before-fix | [evidence block](#be-030-evidence-block) |
| `BE-031` | P1 | Backend/API/ORM | open | backend/src/modules/remediation/routes.ts:690-815; backend/src/lib/tenant.ts:25-52 | An Operator or higher caller submits `POST /api/v1/remediations/bulk-create` while the caller's tenant cannot be resolved; the loop then reads findings and creates tasks using the finding tenant or a default fallback. | Tenant resolution returns an untyped null value and the bulk route treats null as permission to skip ownership comparison; finding-derived task stamping is not a substitute for caller authorization. | not-applicable-before-fix | [evidence block](#be-031-evidence-block) |
| `BE-032` | P1 | Backend/API/ORM | open | backend/src/modules/lifecycle/routes.ts:467-482; backend/src/lib/lifecycle-sync.ts:42-65,76-120 | An Operator or higher user triggers `POST /api/v1/lifecycle/evaluate/:deviceId`; the route resolves the device, then the lifecycle evaluator writes device state, vulnerability rows, findings, evidence, and audit-related… | The route treats a read-only `withDb` callback as if it enclosed the whole state machine, while the evaluator owns direct Prisma writes and has no run record or atomic commit boundary. | not-applicable-before-fix | [evidence block](#be-032-evidence-block) |
| `BE-033` | P1 | Backend/API/ORM | open | backend/src/modules/report/routes.ts:11-28,672-733; backend/src/modules/report/evidence.ts:169-198 | An authenticated caller requests or writes evidence while the configured database is unavailable; the route's ownership helper returns a synthetic owner and the evidence filesystem is read or written. | The degraded fallback models missing ownership as a successful synthetic owner instead of an explicit unavailable state, and separate read/write routes trust that sentinel. | not-applicable-before-fix | [evidence block](#be-033-evidence-block) |
| `BE-034` | P2 | Backend/API/ORM | open | backend/src/modules/lifecycle/routes.ts:503-537; backend/src/lib/msu-fetch.ts:215-239 | An Operator or higher user starts an MSU/KB fetch through `POST /api/v1/lifecycle/kb-fetch/:kb` and expects a 202 submission response while the large download, verification, and catalog write run in the background. | The route contract calls the operation asynchronous but returns the job completion promise instead of a job-accepted snapshot and a separately pollable durable job identity. | not-applicable-before-fix | [evidence block](#be-034-evidence-block) |
| `FE-001` | P1 | Frontend | open | frontend/app/findings/page.tsx:596-611, 1864-1869; frontend/components/evidence-diff.tsx:64-72, 121-138 | An operator opens the evidence modal from `/findings` to decide whether a remediation is proven fixed. | The findings-page caller manually reconstructs a partial prop shape instead of passing the complete evidence object or using a typed adapter. | not-applicable-before-fix | [evidence block](#fe-001-evidence-block) |
| `FE-002` | P1 | Frontend | open | frontend/app/page.tsx:311-372; frontend/app/findings/page.tsx:322-334, 1415-1448, 1660-1666 | An operator sees a `Verified fixed`, `False positive`, `Risk accepted`, or `Dismissed` finding and can still press Remediate from the findings queue, dashboard, or device detail. | Action eligibility is duplicated in route components and is based on role/package shape rather than one lifecycle/task-state predicate. The server’s non-bulk create path does not provide the same closed-status guard as… | not-applicable-before-fix | [evidence block](#fe-002-evidence-block) |
| `FE-003` | P1 | Frontend | open | frontend/app/devices/[id]/page.tsx:407-425, 578-590, 1385-1410; backend/src/modules/remediation/routes.ts:2385-2407 | An operator presses the generic Rollback button on a device with multiple remediation tasks and confirms the reason. | The device page models rollback as a page-level action rather than a target-specific task operation. | not-applicable-before-fix | [evidence block](#fe-003-evidence-block) |
| `FE-004` | P1 | Frontend | open | frontend/app/settings/page.tsx:149-177, 350-356, 527-536, 569-572; backend/src/modules/settings/routes.ts:85-103 | A SuperAdmin changes auto-remediation, auto-verification, package retention, or Trivy auto-update and the server rejects or loses the request. | The page conflates optimistic UI state with persisted state and has no pending snapshot/rollback contract. | not-applicable-before-fix | [evidence block](#fe-004-evidence-block) |
| `FE-005` | P1 | Frontend | open | frontend/app/eol/page.tsx:268-304; backend/src/modules/vuln/routes.ts:200-216 | An operator exports the lifecycle inventory as a CSV/audit artifact and relies on its `kevCount` field. | The export derives an aggregate from a bounded list endpoint instead of a server aggregate or a complete paginated walk. | not-applicable-before-fix | [evidence block](#fe-005-evidence-block) |
| `FE-006` | P2 | Frontend | open | frontend/app/findings/page.tsx:987-1061; frontend/app/remediations/page.tsx:637-663 | An operator uses status filters on a tablet or phone. | The layout assumes the tab list can shrink/wrap like ordinary flex content even though each tab has `whitespace-nowrap` and the parent does not provide overflow semantics. | not-applicable-before-fix | [evidence block](#fe-006-evidence-block) |
| `FE-007` | P2 | Frontend | open | frontend/app/eol/page.tsx:446-532 | An operator scans the lifecycle table to decide whether to request an exception or inspect findings. | Row rendering grew a second action without updating the header/cell contract. | not-applicable-before-fix | [evidence block](#fe-007-evidence-block) |
| `FE-008` | P2 | Frontend | open | frontend/app/posture/page.tsx:68-170, 318-334, 336-387, 465-504 | An operator opens Posture while requests are in flight or an audit/remediation action fails. | Loading, success, and error are represented by the same array/message shape rather than a discriminated request state; action messages do not carry a status. | not-applicable-before-fix | [evidence block](#fe-008-evidence-block) |
| `FE-009` | P2 | Frontend | open | frontend/app/posture/page.tsx:344-369 | A keyboard or assistive-technology user navigates from a host card to device detail or requests an audit. | A card-level link and an action-level button were combined without a sibling action region or a single composite control contract. | not-applicable-before-fix | [evidence block](#fe-009-evidence-block) |
| `FE-010` | P2 | Frontend | open | frontend/app/findings/page.tsx:1403-1412, 1444-1452; frontend/app/settings/page.tsx:26-39, 683-705 | A keyboard or screen-reader user focuses a disabled or informational action to hear why it is unavailable or what it does. | Tooltip trigger composition is being added as an extra interactive wrapper instead of using the installed HeroUI v3 trigger contract on the single interactive element. | not-applicable-before-fix | [evidence block](#fe-010-evidence-block) |
| `FE-011` | P2 | Frontend | open | frontend/app/findings/page.tsx:811-824, 397-460 | An operator searches for a CVE, package, or keyword in a large findings queue. | UI scroll preservation was treated as search throttling; there is no separate input/submitted-query state or debounce interval. | not-applicable-before-fix | [evidence block](#fe-011-evidence-block) |
| `FE-012` | P2 | Frontend | open | frontend/app/findings/page.tsx:344-364, 891-912, 1063-1080 | An operator combines a risk slider with a severity dropdown. | Two controls independently own the same lower-bound query parameter with last-write-wins behavior. | not-applicable-before-fix | [evidence block](#fe-012-evidence-block) |
| `FE-013` | P2 | Frontend | open | frontend/app/findings/page.tsx:471-486; frontend/app/eol/page.tsx:128-133, 336-338 | An operator follows a dashboard/status deep link, then uses browser back/forward or clicks another in-app link to the same route. | URL-to-state readers are one-way, presence-only patches rather than a complete parser that replaces the current filter state on every query transition. | not-applicable-before-fix | [evidence block](#fe-013-evidence-block) |
| `FE-014` | P2 | Frontend | open | frontend/app/audit/page.tsx:187-209, 223-262, 508-513; backend/src/modules/audit/routes.ts:333-397 | An auditor searches, date-filters, or pages through the audit trail. | The page adopted client-side filtering/pagination without carrying the server’s total/offset contract or a truncation indicator. | not-applicable-before-fix | [evidence block](#fe-014-evidence-block) |
| `FE-015` | P2 | Frontend | open | frontend/components/maintenance-calendar.tsx:22-39, 42-74, 100-116, 164-205 | An operator configures a weekly Sunday maintenance window and checks the calendar/next occurrences before dispatch. | The humanizer normalizes DOW 7, while the grid and occurrence walker do not share that normalization. | not-applicable-before-fix | [evidence block](#fe-015-evidence-block) |
| `FE-016` | P2 | Frontend | open | frontend/app/settings/page.tsx:16-42, 399-407, 418-455; backend/src/modules/settings/routes.ts:69-103 | An Operator or TenantAdmin opens Settings and tries to change maintenance enforcement, default scan group, or scan frequency. | Permission gating was applied to some toggles but not all writes in the same settings section. | not-applicable-before-fix | [evidence block](#fe-016-evidence-block) |
| `FE-017` | P2 | Frontend | open | frontend/app/policies/page.tsx:93-96, 173-187, 336-343; frontend/components/rbac.tsx:26-36 | An Operator or TenantAdmin attempts to delete a policy from the Policies page. | The page contains a second, stale role policy instead of using the shared permission map/backend contract. | not-applicable-before-fix | [evidence block](#fe-017-evidence-block) |
| `FE-018` | P2 | Frontend | open | frontend/components/toast.tsx:24-45; frontend/app/users/page.tsx:120-124, 289 | A write fails and the page reports the failure through `PopupToast` without an explicit `status`/`ok` prop. | Error semantics are inferred from a brittle English substring list instead of being carried as a typed status at the call site. | not-applicable-before-fix | [evidence block](#fe-018-evidence-block) |
| `FE-019` | P2 | Frontend | open | frontend/components/api.ts:92-112; frontend/app/users/page.tsx:98-108 | A reverse proxy, incompatible backend, or malformed 2xx response returns an empty/non-JSON body. | The central client collapses “valid JSON object,” “no content,” and “invalid body” into one fulfilled value while the route layer has no response schema boundary. | not-applicable-before-fix | [evidence block](#fe-019-evidence-block) |
| `FE-020` | P2 | Frontend | open | frontend/app/integrations/page.tsx:119-129, 190-210, 225-261 | An operator needs to test the Wazuh/CEF adapter in a clean or fully remediated fleet. | The control’s visibility is coupled to optional test data even though the action has a valid no-data fallback. | not-applicable-before-fix | [evidence block](#fe-020-evidence-block) |
| `FE-021` | P2 | Frontend | open | frontend/app/reports/page.tsx:107-185, 489-510; backend/src/modules/report/routes.ts:613-645, 736-763 | An Analyst/Operator/TenantAdmin uses the Reports “Exports & bundle verify” card. | Export UI treats backend scope/role requirements as universal and has no device-selection contract. | not-applicable-before-fix | [evidence block](#fe-021-evidence-block) |
| `FE-022` | P2 | Frontend | open | frontend/app/reports/page.tsx:61-105, 263-302, 409-475; backend/src/modules/report/routes.ts:146-150, 508-530, 548-597 | An executive selects 7d/30d/90d and compares KPI, burndown, and compliance cards. | The period control is wired to a request parameter whose summary implementation does not filter by that parameter, and the UI does not distinguish all-time summary from period-specific compliance. | not-applicable-before-fix | [evidence block](#fe-022-evidence-block) |
| `FE-023` | P2 | Frontend | open | frontend/app/remediations/page.tsx:206-254, 319-345, 638-660 | An operator reads queue status counts before choosing a tab. | The All count is coupled to the active page window rather than the server total/count aggregate. | not-applicable-before-fix | [evidence block](#fe-023-evidence-block) |
| `FE-024` | P2 | Frontend | open | frontend/app/devices/[id]/page.tsx:786-799; frontend/app/posture/page.tsx:344-366 | A Viewer or Auditor opens a device detail page and encounters an enabled-looking posture audit action. | The same action has different role contracts on two surfaces, and the device page does not consume the shared posture capability gate. | not-applicable-before-fix | [evidence block](#fe-024-evidence-block) |
| `WK-002` | P1 | Workers | open | backend/src/worker/ingest-queue.ts:223-240,285-287,353-374,400-405; backend/src/worker/ingest-queue.ts:243-265 | A job reaches `processing` and `processInventoryJob()` blocks on a database lock, Prisma pool exhaustion, filesystem operation, or other unresolved promise. The queue stops counting that job as pending and never retries… | The in-memory active counter is treated as a lease, but it has no expiry and is not durable or shared across processes. | not-applicable-before-fix | [evidence block](#wk-002-evidence-block) |
| `WK-003` | P1 | Workers | open | backend/src/worker/ingest-queue.ts:297-301,184-193,199-218,243-280 | A successfully processed inventory job is removed from disk, then the process crashes or the journal append fails before the `done` event is durable. On restart, replay sees the original `enqueued` entry with no payload… | The payload file and journal are not one atomic state transition, and the reader ignores rotated journals despite comments claiming the journal keeps history. | not-applicable-before-fix | [evidence block](#wk-003-evidence-block) |
| `WK-004` | P1 | Workers | open | backend/src/worker/auto-dispatch.ts:91-106; backend/src/modules/remediation/routes.ts:1766-1772 | A scheduled task is rejected by the manager/KB/fallback gate. While the worker is between the core response and its own update, a manual schedule or another dispatcher moves the task to `dispatched`. The worker then unc… | Check/core-decision and worker state transition are separate, and the terminal branch uses an unconditional primary-key update. | not-applicable-before-fix | [evidence block](#wk-004-evidence-block) |
| `WK-005` | P1 | Workers | open | backend/src/worker/auto-dispatch.ts:42-56,120-142,344-367 | A scheduled task encounters a transient or deterministic exception in `dispatchTaskCore()` (database read failure, policy/module failure, malformed state, or an unexpected throw). The worker converts the throw to `{stat… | Error classification is incomplete and the “leave for next tick” branch has no attempt ceiling, backoff, or terminal observability. | not-applicable-before-fix | [evidence block](#wk-005-evidence-block) |
| `WK-006` | P1 | Workers | open | backend/src/worker/auto-dispatch.ts:304-333; backend/src/worker/auto-dispatch.ts:325-328 | A finding is `remediation_approved` or `in_progress` with no open task at the instant of the count. Before the unconditional update executes, an operator, inventory trigger, or another worker creates/approves a task. Re… | Orphan detection and demotion are not one compare-and-set operation, and a live task can appear between the two database calls. | not-applicable-before-fix | [evidence block](#wk-006-evidence-block) |
| `WK-007` | P1 | Workers | open | backend/src/worker/task-timeouts.ts:154-184,197-210; backend/src/worker/auto-dispatch.ts:83-87 | The timeout transaction creates a new `scheduled` retry, commits, and then performs `promoteLinkedFinding(...,'failed', ['in_progress','remediation_approved'])`. An operator can manually dispatch the retry, or the auto-… | The retry relationship and the finding state transition are not atomically linked, and post-commit side effects are not revalidated against the newly created task. | not-applicable-before-fix | [evidence block](#wk-007-evidence-block) |
| `WK-008` | P1 | Workers | open | backend/src/modules/inventory/routes.ts:235-250,311-327; backend/src/worker/auto-dispatch.ts:269-290 | Inventory-time auto-remediation, backlog sweep, and manual/bulk creation can evaluate the same finding at the same time. Each sees no open task and each creates a separate remediation task. | Application-level deduplication is used where a durable idempotency/claim key is required. | not-applicable-before-fix | [evidence block](#wk-008-evidence-block) |
| `WK-009` | P2 | Workers | open | backend/src/worker/auto-dispatch.ts:156-215; backend/src/worker/auto-dispatch.ts:202-215 | A high-risk backlog receives new findings, risk-score changes, removals, or policy-driven status changes while the 25-row sweep window is rotating. `skip: sweepOffset` is applied to an order containing only `riskScore d… | Offset pagination was used for a mutable, non-unique sort instead of a keyset cursor or durable candidate IDs. | not-applicable-before-fix | [evidence block](#wk-009-evidence-block) |
| `WK-010` | P2 | Workers | open | backend/src/worker/scan-scheduler.ts:148-164,213-225; backend/prisma/schema.sqlite.prisma:241-252 | Two scheduler processes can both observe zero inflight scans and create requested rows before either performs the oldest-wins cleanup. A row can therefore be temporarily duplicated and can be collected by an agent befor… | The code uses an eventually consistent cleanup step as a substitute for an atomic one-inflight invariant. | not-applicable-before-fix | [evidence block](#wk-010-evidence-block) |
| `WK-011` | P1 | Workers | open | backend/src/worker/scan-watchdog.ts:45-72; backend/src/modules/inventory/routes.ts:1619-1629 | A requested/running scan exceeds the watchdog budget. The watchdog conditionally marks it failed. A late inventory for the same device then reads the open scan list, observes the row before the watchdog write, and uncon… | Inventory completion is a read-then-unconditional-write path rather than a conditional state transition. | not-applicable-before-fix | [evidence block](#wk-011-evidence-block) |
| `WK-012` | P1 | Workers | open | backend/src/worker/offline-bundle-gc.ts:95-132,135-181; backend/src/modules/remediation/routes.ts:3050-3053,3179-3182 | An operator resolves a failed locate/version task and receives offline bundle params, but no remediation task exists yet. GC can then snapshot references, delete the expired bundle, and only afterward can the operator s… | A point-in-time reference set is treated as a deletion lock across a resolver-return/GC/create handoff that has no durable ownership. | not-applicable-before-fix | [evidence block](#wk-012-evidence-block) |
| `WK-013` | P1 | Workers | open | backend/src/modules/posture/routes.ts:844-887,889-910; backend/src/modules/posture/routes.ts:752-770 | A dispatched posture remediation or audit request crosses the 24-hour cutoff. The sweeper snapshots it, then the agent result or operator reject wins. The sweeper later writes `approved`, `failed`, or `expired` uncondit… | A stale retry/recovery decision is not compare-and-set against the current row state. | not-applicable-before-fix | [evidence block](#wk-013-evidence-block) |
| `WK-014` | P2 | Workers | open | backend/src/worker/posture-sweep.ts:18-23,23-97,100-118 | A daily posture pass takes longer than 24 hours, or an operator/test invokes `sweepPostureDaily()` while the timer pass is active. Stuck remediation recovery and retention can run concurrently, and a failed stage is ret… | Daily scheduling is treated as an implicit singleton, and per-stage failure is not represented in a durable outcome. | not-applicable-before-fix | [evidence block](#wk-014-evidence-block) |
| `WK-015` | P2 | Workers | open | backend/src/modules/posture/routes.ts:850-867,890-903 | A fleet has more than 200 stale dispatched remediations/requested audits. Results, rejections, or new heartbeats change `updatedAt` while the sweeper is collecting pages. `skip` is incremented against an order containin… | Offset paging over mutable status timestamps is treated as stable traversal. | not-applicable-before-fix | [evidence block](#wk-015-evidence-block) |
| `WK-016` | P2 | Workers | open | backend/src/worker/slaChecker.ts:25-59,68-124,126-151,161-167 | A large overdue set or slow audit/webhook dispatch makes one pass exceed the configured interval. The next interval starts another pass over the same rows, producing duplicate `sla.overdue` audits and webhook calls. The… | Timer ownership and notification volume are not bounded independently of query page size. | not-applicable-before-fix | [evidence block](#wk-016-evidence-block) |
| `WK-017` | P2 | Workers | open | backend/src/worker/epss-refresh.ts:10,28-61,101-109; backend/src/modules/intel/epss.ts:53-69,112-133 | Operators configure `EPSS_REFRESH`, `EPSS_REFRESH_INTERVAL_MS`, or `EPSS_REFRESH_BATCH`, or a selected CVE's database update repeatedly fails. The worker can run when explicitly disabled, take zero/unbounded work, or ke… | Configuration parsing, per-item failure scheduling, and cache access are not bounded or made durable. | not-applicable-before-fix | [evidence block](#wk-017-evidence-block) |
| `WK-018` | P2 | Workers | open | backend/src/worker/msrc-refresh.ts:22-57,71-100,114-128; backend/prisma/schema.sqlite.prisma:285-295 | Two backend processes run the 10-minute MSRC tick against the same pending CVE. Both perform the external lookup and both pass `findFirst` before either insert commits. | In-memory exclusion is used as a multi-process singleton and duplicate detector. | not-applicable-before-fix | [evidence block](#wk-018-evidence-block) |
| `WK-019` | P2 | Workers | open | backend/src/worker/msrc-refresh.ts:53-60,71-103 | A Windows `*` Patch points to a vulnerability whose `cveId` is malformed or outside the strict MSRC format. The row is selected in `pending`, reaches `continue` before `checked`, and remains pending on every run. | Poison filtering is not converted into a durable terminal/quarantined state, and selection is not cursor-based past invalid records. | not-applicable-before-fix | [evidence block](#wk-019-evidence-block) |
| `WK-020` | P2 | Workers | open | backend/src/worker/lifecycle-feed.ts:249-265,306-329 | One product fetch or several cycle writes fail while another product succeeds. The feed status is set to `ok` because `added + updated > 0`; the detail string does not include the failed count, and per-cycle write error… | Aggregate success is treated as whole-feed health; error accounting is not durable or complete. | not-applicable-before-fix | [evidence block](#wk-020-evidence-block) |
| `WK-021` | P2 | Workers | open | backend/src/worker/lifecycle-feed.ts:249-316,367-375; backend/src/modules/lifecycle/routes.ts:17 | Multiple backend replicas can run the weekly lifecycle-feed timer against the same products concurrently. A slow timer pass can overlap the next replica's pass. | Import-side-effect scheduling is treated as singleton ownership without a distributed lease. | not-applicable-before-fix | [evidence block](#wk-021-evidence-block) |
| `WK-022` | P2 | Workers | open | backend/src/worker/command-bus.ts:39-50,59-77; backend/src/lib/nats.ts:71-84,92-99,109-139 | `NATS_URL` and the optional `nats` package are configured. The import-time `ensureCommandBus()` is still connecting asynchronously when dispatch runs, or a broker connection later drops. `publishCommand()` returns `deli… | Transport readiness, delivery acknowledgement, and subscription recovery are not represented; optional NATS is treated as a successful fire-and-forget path. | not-applicable-before-fix | [evidence block](#wk-022-evidence-block) |
| `WK-023` | P1 | Workers | open | backend/src/worker/trivy-release.ts:127-140,166-186,257-274,280-291 | On a tick, `checkTrivyRelease()` may call `syncTrivyMirror()` while `syncTrivyDbIfStale()` is already executing the staged Trivy binary and writing `trivy-db.tar.gz`. A second backend replica can run the same pair concu… | Two independent asynchronous operations share mutable files and an executable with no ownership protocol. | not-applicable-before-fix | [evidence block](#wk-023-evidence-block) |
| `WK-024` | P2 | Workers | open | backend/src/worker/trivy-release.ts:173-186,257-270 | The staged `trivy` download or the `tar` command exits nonzero/times out, but an old `trivy.db` file already exists in the local cache. The callback resolves as if successful, the old DB is archived, `trivy.db_synced` i… | Child-process completion is treated as success without checking exit status, output, freshness, or archive validity. | not-applicable-before-fix | [evidence block](#wk-024-evidence-block) |
| `WK-025` | P1 | Workers | open | backend/src/worker/trivy-release.ts:200-231,257-274; backend/src/worker/trivy-release.ts:258-262 | A release asset response is tampered with, redirected unexpectedly, or replaced upstream. The watcher writes the bytes as the server's scanner mirror and later executes the downloaded Windows binary to refresh the DB. | The worker's comment says “verify, stage,” but the implementation verifies transport status only and has no trusted digest source. | not-applicable-before-fix | [evidence block](#wk-025-evidence-block) |
| `WK-026` | P2 | Workers | open | backend/src/main.ts:634-652; backend/src/worker/task-timeouts.ts:229-232 | SIGTERM/SIGINT closes the HTTP server and disconnects Prisma, but no worker is signaled to stop claiming work, no active job is drained, and no timer handle is cleared. A long worker operation can race `$disconnect()` o… | Worker lifecycle is decentralized module side effects rather than an application-owned dependency with coordinated shutdown. | not-applicable-before-fix | [evidence block](#wk-026-evidence-block) |
| `WK-027` | P2 | Workers | open | backend/src/worker/ingest-queue.ts:325-350,353-374,383-405 | Two backend processes share a persistent ingest directory (or otherwise receive work for the same device) and both list the same pending job. Each local `Set` accepts its own claim, so `processInventoryJob()` runs concu… | The implementation assumes a single backend process even though the repository documents HA/N-replica operation and the campaign scope includes singleton ownership. | not-applicable-before-fix | [evidence block](#wk-027-evidence-block) |
| `AG-001` | P0 | Agent | open | backend/src/modules/remediation/routes.ts:892-930,2059-2069; backend/src/modules/inventory/routes.ts:2073-2092 | An operator schedules a signed remediation; the server adds mirrored MSU/MSI URL and digest fields, the heartbeat transports the command, and the agent executes the parameters as a privileged action. | The protocol signs a mutable field rather than one versioned canonical command envelope, and server-side enrichment occurs after signing. | not-applicable-before-fix | [evidence block](#ag-001-evidence-block) |
| `AG-002` | P0 | Agent | open | backend/src/modules/remediation/routes.ts:58-69,932-956,2030-2035,2065-2069; agent/supervisor/main.go:2442-2556 | An operator creates a dry-run remediation and expects package, service, registry, firewall, script, reboot, snapshot, or self-update work not to occur. | Dry-run is a persistence/UI concern rather than a signed command-protocol invariant, and the alternate AWX adapter is the only consumer that receives it. | not-applicable-before-fix | [evidence block](#ag-002-evidence-block) |
| `AG-003` | P0 | Agent | open | backend/src/main.ts:361-433; backend/src/modules/remediation/routes.ts:2078-2088,2115-2179,2361-2377 | A party holding a valid device identity, fingerprint/JWT fallback, or compromised device key posts a result for a live task and the server treats claimed exit/output as authenticated evidence. | Device authentication and result attestation are conflated; the server acts as a notary for unverified result bytes rather than requiring a device-held signing key or command-bound proof. | not-applicable-before-fix | [evidence block](#ag-003-evidence-block) |
| `AG-004` | P1 | Agent | open | backend/src/modules/auth/routes.ts:41-75,320-338,353-429,438-450 | An operator mints a 15-minute enrollment token, shares it with an installer, and an interceptor or copied installer reuses it during the validity window. | The code calls the token one-time in comments but implements a short-lived bearer token with no durable replay state. | not-applicable-before-fix | [evidence block](#ag-004-evidence-block) |
| `AG-005` | P1 | Agent | open | backend/src/lib/pki.ts:43-74,130-150; agent/supervisor/main.go:4403-4418,4652-4658,4781-4823 | The backend restarts after a partial write, disk cleanup, restore, or corruption and attempts to sign commands or verify agent certificates. | Trust files are treated as disposable caches rather than durable key-lifecycle state; corruption is converted into trust rotation without a coordinated protocol. | not-applicable-before-fix | [evidence block](#ag-005-evidence-block) |
| `AG-007` | P0 | Agent | open | agent/supervisor/main.go:302-306,372-445,4646-4658; agent/supervisor/failover.go:41-50,152-193,298-325 | An agent rotates to a backup server, follows a redirect, receives an advertised server list, or is installed with a TLS server whose LAN failover list is generated from physical interfaces. | Origin authorization is delegated to URL syntax, redirect policy, and an untrusted server response rather than a pinned origin set; transport confidentiality is not tied to the advertised failover scheme. | not-applicable-before-fix | [evidence block](#ag-007-evidence-block) |
| `AG-009` | P1 | Agent | open | agent/supervisor/main.go:5574-5617,5622-5655,5711-5748,5871-5958,796-815; agent/supervisor/packages.go:120-142 | A host without a server mirror falls back to public Trivy/osquery/GitHub artifacts, then runs the downloaded scanner or installs a downloaded package as root/SYSTEM. | Public fallback is treated as a trusted executable source without independent digest/signature verification, origin restriction, or a bounded response contract. | not-applicable-before-fix | [evidence block](#ag-009-evidence-block) |
| `AG-010` | P1 | Agent | open | backend/src/modules/remediation/routes.ts:58-76; agent/supervisor/main.go:2619-2685,2814-2819,3906-3964,4165-4180,4360-4379 | A write-role caller who can already schedule the existing `script_run_sandboxed` PowerShell capability submits a WUA action with a malformed KB filter, and the Windows service constructs a different WUA script from that… | The action-specific interpolation contract was hardened for patch installation but not repeated for WUA's separately constructed script, even though the caller already has an authorized script-execution capability. | not-applicable-before-fix | [evidence block](#ag-010-evidence-block) |
| `AG-011` | P1 | Agent | open | agent/supervisor/main.go:2619-2685,4165-4180,4350-4379; agent/supervisor/agentlog.go:60-90 | The privileged agent runs `config_hardening` or `script_run_sandboxed` on a host with unprivileged local users or a shared temporary directory. | Temporary files use predictable shared-directory paths rather than a private no-follow directory, and the low-privilege contract has a privileged fallback. | not-applicable-before-fix | [evidence block](#ag-011-evidence-block) |
| `AG-012` | P1 | Agent | open | agent/supervisor/main.go:5303-5320,5410-5432,5435-5487,5828-5868; agent/supervisor/managers.go:436-463 | A server-mirrored Trivy DB, posture tarball, manager package, or public Trivy ZIP expands on a host with limited disk/CPU. | Transport-size limits are treated as extraction-size limits, and archive publication is not a bounded staging transaction. | not-applicable-before-fix | [evidence block](#ag-012-evidence-block) |
| `AG-013` | P1 | Agent | open | agent/supervisor/main.go:486-577,2523-2539; backend/src/main.ts:102-119 | A package manager, WUA, script, PowerShell, or auditor emits large stdout/stderr during a remediation or scan. | Resource limiting and evidence retention are applied only at the final JSON boundary, not at command capture. | not-applicable-before-fix | [evidence block](#ag-013-evidence-block) |
| `AG-014` | P1 | Agent | open | backend/src/modules/remediation/timeouts.ts:8-40; backend/src/worker/task-timeouts.ts:70-110,127-170 | A legitimate slow package/patch/rollback or tool installer exceeds the server budget, or a timed-out manager leaves child processes and locks behind. | Timeouts are duplicated constants rather than one end-to-end budget, and cancellation is not process-tree/lease aware. | not-applicable-before-fix | [evidence block](#ag-014-evidence-block) |
| `AG-015` | P1 | Agent | open | shared/types.ts:19-29; agent/supervisor/main.go:77-88,4661-4688 | A caller uses a shared action name, or an invalid/unsupported task remains at the front of a command batch while later work waits. | Action names are duplicated in TypeScript, Go, schema, posture, and UI rather than generated from one protocol definition; command collection has no fair claim/ack cursor. | not-applicable-before-fix | [evidence block](#ag-015-evidence-block) |
| `AG-016` | P1 | Agent | open | agent/supervisor/main.go:2726-2733,2774-2789,3862-3877,3955-3964; backend/src/modules/remediation/routes.ts:2180-2183,2238 | A Windows patch or WUA installation succeeds but requires reboot; the task result and device UI should tell the operator that the change is not active until reboot. | Reboot-required semantics are encoded as process exit/prose rather than a structured result field, and the agent normalizes away the machine-readable code. | not-applicable-before-fix | [evidence block](#ag-016-evidence-block) |
| `AG-017` | P1 | Agent | open | backend/src/modules/remediation/validation.ts:31-40,43-63,67-103,106-175; backend/src/modules/remediation/routes.ts:2402-2406,2452-2532 | An operator rolls back a patch, package, service, registry, firewall, language, or configuration task and expects a compensating action to execute safely. | Rollback is represented as an ordinary action plus ad-hoc flags rather than a typed compensating operation with its own executor and dispatch policy. | not-applicable-before-fix | [evidence block](#ag-017-evidence-block) |
| `AG-018` | P1 | Agent | open | backend/src/modules/remediation/routes.ts:1955-1956; backend/src/modules/remediation/validation.ts:43-63 | A package is upgraded from version A to B, then an operator requests rollback; the inverse should restore A, not select B or an empty derived value. | `preState` contains requested inputs, and no immutable pre-execution inventory/version record is bound to the task. | not-applicable-before-fix | [evidence block](#ag-018-evidence-block) |
| `AG-019` | P1 | Agent | open | agent/supervisor/main.go:2030-2087,2150-2165,3631-3733; agent/supervisor/collectors.go:441-457 | A Red Hat-family package with version `1.2.3-4.el9` is inventoried, updated, postchecked, or rolled back. | RPM's version tuple is reduced to one field at collection time rather than represented according to the vendor dialect. | not-applicable-before-fix | [evidence block](#ag-019-evidence-block) |
| `AG-020` | P1 | Agent | open | backend/src/modules/remediation/routes.ts:1809-1831; agent/supervisor/main.go:2510-2520,4660-4688 | Two package/patch tasks are dispatched concurrently, or one heartbeat response contains multiple package commands. | Mutual exclusion is a best-effort database read plus operator override, with no execution owner/lease at the host process. | not-applicable-before-fix | [evidence block](#ag-020-evidence-block) |
| `AG-021` | P1 | Agent | open | backend/src/modules/remediation/routes.ts:1839-1882; backend/src/modules/remediation/precheck.ts:3-21 | A package/patch task is scheduled while the host has no fresh disk telemetry, a full volume, or a caller-supplied synthetic value. | Scheduling prioritizes backward compatibility over a trustworthy host-measured precondition; injected values are labeled but not separated from measured values. | not-applicable-before-fix | [evidence block](#ag-021-evidence-block) |
| `AG-022` | P1 | Agent | open | agent/supervisor/main.go:4665-4720; backend/src/modules/inventory/routes.ts:2073-2075,2082-2100 | A service restart, crash, deploy, or command timeout occurs after the server marked a task dispatched but before its result was durably accepted. | Idempotency is a bounded in-memory observation rather than a durable task attempt/lease with result reconciliation. | not-applicable-before-fix | [evidence block](#ag-022-evidence-block) |
| `AG-023` | P1 | Agent | open | agent/supervisor/main.go:2487-2550,4873-4926,5086-5201; backend/src/modules/inventory/routes.ts:2040-2062 | A fleet rollout sends `self_update`; the agent downloads and stages bytes, but swap, service restart, architecture check, or new heartbeat fails. | Staging, installation, restart, and post-restart liveness are separate operations, but the protocol uses the staging result as the terminal rollout receipt. | not-applicable-before-fix | [evidence block](#ag-023-evidence-block) |
| `AG-024` | P2 | Agent | open | agent/supervisor/main.go:2523-2539,4686-4688; agent/supervisor/agentlog.go:60-90,102-145 | A signed script, registry/config action, package manager, or posture tool emits credentials, URLs, host details, or operator code in stdout/stderr or task parameters. | Diagnostics are treated as harmless text even though task params and output are untrusted, potentially sensitive, and retained across local, server, evidence, and UI boundaries. | not-applicable-before-fix | [evidence block](#ag-024-evidence-block) |
| `AG-025` | P1 | Agent | open | backend/src/lib/agent-binary.ts:19-54; backend/src/modules/inventory/routes.ts:1982-2038 | A Windows host reports an OS/build string and the heartbeat self-update path selects the artifact to download and execute. | A security/OS compatibility derivation is copied into the heartbeat module instead of imported from one library, and artifact resolution/hashing is separately duplicated. | not-applicable-before-fix | [evidence block](#ag-025-evidence-block) |
| `AG-026` | P2 | Agent | open | agent/supervisor/main.go:5574-5617,5683-5705 | A dnf/yum host has no server Trivy mirror and relies on the agent's public/repository bootstrap path. | A shell command language was assumed in a helper that deliberately uses direct argv execution. | not-applicable-before-fix | [evidence block](#ag-026-evidence-block) |
| `AG-027` | P1 | Agent | open | agent/supervisor/collectors.go:1483-1528; backend/src/modules/remediation/routes.ts:1622-1657,1697-1715 | A host has only `python`/`python3`/`py -m pip` and an operator schedules `pip_update`. | Capability discovery, executor fallback candidates, and server gate vocabulary are independently maintained. | not-applicable-before-fix | [evidence block](#ag-027-evidence-block) |
| `AG-028` | P1 | Agent | open | agent/supervisor/service_windows.go:91-124; agent/supervisor/main.go:2442-2550,5965-6076 | An operator stops/restarts the Windows service during inventory, scan, posture audit, or remediation. | Service control is a delayed process kill rather than an application lifecycle protocol. | not-applicable-before-fix | [evidence block](#ag-028-evidence-block) |
| `AG-029` | P1 | Agent | open | backend/src/modules/agent/est.ts:258-316,498-519; agent/supervisor/est.go:288-314,351-424,570-623 | A device at or above 80% certificate lifetime renews with EST; the server updates `Device.certFingerprint`/expiry and the agent writes the new certificate/key/fingerprint. | Rotation is a two-party state transition without a two-phase commit, acknowledgment, atomic pair write, or rollback to the old pin. | not-applicable-before-fix | [evidence block](#ag-029-evidence-block) |
| `AG-030` | P0 | Agent | open | agent/supervisor/main.go:917-1027,4281-4289; AGENTS.md:37-38 | A superseded Linux kernel package is routed to `software_remove{purge:true}` and the agent decides whether it belongs to the currently running kernel. | Unknown host state is collapsed into the safe-looking boolean `not running` rather than a fail-closed tri-state. | not-applicable-before-fix | [evidence block](#ag-030-evidence-block) |
| `OP-002` | P1 | Operations | open | backend/prisma/migrations/migration_lock.toml:1-3; backend/prisma/schema.sqlite.prisma:5-8 | Fresh PostgreSQL installation, PostgreSQL upgrades, and the Docker production migration/seed sequence. | One SQLite-generated migration history is being treated as a portable history for a different provider. Source-schema parity is tested, but migration SQL/provider compatibility is not part of `pg-parity.test.ts` (`backe… | not-applicable-before-fix | [evidence block](#op-002-evidence-block) |
| `OP-003` | P1 | Operations | open | docker-compose.yml:1-6,53-75; setup-onprem.sh:167-169,178-216,259-267 | `docker compose up --build` and the default `setup-onprem.sh` installation/upgrade flow. | Dev-safe defaults, a production fail-closed boot policy, and the documented quick-start path were not made mutually consistent; there is no explicit dev profile or preflight that requires the production variables before… | not-applicable-before-fix | [evidence block](#op-003-evidence-block) |
| `OP-004` | P1 | Operations | open | docker-compose.yml:70-75,96-102; setup-onprem.sh:121-169,200-238,317-358 | Installing with `--tls`, serving a remote console, generating agent install commands, and health-checking a TLS deployment. | Protocol, public host, certificate names, CORS, baked frontend API URL, and agent URL generation are maintained independently rather than derived from one deployment contract. | not-applicable-before-fix | [evidence block](#op-004-evidence-block) |
| `OP-005` | P1 | Operations | open | backend/package.json:13-14; .github/workflows/ci.yml:23-29,80-84 | `npm run prisma:generate`, `npm run prisma:migrate`, the CI backend job, and the CI E2E job. | Provider selection is implicit in a shared package script and duplicated in CI instead of being encoded in provider-specific commands. | not-applicable-before-fix | [evidence block](#op-005-evidence-block) |
| `OP-007` | P1 | Operations | open | setup-onprem.sh:68-82,187-224; docker-compose.yml:14-19,53-75 | Re-running the on-prem setup script or invoking it with `REPO_URL` from outside the checkout. | The installer assumes a fresh installation and treats env files as disposable generated output. | not-applicable-before-fix | [evidence block](#op-007-evidence-block) |
| `OP-008` | P1 | Operations | open | docker-compose.yml:14-19,22-27,35-50,111-145; setup-onprem.sh:178-198,360-368 | Any deployment where the host is reachable beyond the local console, especially the documented full/on-prem profile. | Development-safe service defaults and bootstrap users are exposed through a path presented as on-prem/production, without a network-exposure or credential-rotation gate. | not-applicable-before-fix | [evidence block](#op-008-evidence-block) |
| `OP-009` | P2 | Operations | open | backend/src/lib/vault.ts:24-35,61-68; backend/.env.example:98-109 | Production secret-vault reads/writes, webhook delivery/test flows, and the documented environment contract. | The production secret dependency set is not centralized or provisioned by the installer; documentation retained the old lab fallback contract. | not-applicable-before-fix | [evidence block](#op-009-evidence-block) |
| `OP-010` | P2 | Operations | open | backend/Dockerfile:17-25; frontend/Dockerfile:7-11 | Every backend/frontend Docker image build and production deployment. | The workspace/lockfile contract is not preserved when the build context is narrowed to a child directory. | not-applicable-before-fix | [evidence block](#op-010-evidence-block) |
| `OP-011` | P2 | Operations | open | package.json:21-23; backend/Dockerfile:1 | Installing/building/running the documented Node 20 deployment, especially proxy-aware MSU egress. | A transitive/direct dependency floor was not propagated to the root engine, container images, or documentation. | not-applicable-before-fix | [evidence block](#op-011-evidence-block) |
| `OP-012` | P1 | Operations | open | backend/e2e-test.ps1:1,15-16,251; AGENTS.md:28 | Manual/automated invocation of `backend/e2e-test.ps1` and any release job that trusts its process exit code. | Test-result state is not translated into a process exit contract. | not-applicable-before-fix | [evidence block](#op-012-evidence-block) |
| `OP-013` | P1 | Operations | open | backend/e2e-test.ps1:5-11,18-25,36-45,212-251; scripts/rebuild.ps1:77-90 | The documented live E2E smoke, especially any run that fails after enrollment, MFA, or inventory creation. | A live-server bootstrap layer is stacked on a rebuild operation that already owns the service, and resource cleanup is implemented as a normal tail path rather than an invariant. | not-applicable-before-fix | [evidence block](#op-013-evidence-block) |
| `OP-014` | P1 | Operations | open | backend/scripts/chain-check.ts:7-13,16-40; run-windows.ps1:103-105 | Audit-chain validation after restore, the Windows start script's claimed chain check, and operator release/rollback decisions. | A separate, weaker verifier duplicates the canonical chain logic and is treated as an operator check without a machine-readable failure contract. | not-applicable-before-fix | [evidence block](#op-014-evidence-block) |
| `OP-015` | P2 | Operations | open | backend/scripts/backup-windows.ps1:19-35,56-95; run-windows.ps1:64-80 | Backup preview, pre-migration backup creation, and retention of SQLite WAL/journal sidecars. | `ShouldProcess` handling is split from the safety precondition, and the two Windows launchers implement retention independently. | not-applicable-before-fix | [evidence block](#op-015-evidence-block) |
| `OP-016` | P1 | Operations | open | backend/scripts/restore-windows.ps1:56-118; backend/scripts/backup-windows.ps1:70-93 | Restoring `dev.db`, PKI, and evidence after a failure or migration rollback. | Restore is implemented as an in-place merge rather than a validated, transactional snapshot installation. | not-applicable-before-fix | [evidence block](#op-016-evidence-block) |
| `OP-017` | P2 | Operations | open | run-windows.ps1:178-207; run-windows.bat:83-101 | Starting, stopping, and rebuilding the Windows production services. | Process ownership and readiness are not represented by a shared, verified state machine; several failures are deliberately swallowed. | not-applicable-before-fix | [evidence block](#op-017-evidence-block) |
| `OP-018` | P2 | Operations | open | setup-onprem.sh:259-291,317-338; docker-compose.yml:83-103 | `setup-onprem.sh` Docker startup and first-run migration/seed. | First-run migration is performed as an administrative command against an already-started application rather than as an explicit bootstrap phase with a defined ordering boundary. | not-applicable-before-fix | [evidence block](#op-018-evidence-block) |
| `OP-019` | P2 | Operations | open | .gitignore:46-52 | Preventing generated screenshots, visual fixtures, and Playwright artifacts from entering Git/package reviews. | A file rewrite used mixed encodings, so Git's line-based ignore parser sees NUL-containing pattern lines instead of the intended names. | not-applicable-before-fix | [evidence block](#op-019-evidence-block) |
| `OP-020` | P2 | Operations | open | README.md:23-27; docs/install.md:28-32 | The first post-install verification shown to a Windows operator. | Documentation inherited a public-read development assumption after the production read gate became opt-in. | not-applicable-before-fix | [evidence block](#op-020-evidence-block) |
| `OP-021` | P3 | Operations | open | AGENTS.md:4,24-33; docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md:197-218 | Selecting a supported toolchain, interpreting seed results, running agent builds, judging route/test coverage, and understanding whether NATS transport is available or active. | Multiple operational documents were updated independently and were not included in a documentation/CI consistency check. | not-applicable-before-fix | [evidence block](#op-021-evidence-block) |

## Candidate Disposition Index

Every lane candidate is explicitly mapped. `merged` means the lane report shares the primary root cause and is preserved in the primary evidence block; it is not a second canonical ID.

| Lane candidate | Canonical ID | Disposition |
| --- | --- | --- |
| `FE-C001` | `FE-001` | confirmed |
| `FE-C002` | `FE-002` | confirmed |
| `FE-C003` | `FE-003` | confirmed |
| `FE-C004` | `FE-004` | confirmed |
| `FE-C005` | `FE-005` | confirmed |
| `FE-C006` | `FE-006` | confirmed |
| `FE-C007` | `FE-007` | confirmed |
| `FE-C008` | `FE-008` | confirmed |
| `FE-C009` | `FE-009` | confirmed |
| `FE-C010` | `FE-010` | confirmed |
| `FE-C011` | `FE-011` | confirmed |
| `FE-C012` | `FE-012` | confirmed |
| `FE-C013` | `FE-013` | confirmed |
| `FE-C014` | `FE-014` | confirmed |
| `FE-C015` | `FE-015` | confirmed |
| `FE-C016` | `FE-016` | confirmed |
| `FE-C017` | `FE-017` | confirmed |
| `FE-C018` | `FE-018` | confirmed |
| `FE-C019` | `FE-019` | confirmed |
| `FE-C020` | `FE-020` | confirmed |
| `FE-C021` | `FE-021` | confirmed |
| `FE-C022` | `FE-022` | confirmed |
| `FE-C023` | `FE-023` | confirmed |
| `FE-C024` | `FE-024` | confirmed |
| `BE-C001` | `BE-003` | confirmed |
| `BE-C002` | `BE-004` | confirmed |
| `BE-C003` | `BE-005` | confirmed |
| `BE-C004` | `BE-006` | confirmed |
| `BE-C005` | `BE-007` | confirmed |
| `BE-C006` | `BE-008` | confirmed |
| `BE-C007` | `BE-009` | confirmed |
| `BE-C008` | `BE-010` | confirmed |
| `BE-C009` | `BE-011` | confirmed |
| `BE-C010` | `BE-012` | confirmed |
| `BE-C011` | `BE-013` | confirmed |
| `BE-C012` | `BE-014` | confirmed |
| `BE-C013` | `BE-015` | confirmed |
| `BE-C014` | `BE-016` | confirmed |
| `BE-C015` | `BE-017` | confirmed |
| `BE-C016` | `BE-018` | confirmed |
| `BE-C017` | `BE-019` | confirmed |
| `BE-C018` | `BE-020` | confirmed |
| `BE-C019` | `BE-021` | confirmed |
| `BE-C020` | `BE-022` | confirmed |
| `BE-C021` | `BE-023` | confirmed |
| `BE-C022` | `BE-024` | confirmed |
| `BE-C023` | `BE-025` | confirmed |
| `BE-C024` | `BE-026` | confirmed |
| `BE-C025` | `BE-027` | confirmed |
| `BE-C026` | `BE-028` | confirmed |
| `BE-C027` | `BE-029` | confirmed |
| `BE-C028` | `BE-030` | confirmed |
| `WK-C001` | `BE-012` | merged |
| `WK-C002` | `WK-002` | confirmed |
| `WK-C003` | `WK-003` | confirmed |
| `WK-C004` | `WK-004` | confirmed |
| `WK-C005` | `WK-005` | confirmed |
| `WK-C006` | `WK-006` | confirmed |
| `WK-C007` | `WK-007` | confirmed |
| `WK-C008` | `WK-008` | confirmed |
| `WK-C009` | `WK-009` | confirmed |
| `WK-C010` | `WK-010` | confirmed |
| `WK-C011` | `WK-011` | confirmed |
| `WK-C012` | `WK-012` | confirmed |
| `WK-C013` | `WK-013` | confirmed |
| `WK-C014` | `WK-014` | confirmed |
| `WK-C015` | `WK-015` | confirmed |
| `WK-C016` | `WK-016` | confirmed |
| `WK-C017` | `WK-017` | confirmed |
| `WK-C018` | `WK-018` | confirmed |
| `WK-C019` | `WK-019` | confirmed |
| `WK-C020` | `WK-020` | confirmed |
| `WK-C021` | `WK-021` | confirmed |
| `WK-C022` | `WK-022` | confirmed |
| `WK-C023` | `WK-023` | confirmed |
| `WK-C024` | `WK-024` | confirmed |
| `WK-C025` | `WK-025` | confirmed |
| `WK-C026` | `WK-026` | confirmed |
| `WK-C027` | `WK-027` | confirmed |
| `AG-C001` | `AG-001` | confirmed |
| `AG-C002` | `AG-002` | confirmed |
| `AG-C003` | `AG-003` | confirmed |
| `AG-C004` | `AG-004` | confirmed |
| `AG-C005` | `AG-005` | confirmed |
| `AG-C006` | `BE-009` | merged |
| `AG-C007` | `AG-007` | confirmed |
| `AG-C008` | `BE-003` | merged |
| `AG-C009` | `AG-009` | confirmed |
| `AG-C010` | `AG-010` | confirmed |
| `AG-C011` | `AG-011` | confirmed |
| `AG-C012` | `AG-012` | confirmed |
| `AG-C013` | `AG-013` | confirmed |
| `AG-C014` | `AG-014` | confirmed |
| `AG-C015` | `AG-015` | confirmed |
| `AG-C016` | `AG-016` | confirmed |
| `AG-C017` | `AG-017` | confirmed |
| `AG-C018` | `AG-018` | confirmed |
| `AG-C019` | `AG-019` | confirmed |
| `AG-C020` | `AG-020` | confirmed |
| `AG-C021` | `AG-021` | confirmed |
| `AG-C022` | `AG-022` | confirmed |
| `AG-C023` | `AG-023` | confirmed |
| `AG-C024` | `AG-024` | confirmed |
| `AG-C025` | `AG-025` | confirmed |
| `AG-C026` | `AG-026` | confirmed |
| `AG-C027` | `AG-027` | confirmed |
| `AG-C028` | `AG-028` | confirmed |
| `AG-C029` | `AG-029` | confirmed |
| `AG-C030` | `AG-030` | confirmed |
| `OP-C001` | `BE-012` | merged |
| `OP-C002` | `OP-002` | confirmed |
| `OP-C003` | `OP-003` | confirmed |
| `OP-C004` | `OP-004` | confirmed |
| `OP-C005` | `OP-005` | confirmed |
| `OP-C006` | `BE-002` | merged |
| `OP-C007` | `OP-007` | confirmed |
| `OP-C008` | `OP-008` | confirmed |
| `OP-C009` | `OP-009` | confirmed |
| `OP-C010` | `OP-010` | confirmed |
| `OP-C011` | `OP-011` | confirmed |
| `OP-C012` | `OP-012` | confirmed |
| `OP-C013` | `OP-013` | confirmed |
| `OP-C014` | `OP-014` | confirmed |
| `OP-C015` | `OP-015` | confirmed |
| `OP-C016` | `OP-016` | confirmed |
| `OP-C017` | `OP-017` | confirmed |
| `OP-C018` | `OP-018` | confirmed |
| `OP-C019` | `OP-019` | confirmed |
| `OP-C020` | `OP-020` | confirmed |
| `OP-C021` | `OP-021` | confirmed |
| `RT-C001` | `OP-012` | merged |

## Cross-Lane Duplicates

| Primary ID | Merged/related report | Root-cause ruling | Preserved flows | Lane evidence |
| --- | --- | --- | --- | --- |
| `BE-002` | `OP-C006` | Same ignored DB/MSU/CI fixture provisioning boundary; the operations consequences are retained in the primary block. | Clean checkout, backend suite, CI E2E, Playwright data assumptions, cleanup | [operations](2026-09-24-operations.md), [baseline](2026-09-24-baseline.md) |
| `BE-003` | `AG-C008` | Anonymous bootstrap origin and artifact-integrity failures share one unauthenticated executable trust boundary; command-envelope signing remains separate in `AG-001`. | Windows/Linux installers, binary/mirror routes, hashless MSU, agent execution | [backend](2026-09-24-backend.md), [agent](2026-09-24-agent.md) |
| `BE-009` | `AG-C006` | Revocation-source errors are one fail-open decision; CA-only request mode is preserved as the migration-mode scope. | CRL/DP outage, fingerprint/device gate, CA-only deployment, heartbeat/inventory/result | [backend](2026-09-24-backend.md), [agent](2026-09-24-agent.md) |
| `BE-012` | `WK-C001`, `OP-C001` | Configured-database fallback is treated as success across write, ingest, boot/readiness, and seed paths; the flows are retained because their operational consequences differ. | Policy/finding/task writes, async ingest, health, production boot, seed | [backend](2026-09-24-backend.md), [workers](2026-09-24-workers.md), [operations](2026-09-24-operations.md) |
| `OP-012` | `RT-C001` | Both identify uncounted E2E errors being reported as a successful process; cleanup evidence remains a separate positive observation. | Scan trigger stderr, null dereference, 36/0 stdout, E2E exit contract | [operations](2026-09-24-operations.md), [runtime](2026-09-24-runtime.md) |
| `BE-015` | `WK-C006`, `WK-C007`, `WK-C013` | Related check-then-act races are not merged: remediation task transitions, timeout retry/finding state, and posture sweeper state have separate owners and regression boundaries. | Approval/reject/delete/retry; timeout retry; posture result/reject | [backend](2026-09-24-backend.md), [workers](2026-09-24-workers.md) |
| `BE-023` | `AG-C024` | Bundle path selection and cross-boundary redaction are distinct confidentiality defects; both are preserved rather than conflated. | Evidence bundle selection; params/raw output logging and UI | [backend](2026-09-24-backend.md), [agent](2026-09-24-agent.md) |
| `OP-014` | `BE-001` | The operations checker/exit contract is an integrity-gate defect; BE-001 remains the separate full-chain latency/test-budget finding. | Restore/start chain gate; full-chain verify latency | [operations](2026-09-24-operations.md), [baseline](2026-09-24-baseline.md) |

## Evidence Blocks

Each block below is self-contained for triage. Lane reports retain the longer matrices, route appendices, rejected-candidate tables, and raw evidence.

#### `BE-001` evidence block
- Exact file and line: `backend/src/modules/audit/chain.test.ts:25-41,57-59`; `backend/src/modules/audit/routes.ts:305-325`
- Affected user or operational flow: An Auditor or any authenticated caller of `GET /api/v1/audit/verify` waits for a full audit-chain recomputation; the two default-timeout tests exercise the same production path.
- Reproduction or static proof: The production endpoint loads and verifies the entire chain at `backend/src/modules/audit/routes.ts:305-325`. The historical 106k-event run timed out in two endpoint tests, while the current hydrated run passed in 3,403 ms and 3,245 ms. The current pass demonstrates intermittency, not absence of the risk.
- Blast radius: Large audit histories make verification and its regression tests latency-sensitive; the safe boundary is read-only verification and test reliability, not a demonstrated hash mutation.
- Root cause: Full-chain recomputation is proportional to event count while the production-sized fixture and endpoint tests have no stable performance budget.
- Recommended fix: Measure and reduce or bound the recomputation where possible, and give any intentional large-chain test an explicit stable budget without weakening tamper detection.
- Regression test strategy: Repeatedly run the focused chain test against a deterministic large copied chain, record endpoint timings, then run the full backend suite and assert the agreed budget and tamper detection.
- Lane source links: [2026-09-24-baseline.md](2026-09-24-baseline.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `BE-002` evidence block
- Exact file and line: `backend/tests/global-setup-isolated-db.mjs:19-49`; `backend/tests/msu-fetch.integration.test.ts:40-44,66-73,103-105`; `.github/workflows/ci.yml:28,67-104`
- Affected user or operational flow: A clean worktree, CI backend job, or E2E job must obtain a seeded SQLite baseline, signed MSU fixtures, and deterministic DB-backed fixtures before meaningful tests and release checks run.
- Reproduction or static proof: The pre-hydration backend run failed with 10 failed files, 16 failed tests, 1139 passed, 33 skipped, and 2 errors because ignored `dev.db` and signed MSU assets were absent. The CI E2E job does not provision the same isolated inputs, and the Playwright flow depends on pre-existing finding/audit data. The hydrated current suite passed only after local ignored assets were copied.
- Blast radius: Clean checkouts and CI can fail before assertions or substitute an empty/fallback state; browser/release confidence is not reproducible. This does not mutate or claim failure of the live database.
- Root cause: Required database, fixture, and release-test inputs are operator-staged ignored files or implicit data assumptions rather than deterministic provisioned inputs.
- Recommended fix: Provision isolated databases and hash-checked fixtures in CI/test bootstrap, seed deterministic E2E data, and make cleanup unconditional; retain an explicit demo-only path.
- Regression test strategy: From a clean checkout with ignored assets absent, run the full backend suite and E2E job, assert DB-backed readiness and deterministic fixture creation, and verify no writes to `dev.db` and no fixture remains after cleanup.
- Merged lane evidence: OP-C006 (The CI E2E job lacks a deterministic database-backed release gate): `.github/workflows/ci.yml:28,67-104`; `backend/vitest.config.js:17-20,39`; `backend/package.json:8,11-15`; `README.md:100-124`; `AGENTS.md:23-28`; `frontend/tests/e2e.spec.ts:44-90`; `backend/src/seed.ts:114-117`. Flow: Pull-request/push release confidence, the full backend suite (including T01-T10), the E2E job's production build, and the Playwright smoke. Proof: The normal backend job runs the complete Vitest suite at `.github/workflows/ci.yml:28`; the backend include glob at `backend/vitest.config.js:39` includes `tests/e2e/t01-t10.e2e.test.ts`, so T01-T10 is already exercised as part of that suite. The E2E job runs `npm run build` at `.github/workflows/ci.yml:85`, and `backend/package.json:8` maps that script to the production TypeScript emit. The remaining defect is bootstrap/data determinism: the E2E job never sets `DATABASE_URL`, creates an isolated database, or provisions ignored DB/MSU fixtures; on a clean checkout, `npx prisma migrate deploy` at `.github/workflows/ci.yml:83` fails before the backend can boot, rather than naturally falling back to memory. If a database is supplied, the clean seed still creates no CVEs (`backend/src/seed.ts:114-117`), and the Playwright test only creates remediation when a finding already exists (`frontend/tests/e2e.spec.ts:44-77`) while requiring an existing audit event (`frontend/tests/e2e.spec.ts:83-90`). Root cause: The `e2e` job owns a separate stack bootstrap but does not provision an isolated database/fixture state; its browser smoke is not a complete release-level E2E gate because its data assumptions are conditional. Blast radius: On a clean CI checkout the migration step can fail for missing database configuration. With a manually supplied database, the browser flow can exercise incomplete or non-deterministic data and cannot serve as a complete release gate. This does not claim a false-green memory-mode E2E run, nor does it erase the separate full-suite/T01-T10 and E2E production-build coverage. Fix: Provision an isolated database and deterministic DB/MSU fixtures in the E2E job (or use an explicit disposable-DB bootstrap); run provider-specific migration and seed, assert DB-backed readiness, create deterministic findings/audit/remediation fixtures, and retain the full backend suite (including T01-T10) and E2E production emit as separate gates. Keep Playwright as an additional browser gate, not a substitute, and clean up unconditionally. Regression: From a clean checkout with ignored assets absent, assert that the full backend suite includes and executes T01-T10, and that the E2E migration fails clearly without an explicit database while the production emit remains covered by the E2E job. Run Playwright against deterministic fixtures, assert no writes to `dev.db`, and verify that a missing `DATABASE_URL` fails at migration with a nonzero result rather than entering a memory fallback. This finding's fixture-provisioning portion is cross-referenced to BE-002 rather than counted as a second fixture-hermeticity defect.
- Lane source links: [2026-09-24-baseline.md](2026-09-24-baseline.md); [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-003` evidence block
- Exact file and line: `backend/src/modules/agent/routes.ts:13-57,125-166,298-307,417-432`; `backend/src/lib/net.ts:92-115,121-131`.
- Affected user or operational flow: An operator follows an anonymous bootstrap URL, runs the generated Windows or Linux installer as Administrator/root, and the script downloads the agent binary from the URL supplied in `?serverUrl=`.
- Reproduction or static proof: `resolveServerUrl()` explicitly returns a valid attacker-supplied absolute HTTP(S) query value at `backend/src/lib/net.ts:100-105`. Each installer route calls it without an origin allow-list at `backend/src/modules/agent/routes.ts:298-307,417-423,426-432`. The generated scripts then use that value to construct the executable download URL and launch/install the downloaded bytes (`backend/src/modules/agent/routes.ts:52-57,87-97,155-165,231-270`). Safe probe: anonymous `GET /api/v1/agent/install.sh?serverUrl=https://attacker.example/evil` returned 200 and the response contained `attacker.example`; no request was made to that host.
- Blast radius: Any operator who runs a copied installer URL can be induced to install and execute attacker-controlled bytes with administrative/root privileges. The route is intentionally anonymous for bootstrap, so no compromised VMR account is required. The impact depends on the operator running the generated script, but the unsafe external action is directly reachable.
- Root cause: URL syntax validation is treated as origin authorization. The query parameter is allowed to override the configured/public server origin, and the installer has no signed manifest or host allow-list.
- Recommended fix: In production, ignore or reject caller-supplied `serverUrl`; derive the origin only from a validated configured public URL. If an override is required for development, restrict it to an explicit non-production mode and an operator-configured allow-list. Embed and verify a signed artifact manifest/hash before execution, and pin the server public key/origin separately from the download origin.
- Regression test strategy: Add a request test for each installer flavor with a valid foreign `serverUrl`; assert the response omits the foreign origin, returns a safe configured origin or a controlled validation error, and never emits an executable URL for the foreign host. Add a positive test for the configured production origin and a signature/hash mismatch case. Re-run `backend/src/modules/agent/routes.test.ts` plus the new focused test.
- Merged lane evidence: AG-C008 (Anonymous bootstrap artifacts have no integrity anchor, and hashless MSU catalog entries pass the install gate): `backend/src/modules/agent/routes.ts:298-307,417-432,468-479,489-569`; `backend/src/modules/remediation/routes.ts:900-914,1563-1619`; `agent/supervisor/main.go:3843-3905`. Flow: An operator runs an anonymous installer as Administrator/root, or stages a catalogued MSU whose metadata omits a digest and schedules a Windows patch. Proof: Installer and binary routes are reachable without authentication at `backend/src/modules/agent/routes.ts:298-307,417-432,468-479`; generated scripts check minimum size rather than a signed manifest at `backend/src/modules/agent/routes.ts:52-65,155-233`. The MSU loader accepts entries without SHA-256 and `/msu/:kb` serves them at `backend/src/modules/agent/routes.ts:489-569`. Remediation stamps a URL only when a hash exists at `backend/src/modules/remediation/routes.ts:900-914`, while `checkKbInstallable()` treats any catalog entry with a file as installable at `:1563-1619`. The agent then falls through to a legacy WUSA/PSWindowsUpdate path whose own server comment says bare `wusa /kb:` cannot install at `agent/supervisor/main.go:3890-3905`. Root cause: Bootstrap and mirror endpoints treat transport/file presence as authenticity, while the catalog schema and dispatch gate do not enforce the stated digest invariant. Blast radius: A compromised or misconfigured artifact endpoint can cause arbitrary agent code execution as installer privilege. A hashless catalog entry can pass approval/dispatch and then issue an uninstall/failure path instead of the intended patch. Fix: Serve and verify a signed manifest containing size and digest, reject catalog entries without a valid digest, bind dispatch to the same digest/URL, and remove the non-installing legacy fallback. Regression: The server should refuse altered/oversized installer bytes and hashless MSU entries, and accept only a valid signed artifact. The Go agent should reject a mismatched manifest/digest and prove the staged executable is not run on mismatch; run installer, mirror, and patch-path tests.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md); [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-004` evidence block
- Exact file and line: `backend/src/modules/integration/routes.ts:19-59,397-483`; `backend/src/modules/integration/dispatcher.ts:172-182,249-307`.
- Affected user or operational flow: An authenticated integration operator registers/tests a webhook or n8n URL, and the backend makes a server-side request while signing/sending finding data.
- Reproduction or static proof: `isPrivateTarget()` resolves DNS once (`backend/src/modules/integration/routes.ts:33-39`) and then the later `fetch()` resolves the hostname independently (`backend/src/modules/integration/dispatcher.ts:302-308`). The source itself documents the DNS TOCTOU residual at `backend/src/modules/integration/dispatcher.ts:172-177`; there is no IP-pinned dialer. The IPv6 classifier only recognizes `::1`, `::`, `fc00::/7`, and `fe80::/10` (`backend/src/modules/integration/routes.ts:47-56`), not IPv4-mapped forms such as `::ffff:127.0.0.1`. Safe direct probe returned `{url:"http://[::ffff:127.0.0.1]/",private:false}` while the ordinary loopback URL returned `true`.
- Blast radius: A caller who can reach an authenticated integration route may make the backend probe or POST to loopback, private, link-local, or DNS-rebound internal services. The request can carry a valid HMAC and event payload. The exact reachable internal service and response visibility depend on deployment networking, so this report does not claim a specific internal compromise.
- Root cause: The guard validates a DNS answer, not the address used by the actual connection, and the address classifier is incomplete for IPv4-mapped IPv6 and other resolver representations.
- Recommended fix: Resolve once, reject every non-public address, and connect through an IP-pinned HTTP agent while preserving the Host/SNI header; re-check the connected peer address. Normalize IPv4-mapped IPv6 and all reserved ranges with a maintained IP library. Keep redirects disabled and apply the same guard to every adapter/fetch path.
- Regression test strategy: Unit-test IPv4-mapped loopback/private/link-local and mixed DNS answers. Add a deterministic resolver/fetch seam that changes the second resolution to a private address and assert the request is refused. Run the existing integration honesty, dispatcher, and error-shape suites plus the new SSRF cases.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-005` evidence block
- Exact file and line: `backend/src/middleware/auth.ts:69-90`; `backend/src/modules/auth/routes.ts:201-226,254-264,306-317`; `backend/src/modules/users/routes.ts:50-91`.
- Affected user or operational flow: An 8-hour JWT issued before a user is deleted, disabled, or demoted continues to authorize API requests and agent-path JWT fallback operations.
- Reproduction or static proof: `authRequired()` verifies the JWT signature/algorithm and checks only the token blacklist; it never reloads the user or checks current role/disabled state before assigning `req.user` (`backend/src/middleware/auth.ts:69-90`). User update/delete does not revoke that user’s existing tokens (`backend/src/modules/users/routes.ts:50-91`). MFA and `/me` paths likewise decode a token and trust its claims after blacklist lookup (`backend/src/modules/auth/routes.ts:254-264,306-317`). Logout revokes only a presented Bearer token (`backend/src/modules/auth/routes.ts:218-226`); a cookie-only session clears the browser cookie but does not put that token in the blacklist.
- Blast radius: A disabled/deleted account or a demoted Viewer/Analyst can continue using an already-issued token until JWT expiry, including write-role operations that the new account state should no longer permit. Cookie-only logout also leaves the bearer-equivalent token valid if it is recovered before expiry.
- Root cause: Authentication is stateless and blacklist-only; no session version, user-status lookup, role-change invalidation, or cookie-token revocation path exists.
- Recommended fix: Add a durable session/token-version record or reload the user on protected requests and compare a token version. Rotate the version on password, role, disable, and delete changes. Revoke the token extracted from the cookie on logout, or make cookie sessions opaque and server-side revocable. Apply the same current-state check to MFA and agent JWT fallback.
- Regression test strategy: Create a user/token, demote, disable, and delete the user in isolated fixtures, then call a protected write and `/me` with the old token; assert 401/403. Test cookie-only logout followed by reuse of the cookie token and assert rejection. Run the auth session, revocation, RBAC, and enrollment suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-006` evidence block
- Exact file and line: `backend/src/lib/tenant.ts:25-52`; `backend/src/modules/vuln/routes.ts:238-244,591-700,706-745`; `backend/src/modules/remediation/routes.ts:467-482,507-528`; `backend/src/modules/lifecycle/routes.ts:105-115,177-191`; `backend/src/modules/report/routes.ts:146-183,249-265,508-555`; `backend/src/modules/scan/routes.ts:88-98`; `backend/src/modules/integration/routes.ts:121-143,397-484`; `backend/src/modules/integration/dispatcher.ts:162-167`.
- Affected user or operational flow: A valid request whose tenant claim cannot be resolved, or a tenant lookup that transiently fails, reaches a list, aggregate, scan, webhook, or n8n probe path that treats a null tenant as “no tenant filter.” An integration operator can consequently register an unowned webhook or ask n8n to probe a finding without a tenant predicate.
- Reproduction or static proof: `currentTenantId()` returns null on an unknown claim or caught lookup error (`backend/src/lib/tenant.ts:31-52`). Findings, remediation lists/counts, lifecycle summaries/horizons, report computation, and scan trigger only add a tenant predicate when the value is truthy (`backend/src/modules/vuln/routes.ts:241-244`; `backend/src/modules/remediation/routes.ts:472-478,513-520`; `backend/src/modules/lifecycle/routes.ts:110-115,187-191`; `backend/src/modules/report/routes.ts:167-183,253-265`; `backend/src/modules/scan/routes.ts:91-98`). The policy helper also documents an unfiltered fallback (`backend/src/lib/policy.ts:73-100`). Global webhook creation catches tenant-resolution failure, leaves `ownerTenant` null, and stores no `tenantId` (`backend/src/modules/integration/routes.ts:121-143`). Dispatcher matching explicitly treats every unowned webhook as global: `!w.tenantId` matches regardless of `eventTenant` (`backend/src/modules/integration/dispatcher.ts:162-167`). The n8n finding lookup adds `tenantId` only when `callerTenant` is truthy, and its fallback searches the in-memory finding list by ID alone (`backend/src/modules/integration/routes.ts:418-435`); the signed payload is then posted to the caller-selected URL (`backend/src/modules/integration/routes.ts:461-484`).
- Blast radius: A stale/malformed tenant claim or partial tenant-resolution failure can expose cross-tenant findings, remediation state, lifecycle/report aggregates, and scan actions. In the integration path, an unresolved caller can create a webhook that receives events for every tenant and can submit a foreign finding's ID, CVE, host, risk, and status to an external n8n URL. The safe boundary is the unresolved-tenant/DB-error condition; this block does not claim that a valid, correctly resolved tenant can read another tenant.
- Root cause: Null is overloaded as both “platform view” and “unknown caller tenant,” and the integration ownership model treats an absent webhook owner as an intentional global match. Conditional predicates and truthy tenant checks therefore fail open instead of requiring an explicit platform decision.
- Recommended fix: Return a typed scope result (`platform`, `tenant`, or `unresolved`); make unresolved non-platform requests match an impossible predicate and return a controlled 503/404. Require an explicit platform role/flag for unscoped queries. Stamp webhook ownership transactionally and require an explicit `global: true` SuperAdmin contract; fail closed when ownership is unresolved. Apply the same rule to n8n finding lookup and every list, aggregate, export, and mutation guard.
- Regression test strategy: Use isolated tenant A/B fixtures and a request whose tenant claim is unknown while the DB is reachable; assert every affected endpoint returns an empty/404/503 result and never includes tenant B. Add a webhook test proving an unresolved caller cannot create an unowned matcher, a dispatcher test proving unowned webhooks receive only explicitly global events, and a mocked n8n test proving an unresolved caller cannot select or exfiltrate a foreign finding. Run scoped-stats, webhook-scope, n8n/error-shape, lifecycle summary, remediation counts, report export, scan fleet, and tenant-window suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-007` evidence block
- Exact file and line: `backend/src/modules/inventory/routes.ts:2273-2327`.
- Affected user or operational flow: Any authenticated write-role user creates a dashboard-managed device through `POST /api/v1/devices` or its `/api/v1/agents` compatibility mount.
- Reproduction or static proof: The Zod schema has no tenant field or caller context, and the database arm unconditionally looks up `{name:'default'}` and stamps that tenant (`backend/src/modules/inventory/routes.ts:2286-2301`). The fallback object also hardcodes `tenantId:'t_default'` (`backend/src/modules/inventory/routes.ts:2307-2325`). No `device.created` audit is appended in this handler; the existing update/delete audit helpers are not called on create.
- Blast radius: A non-default-tenant Operator/Analyst can create records owned by the platform default tenant, causing the device to disappear from the caller’s scoped fleet, appear in another tenant’s operational views, and receive default-tenant policy/credential treatment. The missing audit also makes the unauthorized attribution harder to investigate.
- Root cause: The create route predates or bypasses the tenant-aware device write contract and has no caller-derived tenant or existence/authorization check.
- Recommended fix: Resolve the caller’s tenant, reject unresolved non-platform callers, and stamp the target tenant explicitly; permit a target tenant only for an explicit SuperAdmin operation. Create the corresponding Agent row and `device.created` audit in the same transaction, with a tenant-consistency constraint/test.
- Regression test strategy: Create a device as an isolated non-default tenant Operator and assert it is stamped with that tenant, visible to that tenant and not the default tenant, and has a matching audit. Add a SuperAdmin explicit-target case and an unresolved-tenant case. Run device-delete/fleet and tenant-window tests.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-008` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:58-69,846-872,945-958,1111-1125,2663-2720,2792-2794`; `backend/prisma/schema.sqlite.prisma:254-282`; `backend/prisma/schema.prisma:254-282`.
- Affected user or operational flow: A tenant operator creates a remediation for an allowed device while supplying a finding ID belonging to another device/tenant; later approval, result, verification, rollback, and status-promotion code follows that foreign ID.
- Reproduction or static proof: The create schema accepts any optional string `findingId` (`backend/src/modules/remediation/routes.ts:58-69`). The create handler validates the device tenant but never loads or compares the finding’s `deviceId`/`tenantId` before inserting the task (`backend/src/modules/remediation/routes.ts:864-872,945-958`). The schema stores `findingId` as a nullable scalar with no relation/FK, so the database cannot reject the mismatch. Approval loads the finding only to obtain KEV/risk facts (`backend/src/modules/remediation/routes.ts:1111-1125`); verification and generic status promotion update by finding ID alone (`backend/src/modules/remediation/routes.ts:2663-2720,2792-2794`), and rollback/reject/cancel call the same ID-based promotion helper (`backend/src/modules/remediation/routes.ts:1258-1265,1387-1390,2447-2451`).
- Blast radius: A caller who knows or obtains another tenant’s finding ID can cause a task on their own device to mark, dismiss, fail, or verify the foreign finding. This corrupts cross-tenant remediation state and can produce false compliance/audit conclusions; the exact exploit depends on ID discovery and authorization to create the task.
- Root cause: The task model treats `findingId` as an unconstrained label rather than a relation whose device/tenant must match the task target.
- Recommended fix: On create, load the finding and require `finding.deviceId === deviceId` and compatible tenant ownership; reject missing/mismatched IDs. Add a database relation/foreign key where the lifecycle permits it, or a transactionally enforced association. Carry the validated finding identity into every later transition and make promotion conditional on the task’s device/tenant as well as status.
- Regression test strategy: In isolated tenant A/B fixtures, create a task for device A with finding B and assert 404/400 with no task. Add approval/result/verify/rollback interleavings and assert the foreign finding remains unchanged. Run tenant-stamp, finding-status-flow, routes, and suggest-finding suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-009` evidence block
- Exact file and line: `backend/src/main.ts:218-255,354-358`; `backend/src/lib/pki.ts:220-255`; `backend/src/modules/remediation/routes.ts:2986-2994`.
- Affected user or operational flow: An agent presents an enrolled certificate/fingerprint after the CRL file or remote CRL distribution point is missing, unreadable, malformed, or temporarily unavailable.
- Reproduction or static proof: `readCrlCached()` catches a stat/read/parse failure, serves a last-known list for only five seconds, then resets the cache to an empty list (`backend/src/lib/pki.ts:220-237`); `isRevoked()` returns false on its outer catch (`backend/src/lib/pki.ts:248-255`). The device gate catches revocation errors and continues, and explicitly sets `revoked=false` when the async DP check throws (`backend/src/main.ts:218-255`). The offline-package identity helper repeats the fail-open catch (`backend/src/modules/remediation/routes.ts:2986-2994`). A fresh/unreadable CRL is therefore treated as “not revoked,” not as an authentication failure.
- Blast radius: A revoked device certificate can continue to pass fingerprint/device identity checks during a revocation-source outage, including heartbeat, inventory, posture, and result paths. The safe boundary is the period in which the revocation source cannot be read; DB unavailability is separately fail-closed in the main gate.
- Root cause: Revocation is treated as an optional enrichment with a negative default rather than a security decision with a positive/deny-on-unknown state.
- Recommended fix: Return a tri-state revocation result and fail closed with 503/401 according to the credential contract when the authoritative source is unavailable. Cache only cryptographically authenticated/last-known-good data with a defined maximum outage budget, distinguish a genuinely empty CRL from a read error, and make the DP client fail closed. Apply the same helper to offline-bundle auth.
- Regression test strategy: Use an isolated temporary CA directory and inject missing, malformed, and unreadable CRL/DP states. Assert a known-revoked serial cannot authenticate, a clean serial is accepted only when the source is healthy, and source failure returns the documented unavailable/denied response. Run verify-cert, mTLS/agent route, and offline-fallback tests.
- Merged lane evidence: AG-C006 (`MTLS_CA_PATH` alone enables request-but-not-require mode, and revocation-source failures are treated as not revoked): `backend/src/main.ts:218-255,316-334,354-358,581-595`; `backend/src/lib/mtls.ts:60-80,100-109,298-326,366-424`; `backend/src/lib/pki.ts:220-255`. Flow: An operator sets only `MTLS_CA_PATH` during migration, without the explicit global/tenant enforcement flags; a transport client certificate is requested but not required by the TLS layer, and the device gate can continue to accept the documented fingerprint or device-path JWT fallback. Separately, a CRL or CRL-DP source outage can be treated as not revoked. Proof: `mtlsServerOptions()` explicitly returns `requestCert:true` and `rejectUnauthorized:false` at `backend/src/lib/mtls.ts:60-68`. The existing enforcement controls are present: `isMtlsEnforcedForTenant()` at `backend/src/lib/mtls.ts:366-371` and `mtlsEnforceDeniesDevice()` at `:416-424` are consulted by the device gate at `backend/src/main.ts:316-334`, which denies non-certificate device credentials for enforced tenants subject to the documented legacy exemption. The residual is the CA-only migration configuration, where those predicates are false and the gate's fingerprint/JWT paths remain available. Revocation helpers catch checker errors and return false at `backend/src/lib/mtls.ts:100-109,298-326`; `readCrlCached()` falls back to the last-known-good/empty list at `backend/src/lib/pki.ts:220-255`; the main gate's CRL-DP path continues on checker errors at `backend/src/main.ts:218-255,354-358`; and startup can fall back to no client-certificate request at `backend/src/main.ts:581-595`. Root cause: The transport request mode, optional enforcement configuration, and revocation-source availability are separate decisions. A CA-only deployment is not distinguished clearly enough from an enforced deployment, and revocation-source errors are not fail-closed or subject to an explicit bounded stale policy. Blast radius: In a CA-only migration deployment, an observer/replayer able to present the accepted fingerprint or device-path JWT can reach device APIs without a verified client certificate. During a CRL/DP outage, a certificate whose serial is absent from the stale/file fallback can continue heartbeat, inventory, posture, or result traffic. This finding does not claim that an enforced tenant accepts fingerprint/JWT fallback: the existing gate and predicates at the cited lines deny that path when enforcement is enabled, aside from the documented legacy exemption. Fix: Retain the existing enforced-tenant gate. Make request-only migration mode an explicit, observable configuration separate from `MTLS_ENFORCE`/tenant enforcement, and refuse production boot/readiness when the intended mode or required trust material is ambiguous. Define the CRL/DP outage policy explicitly and fail closed, or document and bound an operator-approved stale-cache window; do not silently treat checker failures as a clean revocation result. Regression: The server should retain regression coverage for enforced tenants: fingerprint and device-path JWT are denied, valid bound certificates are accepted, and the legacy exemption is limited to its documented build family. Add CA-only migration-mode cases proving `MTLS_CA_PATH` alone remains request-only, then inject missing/malformed/stale CRL and DP outages and assert the documented bounded response. The Go agent should exercise certificate, fingerprint, and enrollment/renewal paths against each mode and prove it does not assume migration mode is enforced.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md); [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-010` evidence block
- Exact file and line: `backend/src/modules/auth/routes.ts:353-390`; `backend/src/lib/pki.ts:81-115`; strict comparison path `backend/src/modules/agent/est.ts:102-166`.
- Affected user or operational flow: A holder of a valid enrollment token calls the regular `POST /api/v1/auth/enroll` or `/api/v1/enroll` path and receives a device certificate.
- Reproduction or static proof: Regular enrollment calls `issueDeviceCert(csr, deviceId)` directly (`backend/src/modules/auth/routes.ts:385-390`). `issueDeviceCert()` verifies only that a public key exists and that the CSR self-signature verifies (`backend/src/lib/pki.ts:85-96`); it does not enforce RSA key size, key type, or CN equality. It then signs whatever CN is present (`backend/src/lib/pki.ts:103-115`). EST’s shared validator explicitly rejects non-RSA/weak keys and requires CN == device ID (`backend/src/modules/agent/est.ts:142-166`), demonstrating the intended contract is not applied to the regular route.
- Blast radius: Any party able to use the enrollment surface can obtain a certificate with a weak key or a subject that does not identify the generated device row. Fingerprint pinning still limits later impersonation, but certificate strength and subject semantics used for identity/audit are no longer the EST contract.
- Root cause: There are two enrollment implementations with different validation depth; the regular route calls the lower-level issuer instead of the shared strict validator.
- Recommended fix: Make regular enrollment and EST share one CSR validation/issuance path: require the supported key type and minimum strength, exact device-ID subject binding, self-signature, and an enrollment-token/device-row binding. Reject before signing and issue only after the device row is durably created/claimed.
- Regression test strategy: Generate valid, weak-RSA, ECDSA, wrong-CN, and malformed CSRs in isolated tests. Assert regular enrollment matches EST rejection behavior, while a correctly bound RSA CSR succeeds and persists the expected device/fingerprint. Run enroll-online, agent route, and EST-adjacent tests.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-011` evidence block
- Exact file and line: `backend/src/modules/auth/routes.ts:293-303,385-429`.
- Affected user or operational flow: An operator enables or disables MFA, or an agent enrolls while the database is unavailable/partially failing.
- Reproduction or static proof: MFA disable checks `isDbAvailable()` but updates only inside `if (dbOk)` and then unconditionally returns `{ok:true,mfaEnabled:false}` (`backend/src/modules/auth/routes.ts:293-303`). Enrollment issues a certificate before persistence; if `dbOk` is false it skips device/agent creation, and if either database create throws it catches/logs and still returns HTTP 200 with the generated ID/certificate (`backend/src/modules/auth/routes.ts:385-429`). The response does not distinguish a durable record from a certificate-only/stub result.
- Blast radius: Users can believe MFA is disabled when the database still has MFA enabled, and agents/operators can receive a successful enrollment response for a device that cannot authenticate, heartbeat, or be found. Repeated retries can create orphaned certificates/IDs and make identity state diverge from the console.
- Root cause: Security-sensitive success responses are emitted after best-effort writes without a durable receipt or an explicit unavailable state.
- Recommended fix: Treat enrollment as a transaction/state machine: resolve/create the device and agent row, persist the certificate fingerprint/expiry, and return success only after commit; otherwise roll back/return 503 with a retry token. Require a committed user update before acknowledging MFA disable and include the current persisted state in the response.
- Regression test strategy: Force `isDbAvailable()` false and inject a failure between device and agent creation; assert non-2xx, no orphan success response, and no partial durable row. For MFA, force the update to throw/no-op and assert the endpoint does not claim disablement. Run enroll-online, session/cookie, and targeted auth tests.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-012` evidence block
- Exact file and line: `backend/src/lib/db.ts:19-29,39-45`; representative write callers `backend/src/modules/policy/routes.ts:62-94,97-127,130-145,165-203`; `backend/src/modules/vuln/routes.ts:591-700,706-745`; `backend/src/modules/remediation/routes.ts:932-985`; `backend/src/modules/scan/routes.ts:88-145`; `backend/src/modules/posture/routes.ts:268-319,327-389,396-429`; `backend/src/modules/inventory/routes.ts:887-1697,1811-1925,2114-2265,2283-2367`; `backend/src/modules/intel/routes.ts:62-112,155-188`.
- Affected user or operational flow: A configured SQLite/PostgreSQL database is reachable at request start but fails during a write, or a route uses `withDb()` for a mutation. The API can return a success-shaped response backed by process memory, or a fallback 404/empty result, instead of an honest retryable database failure. Finding triage is included in both single and bulk forms.
- Reproduction or static proof: `withDb()` calls the fallback whenever `isDbAvailable()` is false and catches any primary exception (`backend/src/lib/db.ts:19-29`). The 67-write disposition table in §15 classifies every POST/PUT/PATCH/DELETE declaration. Policy mutations, scan trigger, posture writes, inventory ingestion/heartbeat/create/update, and intel import/refresh use this helper around persistence. `triageFindingById()` performs its owner read and status update inside `withDb()` and mutates the in-memory `findings` row in the fallback (`backend/src/modules/vuln/routes.ts:621-700`); `POST /api/v1/findings/bulk` loops that same helper for each ID (`backend/src/modules/vuln/routes.ts:706-745`). Remediation create stores a `t_default` memory task and returns 201 after the primary path fails (`backend/src/modules/remediation/routes.ts:964-985`); the other fallback rows in §15 have the same configured-DB hazard or are explicitly marked read-only. `withDbWrite()` exists but is used by only the inventory delete path (`backend/src/lib/db.ts:39-45`; `backend/src/modules/inventory/routes.ts:2411-2440`).
- Blast radius: Policies, finding/triage state, tasks, scans, posture state, inventory, device metadata, and intel catalog state can be reported as created/updated while disappearing on restart or becoming visible only to the current process. A primary failure can instead produce a false not-found/empty response. External side effects can be dispatched from non-durable state, and a failed bulk triage can report per-row success against memory data.
- Root cause: One helper serves both reads and writes, and its fallback contract is selected from availability rather than operation type. Production/demo fallback is not gated at the call boundary, and route authors have continued to use `withDb()` for new write surfaces.
- Recommended fix: Require `withDbWrite()` or a typed fail-closed transaction for every mutation when `DATABASE_URL` is configured; reserve memory fallback for an explicit non-production demo mode. Roll back/return 503 on primary errors, and make any deliberate demo fallback visible in the response and metrics. Mechanically reject any new write declaration classified `withDb` or `mixed` unless it has an explicit fail-closed boundary.
- Regression test strategy: Inject a Prisma exception after the first write in isolated tests for policy create/update/delete, single finding triage, bulk finding triage, remediation create/approve/reject, scan trigger, posture approval, inventory ingest/heartbeat/create/update, and intel import/refresh. Assert no 2xx success or memory-only durable claim, no false 404 for a durable row, and a retryable DB error. Add a no-`DATABASE_URL` demo test to preserve the explicit fallback contract. Run the affected module suites and `backend/src/lib/db.test.ts`; the focused 31-file/153-test batch is recorded in §8.
- Merged lane evidence: WK-C001 (Ingest worker accepts a fallback/partial ingest as durable success): `backend/src/worker/ingest-queue.ts:285-301`; `backend/src/modules/inventory/routes.ts:882-887,1683-1698`; `backend/src/lib/db.ts:19-29`. Flow: An asynchronous inventory POST is acknowledged with a job ID, then the database becomes unavailable while the worker is processing it. The worker is expected either to retry the job or expose a durable failure; instead a non-null fallback result is treated as completion. Proof: `processInventoryJob()` wraps the database pipeline in `withDb()`, whose fallback returns an in-memory `{ accepted: true, source: 'fallback' }` object when a fallback-known device exists. `processOneJob()` treats every non-null result as success, unlinks the payload, and appends `done`. The same lenient wrapper also catches a mid-pipeline database exception. No code path distinguishes a fallback result from a committed Prisma ingest. Root cause: The asynchronous queue uses a read/operation helper with memory failover for a write-critical job and uses a null/non-null result as the transaction receipt. Blast radius: Inventory software, findings, scan completion, and auto-remediation triggers can be absent while the agent receives a terminal `done`/202 workflow. The demonstrated fallback boundary is the fallback-known device set; a production outage that returns null instead causes retries/dead-lettering, not success. Fix: Make the worker path fail closed on a configured database outage; return a typed `committed`/`retryable` result, use `withDbWrite` or an equivalent transactionally verified path, and delete the payload only after durable completion is recorded. Record a durable failure/retry reason for fallback results. Regression: In an isolated test, enqueue a job for a fallback-known device, force `isDbAvailable()` false after enqueue, and assert that the job remains pending/retries and that no `done` event is written. Add a second test that injects a Prisma exception after the first write and verifies no false terminal success. OP-C001 (Production database outage falls open while health remains green): `backend/src/lib/prisma.ts:6-30,35-45`; `backend/src/lib/db.ts:19-30`; `backend/src/main.ts:128-132,549-575`; `backend/src/seed.ts:6-11`. Flow: Starting or operating the backend with a missing/unreachable database, then relying on `/health`, deployment automation, or seed status to decide whether the stack is usable. Proof: Prisma initialization/connect failure is caught and converted to an in-memory fallback. `withDb()` deliberately invokes its fallback when the database is unavailable or a query fails. The production guard checks only JWT/enroll secrets, TLS files, and a public URL; it never requires a successful database connection. Both health handlers return a success-shaped response without a database/readiness check. `seed.ts` prints a warning and exits 0 when the database is unavailable. A safe live health read returned `status=ok` but no database or readiness field; that observation is not a claim that the current database is down, but it demonstrates the response cannot express database readiness. Root cause: A demo-mode memory fallback is not gated by `NODE_ENV`; the health contract is liveness-only; seed treats an unavailable production database as a successful no-op. Blast radius: Production deployments can advertise ready while affected reads/writes use volatile fallback state, lose persistence, fork/truncate the in-memory audit chain, or make setup/CI report success without a seeded database. The impact is limited to paths that use the fallback; it is not proof that every write route fails identically. Fix: Make production boot fail unless a configured database is reachable and migrated, or require an explicit, loudly logged non-production memory-fallback flag. Split liveness from readiness: `/live` may remain process-only, while `/ready` must check the database and return non-2xx when unavailable. Make seed return nonzero when a requested production seed cannot reach its database. Regression: In an isolated process with `NODE_ENV=production` and an unreachable database, assert nonzero exit/no listener and readiness failure. Then stop the database after a valid boot and assert the readiness endpoint fails and a write returns the documented database-unavailable response. Repeat with a valid isolated DB and confirm a 200 readiness response.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md); [2026-09-24-workers.md](2026-09-24-workers.md); [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-013` evidence block
- Exact file and line: `backend/src/modules/audit/routes.ts:245-274`; representative best-effort callers `backend/src/modules/remediation/routes.ts:413-418,1227-1231` and `backend/src/modules/inventory/routes.ts:2390-2395`.
- Affected user or operational flow: A state-changing operation succeeds while its audit append encounters a database outage, lock exhaustion, or non-lock Prisma error.
- Reproduction or static proof: `appendAudit()` first attempts the serialized DB transaction. Any error is logged and execution falls through to `appendMemory()` (`backend/src/modules/audit/routes.ts:245-274`), which stores the event in a process-local capped array. Most route callers catch their own audit errors and still return success (`backend/src/modules/remediation/routes.ts:413-418,1227-1231`; `backend/src/modules/inventory/routes.ts:2390-2395`). The fallback is not represented as a durable failure to the caller.
- Blast radius: Audit events for enrollment, approvals, remediation, device changes, and other security-relevant actions can be absent from the durable hash chain after restart or process replacement. A memory-chain reader can temporarily show a different history from the database, undermining compliance and incident reconstruction.
- Root cause: Audit durability is treated as best effort even though the append-only hash chain is a security/audit invariant; memory fallback is used for non-demo modes as well.
- Recommended fix: Make durable append mandatory for security-relevant writes when a database is configured. Use an outbox/transactional event record or return a durable-audit failure that prevents the business write. Keep memory fallback only for explicit demo mode, with a visible degraded status and bounded loss policy.
- Regression test strategy: Inject an `appendDb()` failure after a successful route mutation and assert the route does not claim a fully successful operation, the event is not presented as durable, and a retry/outbox path converges. Verify a clean append remains in the database chain. Run audit chain/enrichment and remediation error/status suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-014` evidence block
- Exact file and line: `backend/src/lib/idempotency.ts:29-56,59-96`; `backend/src/modules/remediation/routes.ts:884-890,945-963`.
- Affected user or operational flow: Two concurrent remediation-create requests carry the same `Idempotency-Key` and identical payload.
- Reproduction or static proof: `checkIdempotency()` performs a read and returns `duplicate:false` when no row exists (`backend/src/lib/idempotency.ts:29-56`). The create route checks that result before creating the task (`backend/src/modules/remediation/routes.ts:884-890`) and stores the key only after the task insert (`backend/src/modules/remediation/routes.ts:945-963`). `storeIdempotency()` eventually upserts the key, but no transaction or unique reservation bridges the check, task insert, and key insert. Two requests can both pass the check and both insert tasks before either store wins.
- Blast radius: Duplicate remediation commands can be created and dispatched for one client retry, causing repeated package changes, duplicate audits, breaker events, and conflicting host state. The existing database primary key on `IdempotencyKey.id` does not prevent the race because the row is not created first.
- Root cause: Idempotency is implemented as an advisory lookup after the side effect rather than as a unique claim/transactional reservation.
- Recommended fix: Insert/reserve the composite key in the same transaction as the business write, use the unique constraint as the arbiter, and return the stored response for the winner/loser. Define behavior for payload-hash conflicts and expired keys. Apply the same helper to every write endpoint that advertises idempotency.
- Regression test strategy: Start two identical create requests behind a barrier after the check and assert one task, one idempotency row, and one audit/dispatch side effect. Add different-payload conflict and expired-key cases. Run remediation routes/pagination/error tests and the idempotency-specific coverage if present.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-015` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:1023-1050,1172-1207,1289-1314,1411-1431,2540-2574`.
- Affected user or operational flow: Concurrent approval, rejection, deletion, or retry requests act on one remediation task while a scheduler, agent result, cancel operation, or another backend process changes it.
- Reproduction or static proof: The approval lock is an in-process promise map (`backend/src/modules/remediation/routes.ts:1023-1050`) and the database update predicate contains only task id plus `status:'pending_approval'` (`backend/src/modules/remediation/routes.ts:1194-1207`); it has no portable version/updatedAt predicate for the JSON approval set. Reject reads/checks status and then calls unconditional `updateTask()` (`backend/src/modules/remediation/routes.ts:1297-1310`). Delete reads/checks a deletable status and then deletes by primary key (`backend/src/modules/remediation/routes.ts:1415-1425`). Retry reads a failed/verify-failed row and creates a new task without a unique retry key or conditional claim (`backend/src/modules/remediation/routes.ts:2541-2574`).
- Blast radius: A task can be rejected/deleted after it was dispatched, two retries can clone one failure, or a cross-process approval can overwrite another approval and lose quorum progress. The resulting task/finding/audit state can disagree with the command actually delivered to an agent.
- Root cause: Status checks are performed before writes, and the JSON approval/terminal transitions have no database-level version or unique operation key. The local mutex is not a distributed synchronization mechanism.
- Recommended fix: Use conditional updates that include the expected status and version/updatedAt, re-read on count zero, and make retry creation unique per source task. Store approvals in normalized rows with a unique actor/task key or use an explicit optimistic version. Apply the same compare-and-set contract to reject/delete and publish side effects only for the winning transition.
- Regression test strategy: Add barriers between each read and write, including two independent route instances/process-like mutexes. Assert a dispatched task cannot be rejected/deleted, two retries create one clone, and two distinct approvals remain after an overwrite/crash simulation. Run approval, reject-scheduled, cancel, retry, routes, and terminal-guard suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-016` evidence block
- Exact file and line: `backend/src/modules/lifecycle/routes.ts:361-389,404-441`; `backend/src/modules/posture/routes.ts:327-389`.
- Affected user or operational flow: Two operators approve the same EOL exception or two-person posture remediation at nearly the same time.
- Reproduction or static proof: EOL approval reads the row and `approvalsJson`, appends an actor, then updates by id only (`backend/src/modules/lifecycle/routes.ts:410-432`); the create replacement path also reads/deletes/creates outside a transaction (`backend/src/modules/lifecycle/routes.ts:361-389`). Posture two-person approval reads/parses `resultJson` and updates it by id without a version predicate (`backend/src/modules/posture/routes.ts:349-378`). The only protection is application logic in one request; two backend processes can read the same array and last-write-wins.
- Blast radius: One approval can disappear, a quorum can remain pending after two valid approvals, or a stale approval can reactivate a row that another operator rejected/changed. EOL exception activation and posture external-action approval are security-sensitive state transitions.
- Root cause: A JSON text column is used as a mutable set with no portable atomic merge, revision, or normalized unique constraint. SQLite/PostgreSQL JSON representation differences make an in-memory merge especially unsuitable as the only consistency mechanism.
- Recommended fix: Normalize approval rows with unique `(resourceId, actorId)` constraints and insert them transactionally, or add a revision/updatedAt CAS and retry merge. Make exception replacement and posture first/second approval one transaction/state transition. Emit audit/side effects only after the winning commit.
- Regression test strategy: Run two isolated approval calls against one fixture with a barrier after read, and separately simulate a process crash between read/write. Assert both distinct approvals are retained exactly once and a rejected/changed row cannot be revived. Run lifecycle `backend/src/modules/lifecycle/exceptions.test.ts` and `backend/src/modules/posture/posture-lifecycle.test.ts` plus a multi-replica regression.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-017` evidence block
- Exact file and line: `backend/src/modules/inventory/routes.ts:46-79`; canonical reopen policy `backend/src/lib/statuses.ts:7-12,27-28`.
- Affected user or operational flow: A scanner correlation path sees a previously verified/failed finding while an operator concurrently dismisses, false-positives, or accepts risk for it.
- Reproduction or static proof: `reopenCorrelationFinding()` reads `existing`, checks only that its status is `verified_fixed` or `failed`, and then performs an unconditional update by id with `status:'open'` (`backend/src/modules/inventory/routes.ts:56-77`). The database update has no `status:{in:...}` predicate. The canonical policy explicitly says operator-closed rows must never be silently overturned (`backend/src/lib/statuses.ts:7-12,27-28`), but that invariant is not part of the write.
- Blast radius: A late inventory/correlation result can erase an operator’s terminal decision, making a dismissed/risk-accepted finding appear open and eligible for remediation or SLA work. The race window is between the read and update and is reachable during normal concurrent inventory processing.
- Root cause: A read-time status decision is converted into an unconditional write; the canonical status set is used for selection but not for compare-and-set enforcement.
- Recommended fix: Update with `where:{id,status:{in:['verified_fixed','failed']}}` and inspect count; re-read on a lost race. Keep operator-closed statuses in the predicate even when a future caller changes the reopen policy. Add a database/state transition helper shared with other reopen writers.
- Regression test strategy: Add a hook after the existing-row read, dismiss the row, then run reopen; assert the row remains operator-closed and no audit/remediation side effect occurs. Add the reverse ordering and a verified/failed success case. Run correlation resolver, software-prune, and finding-status-flow suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-018` evidence block
- Exact file and line: `backend/src/modules/users/routes.ts:50-75,80-91`.
- Affected user or operational flow: SuperAdmin demotion/deletion occurs while another SuperAdmin changes role or deletes an account.
- Reproduction or static proof: PATCH counts all SuperAdmins, checks `supers <= 1`, and later updates by id without a transaction/conditional predicate (`backend/src/modules/users/routes.ts:57-75`). DELETE repeats the count-then-delete sequence and has no comparison between the authenticated user id and `req.params.id` (`backend/src/modules/users/routes.ts:80-91`), despite the comment claiming self-delete prevention. Two requests can both observe two SuperAdmins and each remove one, leaving zero.
- Blast radius: The platform can lose its last privileged administrator, causing a persistent lockout of user/policy/audit administration. A SuperAdmin can also delete their own account while another privileged account exists, invalidating assumptions about session ownership and audit continuity.
- Root cause: The invariant is implemented as an application-level count followed by an independent write, with no transaction/serializable predicate and no explicit self-delete rule.
- Recommended fix: Enforce the last-admin invariant in one transaction or database constraint/trigger, use a conditional update/delete that includes the current role/count, and explicitly reject self-delete unless a separately authenticated break-glass workflow succeeds. Add audit/session invalidation on the same transition.
- Regression test strategy: Run two concurrent demotions/deletions against two SuperAdmin fixtures and assert one succeeds while the invariant remains. Test self-delete, demote-to-last, and password/role changes. Run `backend/src/modules/users/last-superadmin.test.ts` plus auth revocation coverage.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-019` evidence block
- Exact file and line: `backend/src/modules/policy/routes.ts:165-203`; `backend/src/modules/remediation/routes.ts:1518-1522,2030-2047`; `backend/src/modules/remediation/awx.ts:155-195`.
- Affected user or operational flow: A policy operator or remediation approver schedules an AWX execution whose numeric job template, target host/limit, or extra variables are taken from request data rather than a server-bound task/device contract.
- Reproduction or static proof: The policy trigger accepts `req.body.playbook`, `req.body.limit`/`hostname`, `req.body.extraVars`/`vars`, and `templateId` (`backend/src/modules/policy/routes.ts:179-197`). The remediation path accepts `extraVars`, `limit`, `vmr_limit`, and `templateId`; it prefers the task device hostname but explicitly replaces `limitHost` with caller input (`backend/src/modules/remediation/routes.ts:2030-2047`). `getPlaybookForTask()` accepts an `extraVars.playbook` value as a playbook hint (`backend/src/modules/remediation/routes.ts:1518-1522`). The AWX bridge converts a caller-supplied numeric `templateId` into the `/api/v2/job_templates/<templateId>/launch/` path, sends caller `limit` and `extra_vars`, and adds the hint as `vmr_playbook` (`backend/src/modules/remediation/awx.ts:166-195`). The source proves control of the numeric template, host/limit, and variables. It does not prove that an arbitrary playbook is selected unless a deployed AWX template is configured to consume `vmr_playbook`; that stronger claim is intentionally not made.
- Blast radius: An authenticated Operator/TenantAdmin can select another configured numeric AWX job template, target a different host or limit, and inject variables into a privileged template. The proven impact is unauthorized external automation/target/variable selection; arbitrary playbook execution remains deployment-dependent on the selected AWX template.
- Root cause: AWX is treated as a generic dispatch adapter, while authorization is performed only on the API task/policy and not on the final numeric template, inventory target, or variable set. The playbook value is also passed as an untyped hint rather than a server-side allow-listed contract.
- Recommended fix: Resolve the target device server-side, ignore caller host/limit overrides except an explicitly authorized fleet operation, allow-list numeric template IDs and approved variable keys, and construct extra variables from a typed task contract. Treat `vmr_playbook` only as an allow-listed hint; do not claim or rely on arbitrary playbook selection.
- Regression test strategy: Mock `triggerAwxJob()` and submit a foreign hostname/limit, a different numeric template ID, and extraVars overrides. Assert the AWX request contains only the bound device, approved template, and approved variables. Add a tenant-A task/tenant-B hostname case and a configured-template test documenting whether `vmr_playbook` is consumed; do not assert arbitrary playbook selection without such a template. Run `backend/src/modules/remediation/awx.test.ts`, policy trigger, schedule, and error-shape suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-020` evidence block
- Exact file and line: `backend/src/modules/remediation/awx.ts:187-212`; `backend/src/modules/remediation/routes.ts:2047-2062`; `backend/src/modules/policy/routes.ts:194-203`.
- Affected user or operational flow: AWX is configured but returns a non-2xx response or an error-shaped response instead of accepting a job.
- Reproduction or static proof: `triggerAwxJob()` returns `{ok:!!res.ok, status:res.status}` for HTTP responses (`backend/src/modules/remediation/awx.ts:187-207`) and `{ok:false, stub:true}` for network errors (`backend/src/modules/remediation/awx.ts:208-212`). The remediation route ignores `awxRes.ok` and immediately persists/returns `dispatched:true` (`backend/src/modules/remediation/routes.ts:2047-2054`); only a thrown exception enters the agent fallback (`backend/src/modules/remediation/routes.ts:2055-2062`). The policy trigger likewise returns `triggered:true` after the result without checking `ok` (`backend/src/modules/policy/routes.ts:194-203`).
- Blast radius: The task is marked dispatched and the operator receives a success response even though AWX created no job; the task may then wait for a result that cannot arrive, while the actual agent fallback was not attempted. This creates false operational state and delayed/duplicate remediation decisions.
- Root cause: Transport/launch success is inferred from a resolved promise and ignored `ok` field rather than an explicit launch receipt.
- Recommended fix: Treat `ok:false` or a non-2xx status as a launch failure. Return a typed retryable/blocked result, do not persist a fake AWX job ID, and invoke the documented agent fallback only under an explicit policy. Require a positive AWX job identifier and status before `dispatched:true`.
- Regression test strategy: Mock AWX responses 401/409/500, `{ok:false}`, timeout, and success. Assert only the success case returns `dispatched:true` with a persisted job ID; failure cases return an honest error/retry state and do not create false audit/dispatch events. Run `backend/src/modules/remediation/awx.test.ts`, policy, schedule, and error-shape suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-021` evidence block
- Exact file and line: `backend/src/modules/settings/routes.ts:337-373`; `backend/src/modules/inventory/routes.ts:887-1697,1858-1923`; `backend/src/modules/report/evidence.ts:75-113,115-156`.
- Affected user or operational flow: Fleet reset, inventory ingestion, posture ingestion, or evidence persistence is interrupted/fails after only part of its records have been written.
- Reproduction or static proof: Fleet reset performs separate `deleteMany()` calls for tasks, findings, scans, software, agents, and devices and only then appends its completion audit (`backend/src/modules/settings/routes.ts:341-373`); there is no transaction or resumable run record. `processInventoryJob()` performs device update, software/finding operations, evidence writes, audits, and auto-remediation side effects across a long `withDb` callback without a transaction (`backend/src/modules/inventory/routes.ts:887-1697`). Posture ingestion creates the audit, bulk-creates findings, updates the device snapshot, and invokes completion/verification hooks separately (`backend/src/modules/inventory/routes.ts:1858-1923`). Evidence storage writes pre, post, and diff files independently and treats S3 failure as local success (`backend/src/modules/report/evidence.ts:75-156`).
- Blast radius: A crash or database/filesystem error can leave orphaned findings, software, tasks, audits, devices, posture rows, or partial evidence. Operators may see a successful or partially successful ingest/reset while the fleet is internally inconsistent; a rollback task can be created without its original evidence snapshot.
- Root cause: Business invariants span multiple tables/files, but route boundaries and helper APIs do not define one commit/rollback unit or durable run state.
- Recommended fix: Put database portions of reset and each ingest state machine in an explicit transaction with a run/status record; make filesystem evidence writes temp-plus-atomic-rename and record an S3/local durability state. Separate external side effects through an outbox after commit, and make retries idempotent by run ID.
- Regression test strategy: Inject a failure after each step of fleet reset, inventory ingest, posture ingest, and evidence persistence. Assert the database is either wholly before/after the operation or visibly recoverable, no success audit is emitted for partial work, and a retry converges. Run reset, inventory, posture, report evidence, and auto-remediation suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-022` evidence block
- Exact file and line: `backend/src/modules/report/routes.ts:465-505,548-566,767-772,778-867`.
- Affected user or operational flow: A tenant operator requests compliance history or persists a snapshot, and a scheduled/manual snapshot runs without an explicit tenant context.
- Reproduction or static proof: `persistComplianceSnapshot()` calls `computeSummaryData(period)` without a tenant ID, then searches for the tenant named `default` and writes the report with that ID (`backend/src/modules/report/routes.ts:465-487`). The nightly timers call the same function without request context (`backend/src/modules/report/routes.ts:495-505`). The compliance read lists the latest 20 `ComplianceReport` rows with no tenant predicate (`backend/src/modules/report/routes.ts:557-565`), and manual `/compliance/persist` also has no tenant resolution (`backend/src/modules/report/routes.ts:767-772`). The PDF input hardcodes `tenantId:'default'` even when its metrics came from a scoped request (`backend/src/modules/report/routes.ts:836-840`).
- Blast radius: A foreign tenant’s persisted compliance metrics can appear in another tenant’s history/UI, and scheduled snapshots can attribute one tenant’s fleet metrics to the default tenant. Compliance/audit exports may disclose cross-tenant counts and trend information.
- Root cause: A global cron/snapshot helper was introduced without a tenant-keyed scheduler or an explicit platform-only contract, while the read path assumes the report table is globally safe.
- Recommended fix: Make snapshot generation tenant-explicit: pass the resolved tenant through every computation, create one report per tenant under a durable job, and schedule it from tenant configuration. Scope reads by `tenantId` (with a separate explicit platform role for all-tenant view). Never synthesize a report under `default` as a fallback for an unresolved caller.
- Regression test strategy: Create isolated tenant A/B compliance rows, invoke persist/read with each tenant token, and assert only the caller’s row/metrics are returned. Test manual persist, nightly helper input, unresolved tenant, and SuperAdmin explicit all-tenant access. Run report, fleet, matrix, totals, and export suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-023` evidence block
- Exact file and line: `backend/src/modules/report/evidence.ts:169-198`; route guard `backend/src/modules/report/routes.ts:736-755`.
- Affected user or operational flow: An authorized caller requests an evidence bundle for one device, and the server walks the evidence tree and selects files whose absolute path contains the supplied device ID.
- Reproduction or static proof: The route correctly requires a real, tenant-owned `deviceId` before calling the helper (`backend/src/modules/report/routes.ts:741-753`), but `getEvidenceBundle()` filters with `files.filter((f) => f.includes(deviceId))` (`backend/src/modules/report/evidence.ts:184`). This is not an exact path-segment comparison. A device ID that is a prefix/substring of another device directory can cause that other tenant’s/device’s evidence to be included in the ZIP. The helper then buffers the entire archive in memory (`backend/src/modules/report/evidence.ts:186-198`).
- Blast radius: A caller authorized for device `dev_1` can receive evidence paths belonging to `dev_10`, `dev_1x`, or any other directory whose absolute path contains the string, subject to those records existing. The demonstrated boundary is cross-device evidence disclosure; the safe route-level tenant check does not constrain the subsequent file filter.
- Root cause: Authorization is checked on one identifier while file selection uses a loose substring predicate over a recursive filesystem walk.
- Recommended fix: Compare the first path segment beneath `EVIDENCE_ROOT` to the exact validated device ID (or query a durable ownership index), reject symlinks/unexpected roots, and use a streaming ZIP with a hard file/byte cap. Never filter absolute paths with `includes`.
- Regression test strategy: Create isolated evidence directories for `dev_1`, `dev_10`, and a foreign tenant; request `dev_1` and assert the ZIP contains only the exact directory. Add prefix, separator, symlink, and missing-device cases. Run `backend/src/modules/report/evidence.test.ts` and export/report route tests.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-024` evidence block
- Exact file and line: `backend/src/main.ts:52-68,545`; representative unwrapped handlers `backend/src/modules/auth/routes.ts:172-216`; `backend/src/modules/lifecycle/routes.ts:105-171`; `backend/src/modules/inventory/routes.ts:722-775`; `backend/src/modules/remediation/routes.ts:428-499`.
- Affected user or operational flow: A database, filesystem, JSON, or external-service operation throws from an async Express 4 handler that does not catch or forward the rejection.
- Reproduction or static proof: The source comment at `backend/src/main.ts:52-55` acknowledges that Express 4 does not automatically handle rejected async handlers, but the app installs no `asyncHandler` wrapper. `errorHandler` is mounted only at `backend/src/main.ts:545`. Many route declarations are direct `async (req,res)=>` handlers; for example auth login, lifecycle summary, inventory list, and remediation list have paths where a rejected promise is not guaranteed to reach `next()`. The process-level `unhandledRejection` listener can drain/exit the process after repeated events (`backend/src/main.ts:56-68`).
- Blast radius: A single missed catch can leave a request hanging, emit an unhandled rejection, and in the configured critical/repeated cases terminate the backend, causing a platform-wide outage rather than a single failed request.
- Root cause: Async route functions are registered directly on Express 4 and the application relies on scattered local try/catch blocks rather than a single rejected-promise boundary.
- Recommended fix: Wrap every async handler at registration (or migrate to Express 5), ensure the wrapper calls `next(error)`, and add a process-level rejection policy that logs/metrics without silently converting request failures into process shutdown. Add a test that forces a route dependency to reject and asserts a JSON error response.
- Regression test strategy: Select representative login, lifecycle, inventory, remediation, report, and integration routes; inject a rejected Prisma/fetch promise and assert `errorHandler` receives it and returns the standard envelope. Add a repeated-rejection test proving the server does not exit unexpectedly. Run middleware error-shape and each module route suite.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-025` evidence block
- Exact file and line: `backend/src/modules/integration/routes.ts:182-185,200-203,314-316,371-373,486-487`; `backend/src/modules/lifecycle/routes.ts:506-517`; `backend/src/modules/settings/routes.ts:277-283`.
- Affected user or operational flow: An integration adapter, upstream fetch, MSRC refresh, or package-stage write fails and the route returns exception text directly.
- Reproduction or static proof: These handlers catch errors and construct responses with `String(e).slice(...)` or `e.message` (`backend/src/modules/integration/routes.ts:182-185,200-203,314-316,371-373,486-487`; `backend/src/modules/lifecycle/routes.ts:506-517`; `backend/src/modules/settings/routes.ts:277-283`). The central `toErrorBody()` would otherwise collapse unknown 5xx exceptions to `INTERNAL`/`Internal error` (`backend/src/lib/errors.ts:87-120`), but these local catches bypass it.
- Blast radius: Internal SQL/provider messages, filesystem paths, upstream URLs, or implementation details can reach authenticated operators and logs copied into support artifacts. The issue is information disclosure and inconsistent client contracts, not direct unauthenticated access by itself.
- Root cause: Error normalization is applied only at the global funnel; route-level catch blocks construct ad hoc response bodies.
- Recommended fix: Replace raw string interpolation with `toErrorBody()`/`VmrError`, map known validation/upstream errors to stable codes, and log the full exception server-side with correlation IDs. Keep user-facing messages generic and bounded.
- Regression test strategy: Force each cited route’s adapter/database/filesystem dependency to throw a sentinel containing a fake path/query and assert the response contains only the stable generic message/code. Run integration error-shape, lifecycle KB, settings package-mirror, and middleware error-shape tests.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `BE-026` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:441-482`; `backend/src/modules/report/routes.ts:613-644`; `backend/src/modules/posture/routes.ts:463-505,622-648`; `backend/src/modules/report/evidence.ts:169-198`; `backend/src/modules/agent/routes.ts:610-620,645-648`; `backend/src/modules/settings/routes.ts:250-298`; `backend/src/modules/scan/routes.ts:57-145`.
- Affected user or operational flow: A large fleet, evidence tree, mirrored binary, package upload, or explicitly confirmed fleet scan is viewed/staged/requested through a normal authenticated request.
- Reproduction or static proof: Remediation list pagination is applied after an unbounded `findMany()` (`backend/src/modules/remediation/routes.ts:467-482`). CSV export loads all findings with no page/byte cap (`backend/src/modules/report/routes.ts:627-634`). Posture latest-audit selection performs an unbounded ID scan before a later 5,000-row cap (`backend/src/modules/posture/routes.ts:463-505,622-648`). Evidence bundle walks the entire tree and concatenates archive chunks into one Buffer (`backend/src/modules/report/evidence.ts:169-198`). Trivy/posture manifest hashing reads entire files synchronously (`backend/src/modules/agent/routes.ts:610-620,645-648`). Package staging reads a file into a Buffer, copies it, and hashes it in the request path (`backend/src/modules/settings/routes.ts:250-298`). Scan validation caps only explicit `deviceIds` at 500 (`backend/src/modules/scan/routes.ts:57-63`); `confirmAll:true` instead loads every active agent/device ID (`backend/src/modules/scan/routes.ts:68-83`) and then performs sequential per-device existence checks, scan creates, command publication, and status updates (`backend/src/modules/scan/routes.ts:88-145`) with no fleet cap.
- Blast radius: Fleet-scale requests can consume excessive database rows, event-loop time, memory, disk I/O, or response time. A single `confirmAll:true` request can create and publish work for the entire active fleet, and multiple concurrent archive/upload/hash requests can amplify pressure. Existing caps on findings/audit/intelligence pages do not cover these paths.
- Root cause: Resource limits are implemented per endpoint rather than through shared query, streaming, concurrency, and byte-budget policies. Several nominal page limits are applied after the expensive read, and fleet-wide work is treated as a special branch without a fleet budget.
- Recommended fix: Push `take`/`skip` or keyset bounds into every database query, use stable keyset cursors for fleet exports, stream ZIPs/uploads and hash files incrementally, cap concurrent artifact operations, and set response byte/time budgets. Apply an explicit maximum fleet size and batched/concurrency budget to `confirmAll:true`, or require a job queue with a durable fleet run record. Return explicit truncation/pagination metadata rather than silently dropping rows.
- Regression test strategy: Seed more rows/files/active devices than each route limit, measure query counts/heap/response size and duration, and assert the database read, archive buffer, and fleet work remain bounded while every page/target is retrievable. Add a `confirmAll:true` test with more than 500 active devices proving the documented cap/batching behavior. Add concurrent manifest/stage/bundle tests and verify limits are enforced before loading data. Run remediation/report/posture/agent/settings/scan cap and pagination suites.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `BE-027` evidence block
- Exact file and line: `backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql:1-11`.
- Affected user or operational flow: A database containing duplicate `(deviceId,vulnerabilityId)` findings is upgraded with the migration intended to enforce one finding per device/vulnerability.
- Reproduction or static proof: The migration comment says existing duplicates are collapsed and the oldest row is deleted (`backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql:1-5`), but the executable SQL contains only `DROP INDEX` and `CREATE UNIQUE INDEX` (`backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql:7-11`). There is no `DELETE`, duplicate grouping, preservation policy, or transaction. If duplicates exist, SQLite rejects the unique-index creation; if the old index is absent/different, the migration still does not perform the claimed cleanup.
- Blast radius: A production database with historical duplicates cannot apply the migration and may remain on the pre-hardening schema until an operator performs an undocumented manual repair. A careless manual collapse can also discard the wrong finding state/evidence; this report does not claim that the current test DB contains duplicates.
- Root cause: The migration comment and executable migration diverged; the schema change was treated as self-cleaning without a data migration.
- Recommended fix: Add a reviewed, provider-appropriate duplicate-resolution migration that selects the authoritative row, merges or preserves required evidence, handles foreign/task references, and records counts before creating the unique index. Make cleanup and index creation one reviewed migration/transaction where supported, and test both duplicate and clean databases.
- Regression test strategy: Create an isolated SQLite database with two findings for the same device/vulnerability and apply all migrations; assert the migration completes, preserves the intended row/evidence, and the unique invariant rejects a third duplicate. Add a clean-database migration test and inspect the migration status on a disposable PostgreSQL path when provider-specific history exists.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-028` evidence block
- Exact file and line: `backend/src/main.ts:138,361-493,495-509,538`; `backend/src/modules/auth/routes.ts:241-303,306-317,436-490`.
- Affected user or operational flow: A caller reaches the entire `authRouter` through `/api/v1/enroll` rather than only the enrollment handlers. Anonymous callers can reach certificate verification; a valid read-only `Viewer`/`Auditor` token can reach MFA setup, enable, and disable because those handlers manually verify the token but do not enforce a write role. The same alias also exposes `/me` without the normal global gate.
- Reproduction or static proof: `agentPath` matches `/api/v1/enroll` and every `/api/v1/enroll/...` suffix (`backend/src/main.ts:138`). The global middleware enters that branch and returns `next()` before the normal `authRequired`/`requireRole` chain (`backend/src/main.ts:361-493`); the normal pre-auth regex only covers `/api/v1/auth/...` (`backend/src/main.ts:495-509`). The complete authRouter is mounted at the alias (`backend/src/main.ts:538`), not a single enrollment handler. `mfa/setup`, `/mfa/enable`, and `/mfa/disable` call `mfaVerify()` and then mutate the user without `requireRole` (`backend/src/modules/auth/routes.ts:266-303`); `mfaVerify()` accepts any valid, unrevoked JWT role (`backend/src/modules/auth/routes.ts:241-264`). `/verify-cert` has only `enrollIpGuard` and a handler-level fingerprint/CRL check, despite its comment claiming the global gate enforces a JWT (`backend/src/modules/auth/routes.ts:456-490`). Preliminary live probes from `2026-09-25T00:02:29.5651059Z` through `2026-09-25T00:02:42.8132097Z` (superseded by the exact `2026-09-25T00:15` command evidence) returned 401 for anonymous MFA setup/enable/disable, 401 for anonymous alias `/me`, and 200 `{"valid":true}` for anonymous `POST /api/v1/enroll/verify-cert` with a 64-zero fingerprint. The authenticated catalog/me reads used the existing primary token file without printing or persisting its value; no mutation was issued. The read-only role acceptance is directly visible in the source, while the live service secret was not exposed to manufacture a token.
- Blast radius: Any party that can reach the anonymous alias can use certificate verification as a fingerprint/status oracle; any valid read-only session can invoke MFA state transitions for the token subject, including replacing or disabling MFA. A compromised or mistakenly scoped read-only credential can therefore weaken account security and produce audit/identity divergence. The normal `/api/v1/auth/...` paths remain separately gated, but the alias exposes the same router without a route allow-list.
- Root cause: The broad `agentPath` regex is used as an authentication bypass for a prefix, while the application mounts a multi-purpose authRouter under that prefix. Route-local MFA helpers validate token authenticity but not authorization, and the verify-cert comment does not match the actual mount/gate ordering.
- Recommended fix: Mount only the intended enrollment handlers at `/api/v1/enroll` (or introduce an explicit enrollment-only router), and make the global gate's pre-auth match an exact route/method allow-list. Require the normal authenticated read gate for `GET /me` (any valid authenticated role, not a mutation role), require the normal write-role gate for MFA setup/enable/disable, preserve intentional pre-auth behavior for login/logout/enrollment/enrollment validation as designed by each route, retain the route-level authenticated write-role gate for `enroll-token`, and require explicit enrollment/device/admin authorization for `verify-cert`. Add an invariant test that enumerates every alias-reachable authRouter method and asserts each route's intended auth class.
- Regression test strategy: Add isolated Supertest coverage for every alias-reachable authRouter path: anonymous MFA setup/enable/disable must not reach the handler; `Viewer`/`Auditor` tokens must receive 403; anonymous `/enroll/verify-cert` must receive the documented 401/403; `/enroll/me` must follow the normal authenticated-read contract; Viewer/Auditor tokens remain valid for `/me`; valid enrollment paths must remain available. Run the auth session, RBAC, revocation, verify-cert, enrollment, and hardening-campaign suites, then repeat the safe live alias probe without issuing a successful mutation.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-029` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:2713-2720,2792-2795,2905-2907`.
- Affected user or operational flow: An operator calls `POST /api/v1/remediations/:id/verify` for a successful task whose linked finding is already `dismissed`, `false_positive`, or `risk_accepted`.
- Reproduction or static proof: Both KB and package verification branches use `updateMany` with `status: { notIn: [...FINDING_OPERATOR_CLOSED] }` before attempting to set `verified_fixed` (`backend/src/modules/remediation/routes.ts:2713-2720,2792-2795`). The update result is correctly used to mark `verifiedFixedSkipped` when the count is zero, but the final response unconditionally constructs `status: verified ? 'verified_fixed' : findingRecord.status` (`backend/src/modules/remediation/routes.ts:2905-2907`). A guarded count of zero therefore leaves the database operator-closed while the API response claims `verified_fixed`.
- Blast radius: The durable finding and task can disagree with the verification payload returned to the console, API clients, tests, and downstream evidence consumers. A false success display can cause operators to reopen or re-remediate an intentionally closed finding; the database row itself is not overwritten by this response-construction defect.
- Root cause: The response derives the finding status from the local `verified` boolean instead of the persisted `findingRecord` and the conditional update count.
- Recommended fix: Return the actual persisted finding status and preserve `verifiedFixedSkipped` when the guarded update loses or is skipped. Better, make the status transition and response projection consume one committed result and test both KB and package verification branches.
- Regression test strategy: Create a successful task linked to an operator-closed finding, force the verification evidence to be conclusive, and assert the response finding status remains the operator-closed value with an explicit skip reason while the task verdict may remain verified. Cover both KB and package paths and run `backend/src/modules/remediation/verify.test.ts`, `auto-verify.test.ts`, and `finding-status-flow.test.ts`.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-030` evidence block
- Exact file and line: `backend/src/modules/lifecycle/routes.ts:506-517`; `backend/src/worker/msrc-refresh.ts:22-24,73-102`.
- Affected user or operational flow: An Operator or scheduled lifecycle action calls `POST /api/v1/lifecycle/msrc/refresh` while the configured database is unavailable or the worker cannot reach it.
- Reproduction or static proof: `refreshMsrcKbMap()` initializes an all-zero result and returns it immediately when `isDbAvailable()` is false (`backend/src/worker/msrc-refresh.ts:22-24`). The route awaits that value and always answers `res.json({ ok: true, ...stats })` (`backend/src/modules/lifecycle/routes.ts:506-517`), without distinguishing the unavailable sentinel from a successful run with no pending CVEs. When the database is available, the same worker creates `Patch` rows for mapped KBs and `msrc-none` negative markers (`backend/src/worker/msrc-refresh.ts:73-102`), so the zero-stat response can hide an entire missing persistence phase.
- Blast radius: Operators and automation can record a successful MSRC refresh while no CVE-to-KB rows were written. Subsequent Windows OS evaluation continues using stale or absent `msrc` mappings, leaving false `*`-rule findings unresolved or misclassified. A zero-pending successful run remains a valid outcome; the defect is specifically the database-unavailable sentinel being presented as success.
- Root cause: The worker uses an untyped all-zero return for an unavailable dependency, and the route treats every resolved stats object as a successful refresh.
- Recommended fix: Return a typed unavailable/DB-unavailable result or throw a retryable error from the worker, and have the route return 503 or an explicit `ok:false` response. Emit `ok:true` only after a database-backed run has either completed its bounded work or honestly reported a valid empty pending set.
- Regression test strategy: Mock `isDbAvailable()` false and assert the route never returns HTTP 200 with `ok:true`; with a database available, seed a `*` Windows patch and assert the worker-created `msrc`/`msrc-none` rows and truthful stats. Run `backend/src/worker/msrc-refresh.test.ts` and `backend/src/modules/lifecycle/kb-fetch.test.ts`.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-031` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:690-815`; `backend/src/lib/tenant.ts:25-52`
- Affected user or operational flow: An Operator or higher caller submits `POST /api/v1/remediations/bulk-create` while the caller's tenant cannot be resolved; the loop then reads findings and creates tasks using the finding tenant or a default fallback.
- Reproduction or static proof: At `backend/src/modules/remediation/routes.ts:701-703`, `callerTenant` may be null and `tenantId` falls back to the tenant named `default`; at `:711` the foreign-tenant comparison is guarded by `if (callerTenant && ...)`, so the guard is skipped; at `:791-803` the task is stamped with `f.tenantId || tenantId` and created. The route is reachable after its role and database checks, and the source is a direct production-path proof; no live foreign-tenant mutation was issued.
- Blast radius: A stale or unresolved tenant scope can create approval-ready tasks for a foreign finding/device and attribute them to that finding's tenant or the default tenant, corrupting tenant state and remediation queues. The demonstrated boundary is unresolved scope, not a correctly resolved cross-tenant request.
- Root cause: Tenant resolution returns an untyped null value and the bulk route treats null as permission to skip ownership comparison; finding-derived task stamping is not a substitute for caller authorization.
- Recommended fix: Use a typed tenant scope, fail closed for unresolved non-platform callers, and require the finding's device/tenant to match the authorized scope before any task or coalescing update. Keep default-tenant fallback only for an explicit platform operation.
- Regression test strategy: Create tenant-A and tenant-B findings and invoke bulk-create with an isolated unresolved-tenant token; assert no tenant-B task, no default-tenant task, and a controlled 4xx/503 response. Add a correctly resolved tenant-B case that still creates exactly one task.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-032` evidence block
- Exact file and line: `backend/src/modules/lifecycle/routes.ts:467-482`; `backend/src/lib/lifecycle-sync.ts:42-65,76-120`
- Affected user or operational flow: An Operator or higher user triggers `POST /api/v1/lifecycle/evaluate/:deviceId`; the route resolves the device, then the lifecycle evaluator writes device state, vulnerability rows, findings, evidence, and audit-related state.
- Reproduction or static proof: The route wraps only the device read in `withDb` at `backend/src/modules/lifecycle/routes.ts:476-480`, then calls `evaluateWindowsOs` after the wrapper has returned. `refreshDeviceLifecycle` and `detectEol` perform direct Prisma reads and writes at `backend/src/lib/lifecycle-sync.ts:42-65,76-120`. A database failure or process interruption between those writes can leave a successful-looking route response with partial lifecycle/finding state; the route is directly reachable and the mixed persistence is visible in source.
- Blast radius: A single manual evaluation can update the device, vulnerability catalog, and one or more findings in separate commits, leaving EOL state and detector evidence divergent or partially applied. The impact is lifecycle/finding integrity, not a claim that every evaluator step fails.
- Root cause: The route treats a read-only `withDb` callback as if it enclosed the whole state machine, while the evaluator owns direct Prisma writes and has no run record or atomic commit boundary.
- Recommended fix: Move the complete evaluator into a transactional/service boundary with a durable run status, make retries idempotent, and keep external side effects after the committed state transition. Do not report a successful evaluation until the device and finding state are committed.
- Regression test strategy: Inject a failure after the vulnerability update and after a finding update in an isolated database; assert no success response, a recoverable run record, and a retry that converges to one coherent lifecycle state. Add a normal case that proves all writes commit together.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-033` evidence block
- Exact file and line: `backend/src/modules/report/routes.ts:11-28,672-733`; `backend/src/modules/report/evidence.ts:169-198`
- Affected user or operational flow: An authenticated caller requests or writes evidence while the configured database is unavailable; the route's ownership helper returns a synthetic owner and the evidence filesystem is read or written.
- Reproduction or static proof: When `isDbAvailable()` is false, `findingInTenant` returns `{fallback:true}` at `backend/src/modules/report/routes.ts:17-19` without loading the finding or calling `deviceInTenant`. The diff route then calls `getEvidenceDiff` at `:682-690`, and the write route calls `storeEvidence` at `:722-733`. This is a direct reachable source path during the documented degraded mode; the safe health read only proves the response lacks DB readiness and does not claim a live outage.
- Blast radius: A caller who can reach the evidence endpoints during a database outage can receive or plant evidence for an unverified finding/device pair, so the evidence boundary cannot enforce tenant ownership. The scope is the DB-unavailable fallback; the normal DB-backed branch still checks device/finding ownership.
- Root cause: The degraded fallback models missing ownership as a successful synthetic owner instead of an explicit unavailable state, and separate read/write routes trust that sentinel.
- Recommended fix: Return a typed unavailable result and fail closed for evidence ownership when the database cannot be consulted, or require a signed, tenant-bound artifact index that remains authoritative offline. Keep demo fixtures on a separate explicit namespace.
- Regression test strategy: Use an isolated fixture with two tenants, force `isDbAvailable()` false, and assert both evidence GET and POST return a controlled 503 without reading or writing either tenant's files. Add a healthy-DB foreign-pair case to preserve the existing 404 behavior.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `BE-034` evidence block
- Exact file and line: `backend/src/modules/lifecycle/routes.ts:503-537`; `backend/src/lib/msu-fetch.ts:215-239`
- Affected user or operational flow: An Operator or higher user starts an MSU/KB fetch through `POST /api/v1/lifecycle/kb-fetch/:kb` and expects a 202 submission response while the large download, verification, and catalog write run in the background.
- Reproduction or static proof: The route awaits `startFetchJob` at `backend/src/modules/lifecycle/routes.ts:532` before sending `202` at `:537`. `startFetchJob` returns the job's completion promise at `backend/src/lib/msu-fetch.ts:229-238`; its run performs the full download and verification pipeline. A large or slow MSU therefore holds the HTTP request until completion or timeout. The route is directly reachable and the response contract is explicit in source.
- Blast radius: Slow or large MSU operations can consume request handlers and cause client/proxy timeouts, while the UI cannot poll a stable asynchronous job as the 202 contract implies. This is an operational/performance issue; the fetch itself is not claimed corrupt.
- Root cause: The route contract calls the operation asynchronous but returns the job completion promise instead of a job-accepted snapshot and a separately pollable durable job identity.
- Recommended fix: Return immediately with a durable job ID and initial snapshot, persist progress/terminal state, and make polling/retry independent of the initiating request. Preserve the existing two-fetch concurrency limit.
- Regression test strategy: Use a delayed fake downloader and assert the initiating request returns an accepted snapshot before completion, the status route reports downloading/ready/error, and a timeout or client disconnect does not lose the job.
- Lane source links: [2026-09-24-backend.md](2026-09-24-backend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-001` evidence block
- Exact file and line: `frontend/app/findings/page.tsx:596-611, 1864-1869`; `frontend/components/evidence-diff.tsx:64-72, 121-138`; backend evidence contract `backend/src/modules/report/evidence.ts:97-111` and `backend/src/modules/report/routes.ts:672-690`.
- Affected user or operational flow: An operator opens the evidence modal from `/findings` to decide whether a remediation is proven fixed.
- Reproduction or static proof: The evidence endpoint returns the stored `preHash`, `postHash`, `verified`, and `attestationSig` fields. The findings modal passes only `preJson`, `postJson`, and `attestationSig` to `EvidenceDiff`; it omits `preHash`, `postHash`, `hashValid`, and `verified`. `EvidenceDiff` therefore has JSON content, but `hashValid` is undefined, so its `valid` value falls back to `false` and renders `NOT FIXED` even when the server’s `verified` field is true. A source check confirms the dashboard and device-detail callers pass their complete evidence fields; those surfaces are unaffected controls and are outside this finding. The P1 claim is source-backed and does not depend on an unarchived screenshot.
- Blast radius: Only the `/findings` evidence modal is affected: it can show a false “not fixed” decision and omit before/after hash cards for verified work. Dashboard and device-detail evidence surfaces pass the authoritative fields correctly and are outside this finding’s blast radius.
- Root cause: The findings-page caller manually reconstructs a partial prop shape instead of passing the complete evidence object or using a typed adapter.
- Recommended fix: Change the `/findings` modal caller to pass `evidence={evData}` (or all of `preHash`, `postHash`, `hashValid`, and `verified`) and make missing verification explicit rather than defaulting silently to false. Keep the already-correct dashboard and device-detail callers unchanged.
- Regression test strategy: Add a findings-page/modal regression with an `evidence={{preHash, postHash, verified:true, ...}}` fixture that asserts the rendered verdict is `FIXED`, both hashes are present, and the attestation remains visible. Retain the existing shared-component fixture coverage; the regression scope for this finding is the findings modal, not dashboard or device-detail evidence.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `FE-002` evidence block
- Exact file and line: `frontend/app/page.tsx:311-372`; `frontend/app/findings/page.tsx:322-334, 1415-1448, 1660-1666`; `frontend/app/devices/[id]/page.tsx:369-374, 565-577, 1196-1238`; backend status contract `backend/src/lib/statuses.ts:15-28` and create route `backend/src/modules/remediation/routes.ts:846-994`.
- Affected user or operational flow: An operator sees a `Verified fixed`, `False positive`, `Risk accepted`, or `Dismissed` finding and can still press Remediate from the findings queue, dashboard, or device detail.
- Reproduction or static proof: The row and drawer action branches test OS evidence and role only; they do not test finding status. The device selector excludes `dismissed` and verified states but omits `false_positive` and `risk_accepted`, and its fallback list contains all non-OS findings. The backend status source defines operator-closed findings as terminal, while the generic remediation create route does not reject a closed `findingId`; the bulk route does reject it. Browser evidence showed an enabled Remediate action on a `Verified fixed` row.
- Blast radius: Operators can queue unnecessary or contradictory work on a terminal decision, potentially reopening risk while believing they are following the UI. A verified finding can be patched again; false-positive/risk-accepted decisions can be bypassed.
- Root cause: Action eligibility is duplicated in route components and is based on role/package shape rather than one lifecycle/task-state predicate. The server’s non-bulk create path does not provide the same closed-status guard as the bulk path.
- Recommended fix: Define one shared `canCreateRemediationForFinding` predicate using the canonical status vocabulary and live task state. Hide or disable the action with an explicit reason for settled/operator-closed rows, and add a defense-in-depth status/ownership check to the single-task backend create route.
- Regression test strategy: Table-driven UI tests for `open`, `triaged`, `in_progress`, `failed`, `verified`, `verified_fixed`, `dismissed`, `false_positive`, and `risk_accepted`; assert only actionable states render/enable Remediate. Add a backend/API regression proving a single-task create for a closed finding is refused.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `FE-003` evidence block
- Exact file and line: `frontend/app/devices/[id]/page.tsx:407-425, 578-590, 1385-1410`; backend rollback pre-state guard `backend/src/modules/remediation/routes.ts:2385-2407`.
- Affected user or operational flow: An operator presses the generic Rollback button on a device with multiple remediation tasks and confirms the reason.
- Reproduction or static proof: `confirmRollback()` selects `tasks.find(t => t.status === "success") || tasks[0]`; the modal is titled only “Rollback remediation” and contains no task selector or target identity. A device with two successful tasks, or with a failed task followed by a success task, therefore has no way for the operator to know which task will be rolled back. The backend rollback route acts on the selected task ID and requires its own pre-state.
- Blast radius: An operator can revert the wrong package/configuration on a production host, creating an unplanned compensating task and misleading the finding/task audit trail.
- Root cause: The device page models rollback as a page-level action rather than a target-specific task operation.
- Recommended fix: Require an explicit task selection when more than one rollbackable task exists; show action, package/CVE, status, and task ID in the confirmation. Default only when exactly one target is eligible, and pass/display the selected ID in the request/audit feedback.
- Regression test strategy: Render a device with two success tasks and two non-success tasks; assert no default target is used, selection is required, and the chosen ID is sent. Add a negative test for a task without a rollback pre-state.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `FE-004` evidence block
- Exact file and line: `frontend/app/settings/page.tsx:149-177, 350-356, 527-536, 569-572`; backend write contract `backend/src/modules/settings/routes.ts:85-103`.
- Affected user or operational flow: A SuperAdmin changes auto-remediation, auto-verification, package retention, or Trivy auto-update and the server rejects or loses the request.
- Reproduction or static proof: The toggle handlers set `autoRem`, `autoVerify`, `retainPkgs`, or the Trivy state before awaiting `update()`. The catch path only sets a message; it does not restore the previous value or reload authoritative settings. For example, a failed `auto_remediation_enabled` PUT leaves the switch/chip ON while the server remains OFF.
- Blast radius: Operators can believe automatic patching, verification, or mirror retention is enabled when it is not, or believe it is disabled when it remains enabled. This affects high-impact automation decisions.
- Root cause: The page conflates optimistic UI state with persisted state and has no pending snapshot/rollback contract.
- Recommended fix: Keep the last server value, snapshot it before mutation, disable repeat presses while pending, and restore the snapshot plus authoritative reload on failure. Use a typed mutation result rather than a fire-and-forget helper.
- Regression test strategy: Mock each settings PUT to return 500/403/network failure and assert the chip/switch returns to the prior value, the error is danger-styled, and a subsequent reload uses server truth. Add a success test that reconciles to the server response.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `FE-005` evidence block
- Exact file and line: `frontend/app/eol/page.tsx:268-304`; backend default page contract `backend/src/modules/vuln/routes.ts:200-216`.
- Affected user or operational flow: An operator exports the lifecycle inventory as a CSV/audit artifact and relies on its `kevCount` field.
- Reproduction or static proof: `exportCsv()` calls `fetchApi("/findings")` without `limit`/pagination and counts only the returned rows. The backend defaults that endpoint to 500 rows. A host whose KEV findings occur after the first 500 receives a zero or undercounted KEV value, while the UI calls the CSV “exactly what the table shows” and presents it as an exportable lifecycle artifact.
- Blast radius: Compliance/lifecycle exports can understate known-exploited exposure by device, especially on a large fleet. The error is silent and the resulting CSV looks authoritative.
- Root cause: The export derives an aggregate from a bounded list endpoint instead of a server aggregate or a complete paginated walk.
- Recommended fix: Add a tenant-scoped server-side KEV-per-device aggregate for the export, or page until exhausted and show an explicit cap/truncation marker if the API cannot provide exact totals. Never label a partial count as an exact audit field.
- Regression test strategy: Seed more than 500 findings with KEV rows on multiple devices, export through the endpoint/UI adapter, and assert every device’s count is exact. Add a fallback test proving truncation is never silent.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `FE-006` evidence block
- Exact file and line: `frontend/app/findings/page.tsx:987-1061`; `frontend/app/remediations/page.tsx:637-663`; `frontend/app/devices/[id]/page.tsx:1041-1057`.
- Affected user or operational flow: An operator uses status filters on a tablet or phone.
- Reproduction or static proof: The findings strip renders nine `Tabs.Tab` children, remediation renders eleven, and the device detail renders six, but none of these strips has an explicit horizontal-scroll container or a responsive replacement. Browser checks at 768 px and 390 px showed the tab content extending to approximately x=1044–1111; `Cancelled` and later remediation statuses were off-screen.
- Blast radius: Users cannot discover or reach less-common lifecycle states, and can accidentally operate on a different filter than intended. The problem is especially costly in the queue where `cancelled`, `verify_failed`, and terminal states matter.
- Root cause: The layout assumes the tab list can shrink/wrap like ordinary flex content even though each tab has `whitespace-nowrap` and the parent does not provide overflow semantics.
- Recommended fix: Put tab lists in an accessible horizontal-scroll region with visible focusable overflow affordance, or use a compact responsive select/wrap layout. Keep all statuses keyboard reachable and expose the selected state in the URL.
- Regression test strategy: Add a Playwright viewport matrix at 390/768/1440 that measures each tab’s bounding box, scrolls/opens the list, and asserts every status is reachable by keyboard and pointer without body-level horizontal overflow.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-007` evidence block
- Exact file and line: `frontend/app/eol/page.tsx:446-532`, especially header `:449-481`, exception/request cell `:514-529`, and final Findings cell `:531`.
- Affected user or operational flow: An operator scans the lifecycle table to decide whether to request an exception or inspect findings.
- Reproduction or static proof: The header has one generic `Actions` column, while the request control is rendered inside the exception cell and a separate `Findings` link is rendered in the final body cell. The mobile browser view showed the extra `Findings` link beyond the declared action header. The table therefore has ambiguous column semantics and an action with no matching header.
- Blast radius: Screen-reader and keyboard users cannot reliably associate actions with columns; responsive users can mistake the findings link for the exception control or miss it entirely.
- Root cause: Row rendering grew a second action without updating the header/cell contract.
- Recommended fix: Add a distinct `Findings` header/column, or combine the actions under one explicitly labelled `Actions` cell. Keep the request button and findings link in separate, named cells if both are required.
- Regression test strategy: Assert header count/labels match body cell semantics, and run an accessibility/table snapshot at desktop and mobile widths. Verify each link’s accessible name includes the host and action.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-008` evidence block
- Exact file and line: `frontend/app/posture/page.tsx:68-170, 318-334, 336-387, 465-504`.
- Affected user or operational flow: An operator opens Posture while requests are in flight or an audit/remediation action fails.
- Reproduction or static proof: `devices`, `skippedHosts`, and `findings` start as empty arrays and there is no `loading` state. Before the requests settle, the page renders “No posture audits yet” and “No posture findings yet”. Separately, `requestAudit`, `proposeRemediation`, `approve`, and `reject` write failure text to `statusMsg`, but the alert is hard-coded to `status="accent"` at `:327-333`.
- Blast radius: Operators receive false empty-state information during normal latency and may treat a failed write as a neutral/informational notice. A failed posture request can be missed before the next poll.
- Root cause: Loading, success, and error are represented by the same array/message shape rather than a discriminated request state; action messages do not carry a status.
- Recommended fix: Add explicit loading/error/empty branches, preserve last-known data during refresh, and classify action messages as success/warning/danger at the call site or through a typed message object.
- Regression test strategy: Mock delayed posture responses and assert skeleton/loading is shown before empty text; mock each action failure and assert a danger alert plus retained state. Add a refresh test proving cached rows remain visible.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-009` evidence block
- Exact file and line: `frontend/app/posture/page.tsx:344-369` (and the skipped-host variant `:370-383`).
- Affected user or operational flow: A keyboard or assistive-technology user navigates from a host card to device detail or requests an audit.
- Reproduction or static proof: Each host card is a `Link` containing a `div`, and the card contains a `Button` for “Run audit now”/proposal actions. The button handler calls `preventDefault`/`stopPropagation`, but the DOM still contains nested interactive elements. This is invalid interactive composition and produces ambiguous focus/activation semantics.
- Blast radius: Screen readers announce an unlabeled/compound control, keyboard activation can navigate instead of (or in addition to) invoking the action, and automated accessibility checks flag nested interactives.
- Root cause: A card-level link and an action-level button were combined without a sibling action region or a single composite control contract.
- Recommended fix: Make the card a non-interactive container with a separately labelled “Open device” link, or make the whole card a link and move the action outside it. Use one focusable control per action.
- Regression test strategy: Add a DOM/axe regression asserting no interactive element is nested inside another, plus a Playwright keyboard test for Tab/Enter on the card link and action button independently.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-010` evidence block
- Exact file and line: Representative instances: `frontend/app/findings/page.tsx:1403-1412, 1444-1452`; `frontend/app/settings/page.tsx:26-39, 683-705`; `frontend/app/posture/page.tsx:356-366`; `frontend/app/devices/[id]/page.tsx:527-539, 695-700`.
- Affected user or operational flow: A keyboard or screen-reader user focuses a disabled or informational action to hear why it is unavailable or what it does.
- Reproduction or static proof: Tooltip triggers wrap a `span` around a real button (or wrap a non-focusable span around a disabled button). The browser accessibility snapshot showed duplicate focusable `role="button"` nodes, with the outer wrapper lacking a stable accessible name. The source contains the same composition repeatedly, even where a child button already has an `aria-label`.
- Blast radius: Focus order and screen-reader announcements are duplicated; disabled-action explanations are difficult to reach or announce, and automated audits report nested/duplicate controls.
- Root cause: Tooltip trigger composition is being added as an extra interactive wrapper instead of using the installed HeroUI v3 trigger contract on the single interactive element.
- Recommended fix: Use one focusable trigger per action, following the HeroUI v3 compound-component/accessibility pattern. Put the tooltip on the actual button/link or use a non-interactive focusable explanation only where the child is truly disabled; give every trigger a stable accessible name.
- Regression test strategy: Add an accessibility-tree test for representative enabled, disabled, icon-only, and tooltip-wrapped actions. Assert exactly one named button/link per action and that keyboard focus opens the explanation.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-011` evidence block
- Exact file and line: `frontend/app/findings/page.tsx:811-824, 397-460`.
- Affected user or operational flow: An operator searches for a CVE, package, or keyword in a large findings queue.
- Reproduction or static proof: `SearchField.onChange` immediately updates `filters.q`; `filterKey` changes immediately; the effect calls `ensurePage(1, true)` for every key. The scroll lock prevents visual movement but does not debounce or abort requests before the generation guard runs.
- Blast radius: Typing a long CVE/package string creates avoidable API/database load, loading churn, and out-of-order work on large fleets. It also makes the UI appear to search partial tokens.
- Root cause: UI scroll preservation was treated as search throttling; there is no separate input/submitted-query state or debounce interval.
- Recommended fix: Maintain a draft input and a debounced submitted query, or use the shared 350 ms pattern already used by `/devices`; cancel/ignore superseded work before starting a new fill.
- Regression test strategy: Use fake timers and a mocked `fetchApi` to assert a burst of keystrokes produces one request after the debounce and only the final query is painted. Add a slow-response generation test.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-012` evidence block
- Exact file and line: `frontend/app/findings/page.tsx:344-364, 891-912, 1063-1080`.
- Affected user or operational flow: An operator combines a risk slider with a severity dropdown.
- Reproduction or static proof: `buildParams()` first emits `risk_min` from `filters.riskMin`, then the severity branch unconditionally writes `risk_min` to the band lower bound. With risk minimum 80, choosing High changes the request to `risk_min=70`; choosing Low changes it to `risk_min=0` while the slider still displays 80. The controls therefore describe different effective filters.
- Blast radius: Results silently broaden and can include findings the operator intended to exclude; users cannot tell which filter is active from the visible controls.
- Root cause: Two controls independently own the same lower-bound query parameter with last-write-wins behavior.
- Recommended fix: Define one combined predicate (for example, use the stricter lower bound and retain the upper severity bound), or make severity and risk minimum mutually exclusive with an explicit reset. Display the effective range.
- Regression test strategy: Unit-test the URL builder for slider values combined with each severity, and assert the request contains the intended intersection and the UI exposes that effective range.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-013` evidence block
- Exact file and line: `frontend/app/findings/page.tsx:471-486`; `frontend/app/eol/page.tsx:128-133, 336-338`; `frontend/app/remediations/page.tsx:89-97`.
- Affected user or operational flow: An operator follows a dashboard/status deep link, then uses browser back/forward or clicks another in-app link to the same route.
- Reproduction or static proof: Findings and EOL readers only set state when a parameter is present; removing a parameter leaves the previous filter active. Remediations reads `window.location.search` in a `useEffect` with an empty dependency list, so a same-route query change while the component remains mounted is ignored.
- Blast radius: The displayed queue can differ from the URL and from the link the operator clicked. This is especially risky for status-specific operational actions.
- Root cause: URL-to-state readers are one-way, presence-only patches rather than a complete parser that replaces the current filter state on every query transition.
- Recommended fix: Parse the complete supported query set on every `useSearchParams` transition, explicitly resetting omitted parameters. Use the same `QueryReader` pattern for remediations and keep the URL synchronized with user changes.
- Regression test strategy: Add router-transition tests for filtered URL → bare URL and for two remediation status links without unmount. Assert controls, request parameters, and selected tab all match the current URL.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-014` evidence block
- Exact file and line: `frontend/app/audit/page.tsx:187-209, 223-262, 508-513`; backend cap/pagination contract `backend/src/modules/audit/routes.ts:333-397`.
- Affected user or operational flow: An auditor searches, date-filters, or pages through the audit trail.
- Reproduction or static proof: The frontend requests `limit=500`, never sends `offset`, and ignores the response `total`. It calculates `total = sorted.length` and paginates only the loaded window. Text/date filters run client-side over those 500 rows. The backend explicitly documents a 500 maximum and returns an exact pre-pagination total.
- Blast radius: Older events and matches outside the first 500 are invisible; the UI can present “Showing 1–20 of 20” for a partial log while the full chain contains more events. This weakens audit review even though the separate full-chain verifier exists.
- Root cause: The page adopted client-side filtering/pagination without carrying the server’s total/offset contract or a truncation indicator.
- Recommended fix: Implement server-side action/target/date/search paging, preserve `total`, send offsets, and visibly state “showing 500 of N” when any client-side fallback remains. Keep window-scoped chain wording aligned with the returned page.
- Regression test strategy: Mock 501+ events with a server `total`; assert the UI shows the true total or a truncation notice, searches beyond row 500 through the server, and never labels a partial window as complete.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-015` evidence block
- Exact file and line: `frontend/components/maintenance-calendar.tsx:22-39, 42-74, 100-116, 164-205`.
- Affected user or operational flow: An operator configures a weekly Sunday maintenance window and checks the calendar/next occurrences before dispatch.
- Reproduction or static proof: `humanSchedule()` normalizes `parsed.dow === 7` to Sunday, but the weekly grid writes the raw value into `perDow[parsed.dow]`, creating an index 7 rather than the Sunday cell. `cronNextOccurrences()` compares raw `dow=7` with the formatter’s 0–6 values, so it can never match and returns no next occurrence. The same Sunday convention is recognized elsewhere in the product’s scan scheduler.
- Blast radius: A valid-looking Sunday policy appears absent from the weekly grid and “Next 4” list, leading operators to believe the window is not scheduled and to dispatch outside the intended maintenance boundary.
- Root cause: The humanizer normalizes DOW 7, while the grid and occurrence walker do not share that normalization.
- Recommended fix: Normalize cron DOW once in the parser (`7 → 0`) and use the normalized value everywhere. Reject unsupported list/range/step forms explicitly rather than silently parsing them as a single number.
- Regression test strategy: Extract/export the parser/occurrence helper and test `0 2 * * 7` in a non-UTC timezone, Sunday grid placement, blackout skipping, and four returned occurrences. Add a malformed-cron test.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-016` evidence block
- Exact file and line: `frontend/app/settings/page.tsx:16-42, 399-407, 418-455`; backend settings write gate `backend/src/modules/settings/routes.ts:69-103`.
- Affected user or operational flow: An Operator or TenantAdmin opens Settings and tries to change maintenance enforcement, default scan group, or scan frequency.
- Reproduction or static proof: The page documents and computes `canManageSettings = auth.isSuperAdmin`, but the `maintenance_windows` `Toggle` omits `disabled`/`reason`; the default scan group input and Off/Daily/Weekly buttons are also enabled. The backend `PUT /settings` requires SuperAdmin, so these controls become a predictable late 403 rather than a clear permission state.
- Blast radius: Authorized non-SuperAdmin operators see controls they cannot use, can lose unsaved input on a failed blur/click, and receive inconsistent explanations compared with adjacent settings.
- Root cause: Permission gating was applied to some toggles but not all writes in the same settings section.
- Recommended fix: Derive a per-setting capability and apply it to the control, explanatory text, and tooltip. Keep a separate backend authorization check, but do not rely on a 403 as the UI’s normal disabled-state implementation.
- Regression test strategy: Render Settings as Operator, TenantAdmin, and SuperAdmin; assert every settings write control is disabled with a reason for the first two and enabled only for SuperAdmin. Mock the PUT and verify no request is issued when disabled.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-017` evidence block
- Exact file and line: `frontend/app/policies/page.tsx:93-96, 173-187, 336-343`; frontend permission map `frontend/components/rbac.tsx:26-36`; backend delete contract `backend/src/modules/policy/routes.ts:130-145`.
- Affected user or operational flow: An Operator or TenantAdmin attempts to delete a policy from the Policies page.
- Reproduction or static proof: `can("delete_policy")` is true for Operator/TenantAdmin in the shared map, but `confirmDelete()` explicitly rejects anything except SuperAdmin and the button branch tells those roles “Requires SuperAdmin”. The backend delete route explicitly allows `SuperAdmin`, `TenantAdmin`, and `Operator`.
- Blast radius: Authorized operators cannot perform a supported policy deletion and may incorrectly escalate privileges or avoid the workflow. The mismatch also makes role documentation unreliable.
- Root cause: The page contains a second, stale role policy instead of using the shared permission map/backend contract.
- Recommended fix: Remove the stale SuperAdmin-only branch, rely on `canDelete`, and make the confirmation copy reflect the API’s Operator+ contract. Add a tenant-scope regression for non-SuperAdmin deletion.
- Regression test strategy: Role-matrix test for create/toggle/delete actions and confirmation text; mock a successful Operator delete and assert the row refreshes. Assert Viewer/Auditor remain blocked.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-018` evidence block
- Exact file and line: `frontend/components/toast.tsx:24-45`; example callers `frontend/app/users/page.tsx:120-124, 289`, `frontend/app/findings/page.tsx:322-334, 727-743`, and `frontend/app/remediations/page.tsx:403-449`.
- Affected user or operational flow: A write fails and the page reports the failure through `PopupToast` without an explicit `status`/`ok` prop.
- Reproduction or static proof: The inference regex is `/fail|error|requires|network|invalid|refused|expired/i`. It does not match `Couldn't`, `Cannot`, or a standalone `Permission denied` phrase. For example, the remediation and findings callers commonly pass messages beginning `Couldn't` or `Cannot` without an explicit status; a caller returning exactly `Permission denied (403)` has the same problem. In those cases `PopupToast` infers `success` and uses the 5-second success TTL rather than a danger alert/10-second TTL.
- Blast radius: Permission and validation failures can look successful, auto-dismiss too quickly, and be missed by users relying on color or live-region urgency.
- Root cause: Error semantics are inferred from a brittle English substring list instead of being carried as a typed status at the call site.
- Recommended fix: Require an explicit status for action results, or centralize a typed `toastFromError` adapter and test the complete error vocabulary. Do not treat arbitrary prose as a security-relevant status signal.
- Regression test strategy: Unit-test `PopupToast` with `Couldn’t`, `Cannot`, `Permission denied`, HTTP status text, and positive messages. Assert danger styling, assertive live behavior, and the longer TTL for all failure cases.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-019` evidence block
- Exact file and line: `frontend/components/api.ts:92-112`; representative callers `frontend/app/users/page.tsx:98-108`, `frontend/app/integrations/page.tsx:119-129`, and `frontend/app/eol/page.tsx:142-151`.
- Affected user or operational flow: A reverse proxy, incompatible backend, or malformed 2xx response returns an empty/non-JSON body.
- Reproduction or static proof: `fetchApi()` returns `res.json().catch(() => undefined as T)` for every non-204 response. Several callers immediately dereference the result (`d.error`, `d.findings`, `d.devices`, `d.exceptions`) without validating it. A mocked 200 empty `/users` response becomes a thrown `TypeError` in the success callback, which is then reported as a generic network error; an integrations response can fail silently and leave `openFindings` empty.
- Blast radius: Partial deployments/proxy errors become misleading empty/error states, controls disappear, and callers can take incorrect fallback actions instead of surfacing a contract error.
- Root cause: The central client collapses “valid JSON object,” “no content,” and “invalid body” into one fulfilled value while the route layer has no response schema boundary.
- Recommended fix: Make JSON parsing failure reject with a typed API error, and expose an explicit `fetchNoContent`/raw response path for endpoints that legitimately return 204. Validate the minimum response shape at each route boundary.
- Regression test strategy: Add `fetchApi` tests for 200 empty body, invalid JSON, 204, and valid JSON. Add route tests proving malformed users/integration responses produce an explicit error rather than false empty state.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-020` evidence block
- Exact file and line: `frontend/app/integrations/page.tsx:119-129, 190-210, 225-261`.
- Affected user or operational flow: An operator needs to test the Wazuh/CEF adapter in a clean or fully remediated fleet.
- Reproduction or static proof: The picker, “Test CEF Dispatch,” and the top n8n export controls are rendered only when `openFindings.length > 0`. Yet `handleDispatchAll()` explicitly supports a clearly labeled synthetic probe when no finding is selected. A clean fleet therefore removes the UI route to the documented synthetic test path; a failed findings fetch has the same effect because the catch is empty.
- Blast radius: Integration smoke testing and CEF configuration verification are impossible exactly when a new installation has no open findings, and a transient findings API failure silently removes the control.
- Root cause: The control’s visibility is coupled to optional test data even though the action has a valid no-data fallback.
- Recommended fix: Always render the CEF test control; show a picker only when findings exist and otherwise show the explicit synthetic-probe option. Add a loading/error state independent of the optional picker.
- Regression test strategy: Render with `openFindings=[]`, a fetch failure, and a populated list. Assert the synthetic dispatch button remains available and sends the labeled `synthetic:true` payload only in the empty case.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-021` evidence block
- Exact file and line: `frontend/app/reports/page.tsx:107-185, 489-510`; backend `backend/src/modules/report/routes.ts:613-645, 736-763`.
- Affected user or operational flow: An Analyst/Operator/TenantAdmin uses the Reports “Exports & bundle verify” card.
- Reproduction or static proof: The page is visible to all authenticated roles and renders CSV and bundle controls without `useRole` gating. CSV is backend-gated to Operator+; bundle download for non-SuperAdmin requires a `deviceId`, but `handleBundleVerify()` calls `/reports/evidence/bundle.zip` with no device selector or parameter. The button therefore returns 400 for a supported non-SuperAdmin role even though the UI offers it.
- Blast radius: Users receive avoidable authorization errors, cannot verify evidence bundles for their tenant, and may interpret a scope error as a broken backend. The controls do not explain the required privilege or device selection.
- Root cause: Export UI treats backend scope/role requirements as universal and has no device-selection contract.
- Recommended fix: Gate controls by the canonical role map and add a tenant-scoped device selector for bundle verification, or clearly make bundle download SuperAdmin-only. Validate response/content type before exposing success.
- Regression test strategy: Role-matrix tests for CSV and bundle controls; mock a non-SuperAdmin bundle request without `deviceId` and assert the UI is either gated or sends the selected tenant-owned device ID. Assert foreign/unknown device IDs are not offered.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-022` evidence block
- Exact file and line: `frontend/app/reports/page.tsx:61-105, 263-302, 409-475`; backend `backend/src/modules/report/routes.ts:146-150, 508-530, 548-597`.
- Affected user or operational flow: An executive selects 7d/30d/90d and compares KPI, burndown, and compliance cards.
- Reproduction or static proof: The UI labels every report card with the selected period and sends `?period=...`. The backend computes a `cutoff` at `backend/src/modules/report/routes.ts:150` but never uses it; `computeSummaryData()` explicitly computes fleet totals over the loaded set regardless of period. Consequently 7d and 90d can return the same summary metrics while the page presents different period labels.
- Blast radius: Executive/compliance views can report the same fleet snapshot under different period labels, undermining trend decisions and audit interpretation.
- Root cause: The period control is wired to a request parameter whose summary implementation does not filter by that parameter, and the UI does not distinguish all-time summary from period-specific compliance.
- Recommended fix: Either implement period-consistent filtering/aggregation across summary, compliance, and trends, or relabel the controls as all-time and expose period-specific metrics separately. Add a contract test that compares seeded before/after-cutoff data.
- Regression test strategy: Seed findings/tasks on both sides of each cutoff, call 7d/30d/90d endpoints, and assert every period-labelled metric changes as documented. Add a frontend test that does not allow a period label without a period-specific response contract.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-023` evidence block
- Exact file and line: `frontend/app/remediations/page.tsx:206-254, 319-345, 638-660`.
- Affected user or operational flow: An operator reads queue status counts before choosing a tab.
- Reproduction or static proof: The fetch stores exact `serverTotal`, but the badge calculation uses `s === "All" ? tasks.length : (counts[s] || 0)`. With 100 tasks and page size 15, the All badge shows 15 on page 1 and does not represent the exact queue total. Other statuses use the exact counts endpoint, so the tab strip is internally inconsistent.
- Blast radius: Operators can underestimate queue size and choose the wrong status tab, especially when investigating terminal or cancelled work.
- Root cause: The All count is coupled to the active page window rather than the server total/count aggregate.
- Recommended fix: Use `serverTotal` for All (or add an exact All count to `/remediations/counts`) and keep the count independent of the current page.
- Regression test strategy: Mock more than one page of tasks and assert the All badge remains the exact server total while the row pager still shows the page window.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `FE-024` evidence block
- Exact file and line: `frontend/app/devices/[id]/page.tsx:786-799`; contrast with `frontend/app/posture/page.tsx:344-366`; backend posture route `backend/src/modules/posture/routes.ts:123-153` and global write gate `backend/src/main.ts:505-509`.
- Affected user or operational flow: A Viewer or Auditor opens a device detail page and encounters an enabled-looking posture audit action.
- Reproduction or static proof: Device detail renders the button unconditionally; it is only disabled while `postureBusy`, unlike the Posture page’s `canAct` guard. The global backend middleware rejects non-write roles before the posture route, so this is a confirmed UI permission mismatch rather than a proven privilege escalation: the user is invited to click an action that can only return 403.
- Blast radius: Read-only users receive a misleading privileged affordance and may generate avoidable 403 traffic; action explanations and keyboard focus are inconsistent across routes.
- Root cause: The same action has different role contracts on two surfaces, and the device page does not consume the shared posture capability gate.
- Recommended fix: Use the same `canAct` predicate as Posture, render a disabled/reason state for read-only roles, and add an explicit backend role requirement/documentation if the audit request is intended to be Operator+.
- Regression test strategy: Render device detail as Viewer, Auditor, Analyst, and Operator; assert the control is absent/disabled with a reason for read-only roles and enabled only for the intended write tier. Mock the 403 path to verify no repeated request is generated by a disabled control.
- Lane source links: [2026-09-24-frontend.md](2026-09-24-frontend.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-002` evidence block
- Exact file and line: `backend/src/worker/ingest-queue.ts:223-240,285-287,353-374,400-405`; `backend/src/worker/ingest-queue.ts:243-265`.
- Affected user or operational flow: A job reaches `processing` and `processInventoryJob()` blocks on a database lock, Prisma pool exhaustion, filesystem operation, or other unresolved promise. The queue stops counting that job as pending and never retries or dead-letters it until the process restarts.
- Reproduction or static proof: `listPendingJobs()` selects only `status === 'pending'`. `processOneJob()` writes `processing` before awaiting the pipeline. There is no processing timestamp, owner token, heartbeat, timeout, or in-process stale-processing scan. `replayJournal()` only runs at worker start, so a live-but-stuck process cannot recover the row. With the default concurrency, one stuck job consumes one slot; with concurrency 1, the entire queue stalls.
- Blast radius: Up to the configured concurrency can be permanently occupied; later devices stop ingesting, scans remain open, and there is no dead/exhausted observability until an operator restarts the process.
- Root cause: The in-memory active counter is treated as a lease, but it has no expiry and is not durable or shared across processes.
- Recommended fix: Add a durable `processingAt`/owner lease, a bounded execution timeout, heartbeat/renewal, and an atomic stale-lease reaper. On shutdown, stop claiming new work and either drain or requeue active jobs.
- Regression test strategy: Use a fake pipeline that never settles, advance a fake clock past the lease, run the reaper, and assert the job is reclaimed or dead-lettered and a later job drains. Add a stop/restart test proving old active promises cannot overlap new claims.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-003` evidence block
- Exact file and line: `backend/src/worker/ingest-queue.ts:297-301,184-193,199-218,243-280`.
- Affected user or operational flow: A successfully processed inventory job is removed from disk, then the process crashes or the journal append fails before the `done` event is durable. On restart, replay sees the original `enqueued` entry with no payload and records `dead`; if the append failure is caught without a crash, the recreated file is processed again.
- Reproduction or static proof: The success path calls `unlink(jobPath)` at line 297 before `appendJournalAsync({event:'done'})` at line 301. `replayJournal()` treats a missing payload for a non-terminal journal entry as dead. Separately, `gcIngestQueue()` renames the journal to a dated `.bak`, but `readJournalEntries()` reads only the current `journal.jsonl`, so the status route loses terminal history after rotation.
- Blast radius: A committed inventory can be reported dead or reprocessed; operators and agents can receive contradictory status. After rotation, old `done/dead` job status requests can return 404.
- Root cause: The payload file and journal are not one atomic state transition, and the reader ignores rotated journals despite comments claiming the journal keeps history.
- Recommended fix: Append/fsync the terminal journal record before deleting the payload, use an atomic state/rename protocol, and read/merge rotated journals (or maintain a durable terminal index) for status/replay.
- Regression test strategy: Add a crash-point test after payload unlink but before journal append and assert replay reports the actual terminal state without reprocessing. Add a rotation test that writes a terminal entry, rotates the journal, and asserts `GET /devices/ingest/:jobId` still returns the terminal status.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-004` evidence block
- Exact file and line: `backend/src/worker/auto-dispatch.ts:91-106`; terminal gate responses are produced at `backend/src/modules/remediation/routes.ts:1766-1772` and `backend/src/modules/remediation/routes.ts:1798-1806`.
- Affected user or operational flow: A scheduled task is rejected by the manager/KB/fallback gate. While the worker is between the core response and its own update, a manual schedule or another dispatcher moves the task to `dispatched`. The worker then unconditionally writes `status='failed'`.
- Reproduction or static proof: `dispatchTaskCore()` returns a terminal 409/403 for a doomed gate without changing the scheduled row. `autoDispatchScheduled()` then calls `prisma.remediationTask.update({where:{id:t.id}, data:{status:'failed'}})` with no `status:'scheduled'` predicate. The later unconditional branch at lines 126-135 demonstrates that the authors know a conditional write is needed, but the doomed branch omits it.
- Blast radius: A command already handed to an agent can coexist with a server-side `failed` task; the finding is reopened, the breaker receives a false failure, and an operator sees a task that is not truthfully terminal.
- Root cause: Check/core-decision and worker state transition are separate, and the terminal branch uses an unconditional primary-key update.
- Recommended fix: Replace the primary-key update with `updateMany({where:{id, status:'scheduled'}, ...})`; run breaker/finding/audit side effects only when count is 1, and re-read on count 0.
- Regression test strategy: Add a test seam between the core response and worker update, dispatch the task manually in the seam, then assert the row remains `dispatched`, no `needs_attention` event is written, and the finding is not reopened.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-005` evidence block
- Exact file and line: `backend/src/worker/auto-dispatch.ts:42-56,120-142,344-367`.
- Affected user or operational flow: A scheduled task encounters a transient or deterministic exception in `dispatchTaskCore()` (database read failure, policy/module failure, malformed state, or an unexpected throw). The worker converts the throw to `{status:500, code:'WORKER_CORE_THREW'}` and then falls through to `out.blocked++` without changing status, writing a failure marker, applying backoff, or emitting a worker-specific audit.
- Reproduction or static proof: `coreDispatch()` catches every exception at lines 51-55. The only classified retry path is `RETRY_CODES`/503 at lines 109-118. The catch-all at lines 139-142 only increments `blocked`; the 60-second timer calls the function again. Thus a persistent 500 produces an eternal scheduled row and repeated work, while the normal digest has no explicit error marker.
- Blast radius: One or more poison tasks can consume the 20-row due batch every minute, create database/audit pressure, and remain invisible to operators. A transient outage is also retried at full frequency rather than with bounded backoff.
- Root cause: Error classification is incomplete and the “leave for next tick” branch has no attempt ceiling, backoff, or terminal observability.
- Recommended fix: Classify 5xx/core exceptions as retryable with persisted attempt count and exponential backoff; distinguish deterministic validation/unknown errors as terminal/dead-letter, and emit a durable worker failure/needs-attention event.
- Regression test strategy: Mock `dispatchTaskCore` to throw, run the worker with a fake clock, and assert bounded retries, a terminal/dead state after the cap, a durable error code, and that a later valid task still drains.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-006` evidence block
- Exact file and line: `backend/src/worker/auto-dispatch.ts:304-333`, especially `backend/src/worker/auto-dispatch.ts:325-328`.
- Affected user or operational flow: A finding is `remediation_approved` or `in_progress` with no open task at the instant of the count. Before the unconditional update executes, an operator, inventory trigger, or another worker creates/approves a task. Reconciliation then writes `status='failed'` even though live remediation work now exists.
- Reproduction or static proof: The function performs `remediationTask.count(...)` and later `finding.update({where:{id:f.id}, data:{status:'failed'}})`. There is no transaction, status predicate, or second count. The keyset page only protects traversal order; it does not protect this check-then-act transition.
- Blast radius: The finding becomes falsely failed while a task is queued/dispatched; automation, SLA display, operator decisions, and verification can all diverge.
- Root cause: Orphan detection and demotion are not one compare-and-set operation, and a live task can appear between the two database calls.
- Recommended fix: Use a transaction/serializable claim or a conditional update that atomically requires the current promoted status and zero live tasks; retry/re-read when the live-task count changes.
- Regression test strategy: Add a hook between count and update, create a scheduled task in the hook, and assert reconciliation does not demote the finding and reports a conflict/retry rather than success.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-007` evidence block
- Exact file and line: `backend/src/worker/task-timeouts.ts:154-184,197-210`; retry dispatch can occur through `backend/src/worker/auto-dispatch.ts:83-87` and `backend/src/modules/remediation/routes.ts:2004-2028`.
- Affected user or operational flow: The timeout transaction creates a new `scheduled` retry, commits, and then performs `promoteLinkedFinding(...,'failed', ['in_progress','remediation_approved'])`. An operator can manually dispatch the retry, or the auto-dispatch tick can do so if side effects take longer than the settle interval. The old timeout side effect then demotes the finding while the retry is live.
- Reproduction or static proof: The retry `create()` is inside the transaction at lines 157-170; the finding demotion is after commit at lines 181-184. Manual dispatch has no 30-second restriction, and the auto-dispatch query only excludes retries younger than 30 seconds. `promoteLinkedFinding()` conditionally updates from `in_progress`, so it can overwrite the retry's current finding state.
- Blast radius: A live retry can show a failed finding; later success/verification and operator actions operate on contradictory state. Crash between commit and side effects has the same split-brain class.
- Root cause: The retry relationship and the finding state transition are not atomically linked, and post-commit side effects are not revalidated against the newly created task.
- Recommended fix: Establish the finding/retry invariant in one transaction, or re-read the live retry before demoting and use a conditional update that requires no live retry. Treat the old task and retry as one lifecycle unit.
- Regression test strategy: Add a post-transaction hook, dispatch the retry before allowing timeout side effects, and assert the finding remains `in_progress`; add a crash-point test that verifies the boot reconciliation restores the invariant.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-008` evidence block
- Exact file and line: `backend/src/modules/inventory/routes.ts:235-250,311-327`; `backend/src/worker/auto-dispatch.ts:269-290`; `backend/prisma/schema.sqlite.prisma:254-283` and `backend/prisma/schema.prisma:254-282` show indexes but no unique task key.
- Affected user or operational flow: Inventory-time auto-remediation, backlog sweep, and manual/bulk creation can evaluate the same finding at the same time. Each sees no open task and each creates a separate remediation task.
- Reproduction or static proof: `maybeAutoRemediate()` performs `findFirst` and later `prisma.remediationTask.create()` with no transaction or unique constraint. The backlog sweep repeats the same pattern. The only hard uniqueness in the schema is on `Finding(deviceId,vulnerabilityId)`, not on remediation tasks. Concurrent calls can therefore both pass the check and insert.
- Blast radius: Duplicate package/patch commands, duplicate package mutex contention, duplicate breaker/audit events, and conflicting verification/failure outcomes for one finding.
- Root cause: Application-level deduplication is used where a durable idempotency/claim key is required.
- Recommended fix: Add a durable task idempotency key/unique constraint for the intended device/action/package/CVE scope, claim it transactionally, and handle the unique violation as the existing-task path. Preserve separate human retry tasks deliberately.
- Regression test strategy: Run two `maybeAutoRemediate()` calls and two backlog-sweep processes behind a barrier against one finding; assert exactly one task is created and all callers converge on its ID. Add a multi-replica test using the same test database.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-009` evidence block
- Exact file and line: `backend/src/worker/auto-dispatch.ts:156-215`, especially `backend/src/worker/auto-dispatch.ts:202-215`.
- Affected user or operational flow: A high-risk backlog receives new findings, risk-score changes, removals, or policy-driven status changes while the 25-row sweep window is rotating. `skip: sweepOffset` is applied to an order containing only `riskScore desc`, with no stable ID tie-breaker.
- Reproduction or static proof: Each tick increments the offset by 25, but the query has no immutable cursor. A row inserted above the current offset shifts the window; a row removed or re-scored below it can be skipped. The two-attempt empty-page logic does not restore rows skipped by a shifted non-empty page.
- Blast radius: Eligible high-risk findings can be delayed or indefinitely skipped under fleet churn, silently preventing auto-remediation despite the worker's rotation comments. Lower-priority rows can also consume repeated per-row queries.
- Root cause: Offset pagination was used for a mutable, non-unique sort instead of a keyset cursor or durable candidate IDs.
- Recommended fix: Use a stable `(riskScore,id)` keyset cursor with a persisted rotation boundary, or materialize candidate IDs and process them with an explicit visited set. Record skipped/blocked counts per run.
- Regression test strategy: Insert/update/delete blocker rows between successive sweep ticks and assert every eligible fixture is eventually evaluated exactly once; add a test with more than `SWEEP_WINDOW` blockers and concurrent inserts.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-010` evidence block
- Exact file and line: `backend/src/worker/scan-scheduler.ts:148-164,213-225`; `backend/prisma/schema.sqlite.prisma:241-252` and the PostgreSQL counterpart have no unique open-scan-per-device constraint.
- Affected user or operational flow: Two scheduler processes can both observe zero inflight scans and create requested rows before either performs the oldest-wins cleanup. A row can therefore be temporarily duplicated and can be collected by an agent before the losing row is deleted.
- Reproduction or static proof: The sequence is `count` → `create` → `findFirst oldest` → `delete loser` at each cited block. No row lock, serializable transaction, or unique constraint protects the one-inflight invariant. An agent heartbeat can collect a newly created row (`backend/src/modules/inventory/routes.ts:2082-2098`) before the scheduler performs its oldest-row check. The source proves the temporary duplicate/possible-delivery window; it does not by itself prove a permanent duplicate when cleanup succeeds.
- Blast radius: Duplicate scan commands or deliveries, extra inventory work, confusing scan history, and a scheduler deleting a row that an agent has already collected. A persistent duplicate would require an additional cleanup/process-failure condition and is not claimed here.
- Root cause: The code uses an eventually consistent cleanup step as a substitute for an atomic one-inflight invariant.
- Recommended fix: Claim a per-device scan slot transactionally (for example, a device scan lease/unique active marker), then create the row under that claim; make cleanup idempotent and audit the winner.
- Regression test strategy: Run two scheduler calls with a barrier after each `count`; assert two rows can be observed before cleanup, exactly one remains after successful cleanup, and a heartbeat can collect a row before the loser cleanup without that delivered row being deleted.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-011` evidence block
- Exact file and line: `backend/src/worker/scan-watchdog.ts:45-72`; `backend/src/modules/inventory/routes.ts:1619-1629`.
- Affected user or operational flow: A requested/running scan exceeds the watchdog budget. The watchdog conditionally marks it failed. A late inventory for the same device then reads the open scan list, observes the row before the watchdog write, and unconditionally updates it to completed.
- Reproduction or static proof: The watchdog uses `updateMany({where:{id,status:{in:['requested','running']}}})`, but inventory first performs `findMany` and then uses `prisma.scan.update({where:{id:sc.id}, data:{status:'completed'}})` with no status predicate. Interleaving the two calls deterministically produces a failed row that becomes completed and receives a `scan.completed` audit.
- Blast radius: Timeout failures are hidden, scheduler suppression is wrong, scan reports can be associated with a failed/retried cycle, and false completion audits are written.
- Root cause: Inventory completion is a read-then-unconditional-write path rather than a conditional state transition.
- Recommended fix: Change inventory completion to `updateMany` constrained by the still-live status and ideally the scan/cycle identifier; emit completion only when count is 1. Define which late report is allowed to reopen a failed cycle rather than silently overwriting it.
- Regression test strategy: Add a test hook between inventory's `findMany` and update, run the watchdog in the hook, and assert the scan remains failed. Add the reverse ordering and assert exactly one terminal transition/audit wins.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-012` evidence block
- Exact file and line: `backend/src/worker/offline-bundle-gc.ts:95-132,135-181`; `backend/src/modules/remediation/routes.ts:3050-3053,3179-3182` (resolver returns params and creates no task); `backend/src/modules/remediation/routes.ts:846-883,932-958` (later `POST /remediations` validates params and creates the task).
- Affected user or operational flow: An operator resolves a failed locate/version task and receives offline bundle params, but no remediation task exists yet. GC can then snapshot references, delete the expired bundle, and only afterward can the operator submit `POST /remediations` to create the task that references the now-deleted bundle.
- Reproduction or static proof: The fallback resolver explicitly returns `agentParams` and states that it creates no task at `backend/src/modules/remediation/routes.ts:3050-3053,3179-3182`. The later create route validates the returned params at `backend/src/modules/remediation/routes.ts:846-883` and persists a new task at `backend/src/modules/remediation/routes.ts:932-958`. Between those operations, `referencedBundleShas()` can complete at `backend/src/worker/offline-bundle-gc.ts:95-132`, followed by the filesystem loop and `rmSync` at `backend/src/worker/offline-bundle-gc.ts:135-181`; there is no lock, lease, grace period, or second reference query before deletion.
- Blast radius: A later-created task can reference a bundle that GC already removed, causing agent fetch failure or a partial install attempt. The demonstrated race is the resolver-return → GC-delete → later-create sequence, not a claim that fallback-resolve itself creates a task.
- Root cause: A point-in-time reference set is treated as a deletion lock across a resolver-return/GC/create handoff that has no durable ownership.
- Recommended fix: Coordinate resolver return, GC, and later task creation with a bundle lease or atomic publish/delete protocol, add a grace period, and recheck the reference/active-fetch state immediately before deletion. Use atomic rename/tombstones rather than recursive deletion of a live directory.
- Regression test strategy: Use a temporary bundle and mocked reference loader with no live task, call fallback-resolve and retain its returned params, run GC before task creation, then submit the later `POST /remediations`; assert the bundle is retained or task creation is blocked until GC completes. Add an active-download interleaving test.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-013` evidence block
- Exact file and line: `backend/src/modules/posture/routes.ts:844-887,889-910`; result CAS is at `backend/src/modules/posture/routes.ts:752-770`; reject CAS is at `backend/src/modules/posture/routes.ts:418-429`.
- Affected user or operational flow: A dispatched posture remediation or audit request crosses the 24-hour cutoff. The sweeper snapshots it, then the agent result or operator reject wins. The sweeper later writes `approved`, `failed`, or `expired` unconditionally.
- Reproduction or static proof: Stuck candidates are read at `backend/src/modules/posture/routes.ts:857-863` and updated by primary key at `backend/src/modules/posture/routes.ts:878`/`backend/src/modules/posture/routes.ts:882`. The result handler uses `updateMany` constrained to `status:'dispatched'`, and reject uses the status it read. There is no `updatedAt` or expected-status predicate in the sweeper, so a later valid transition is overwritten.
- Blast radius: A configuration script can be redelivered after it already applied, an operator rejection can be lost, and a result can be hidden by a false `approved`/expired state.
- Root cause: A stale retry/recovery decision is not compare-and-set against the current row state.
- Recommended fix: Claim with `updateMany({where:{id,status:'dispatched',updatedAt:{lte:snapshot}}})`; increment attempts transactionally and emit redelivery/exhaustion audit only for count 1. Apply the same CAS to requested audit expiry.
- Regression test strategy: Add hooks after candidate read, land a successful/failed result and a reject separately, then run the sweeper and assert the later state/audit wins and no duplicate command is emitted.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-014` evidence block
- Exact file and line: `backend/src/worker/posture-sweep.ts:18-23,23-97,100-118`.
- Affected user or operational flow: A daily posture pass takes longer than 24 hours, or an operator/test invokes `sweepPostureDaily()` while the timer pass is active. Stuck remediation recovery and retention can run concurrently, and a failed stage is returned as a successful-looking zero-count result.
- Reproduction or static proof: `sweepPostureRetention()` catches its outer errors and returns its initial zero counters at lines 20-23/95-97. `sweepPostureDaily()` catches each stage at lines 100-111 and combines the returned zeros. The timer at lines 115-118 has no `running` flag, lease, or persisted run status.
- Blast radius: Overlapping passes can redeliver/exhaust the same posture rows or race retention; operators cannot distinguish “nothing to do” from a failed retention/recovery stage, delaying remediation and evidence cleanup.
- Root cause: Daily scheduling is treated as an implicit singleton, and per-stage failure is not represented in a durable outcome.
- Recommended fix: Add a cross-process daily lease/overlap guard, persist start/end/status and per-stage counts, and make partial failures explicit. Coordinate the stuck and retention stages with the CAS/transaction fixes above.
- Regression test strategy: Hold the first daily pass at a test hook, invoke a second pass, and assert only one owns the run. Inject a retention-stage error and assert the result/status reports failure rather than zeros.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-015` evidence block
- Exact file and line: `backend/src/modules/posture/routes.ts:850-867,890-903`.
- Affected user or operational flow: A fleet has more than 200 stale dispatched remediations/requested audits. Results, rejections, or new heartbeats change `updatedAt` while the sweeper is collecting pages. `skip` is incremented against an order containing only `updatedAt`, so rows can move across page boundaries before writes begin.
- Reproduction or static proof: The code collects all pages before its own updates, which protects against self-induced shifts, but it does not protect against concurrent updates. There is no `(updatedAt,id)` tie-breaker or keyset cursor. A row updated during page collection can be skipped or revisited.
- Blast radius: Stale posture work can escape a daily sweep until a later run; with sustained churn, some rows can remain unprocessed for long periods. The existing test covers retention, not this stuck path.
- Root cause: Offset paging over mutable status timestamps is treated as stable traversal.
- Recommended fix: Use a keyset `(updatedAt,id)` cursor and claim rows with CAS, or persist a run ID/visited set. Add a bounded retry for rows moved during traversal.
- Regression test strategy: Seed 401 stale rows, update a row between page reads, and assert every still-stale row is processed or explicitly reported as deferred; add a tie-timestamp test for stable ID ordering.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-016` evidence block
- Exact file and line: `backend/src/worker/slaChecker.ts:25-59,68-124,126-151,161-167`.
- Affected user or operational flow: A large overdue set or slow audit/webhook dispatch makes one pass exceed the configured interval. The next interval starts another pass over the same rows, producing duplicate `sla.overdue` audits and webhook calls. The page loop also stores every light result in `rows` rather than streaming/bounding notification work.
- Reproduction or static proof: There is no `running` flag. `setTimeout` and `setInterval` call `checkOverdue()` independently at lines 165-166. The keyset loop has `take:500` but pushes into an unbounded array and later sends all `overdue` to the dispatcher at line 150. The EOL lookup also sends all device IDs in one `IN` predicate.
- Blast radius: Duplicate alerts/webhook pressure, audit-chain growth, memory/lock pressure on large fleets, and potentially skipped/suppressed EOL handling if the large `IN` query fails.
- Root cause: Timer ownership and notification volume are not bounded independently of query page size.
- Recommended fix: Add a module/distributed in-flight guard, durable alert/idempotency state or cooldown, stream/partition notifications, and chunk the EOL reference query. Expose skipped/failed counts.
- Regression test strategy: Use a short interval and a deliberately slow dispatcher to prove overlapping calls collapse to one pass; add a large-overdue fixture and assert bounded memory/query batches while retaining complete coverage.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-017` evidence block
- Exact file and line: `backend/src/worker/epss-refresh.ts:10,28-61,101-109`; cache behavior is in `backend/src/modules/intel/epss.ts:53-69,112-133`.
- Affected user or operational flow: Operators configure `EPSS_REFRESH`, `EPSS_REFRESH_INTERVAL_MS`, or `EPSS_REFRESH_BATCH`, or a selected CVE's database update repeatedly fails. The worker can run when explicitly disabled, take zero/unbounded work, or keep selecting the same failed rows forever.
- Reproduction or static proof: The scheduling condition at line 105 is true whenever `EPSS_REFRESH_INTERVAL_MS` is set, even if `EPSS_REFRESH='off'`. `BATCH` is passed directly to Prisma with no finite/range clamp. A thrown `prisma.vulnerability.update()` increments `failed` but does not stamp `epssUpdatedAt`; the next run selects the same oldest rows. The dependency reads and rewrites the whole JSON cache for each CVE, multiplying I/O across the selected batch.
- Blast radius: Stale EPSS/risk values, unintended external calls after an off switch, database/API pressure, and later CVEs starved behind permanently failing rows.
- Root cause: Configuration parsing, per-item failure scheduling, and cache access are not bounded or made durable.
- Recommended fix: Make `off` take precedence, clamp/reject invalid batch sizes, persist a per-CVE next-attempt/backoff or failure cursor, and use a batch/cache strategy that does not rewrite the full file per item.
- Regression test strategy: Set both `EPSS_REFRESH=off` and an interval and assert no timer; test 0/negative/oversized batch values; inject a persistent update failure and assert the row receives backoff and a later valid CVE is processed.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-018` evidence block
- Exact file and line: `backend/src/worker/msrc-refresh.ts:22-57,71-100,114-128`; `backend/prisma/schema.sqlite.prisma:285-295` and PostgreSQL counterpart define indexes but no unique `(vulnerabilityId,source,pkg,fixedVersion)` key.
- Affected user or operational flow: Two backend processes run the 10-minute MSRC tick against the same pending CVE. Both perform the external lookup and both pass `findFirst` before either insert commits.
- Reproduction or static proof: `running` at `backend/src/worker/msrc-refresh.ts:121-123` is process-local. The mapping and negative-cache paths use check-then-create at lines 73-76 and 89-92. No database lease, serializable transaction, or unique constraint resolves the race; duplicate Patch rows are legal.
- Blast radius: Duplicate mapping rows, repeated MSRC/NVD pressure, misleading counters/audits, and growing catalog reads. A single-process deployment avoids the duplicate-write branch but still lacks recovery ownership.
- Root cause: In-memory exclusion is used as a multi-process singleton and duplicate detector.
- Recommended fix: Add a durable mapping uniqueness constraint plus `upsert`, or claim a pending CVE with a database lease before external work. Emit per-CVE failure/backoff state and make duplicate writes benign/idempotent.
- Regression test strategy: Run two refresh calls with a barrier between lookup and insert and assert one mapping row/one external call. Add a multi-process test using the same test database and a negative-cache race case.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-019` evidence block
- Exact file and line: `backend/src/worker/msrc-refresh.ts:53-60,71-103`.
- Affected user or operational flow: A Windows `*` Patch points to a vulnerability whose `cveId` is malformed or outside the strict MSRC format. The row is selected in `pending`, reaches `continue` before `checked`, and remains pending on every run.
- Reproduction or static proof: `pending.slice(0, limit)` is taken before validation. At lines 58-60, a missing/invalid CVE simply continues; no `msrc-none`, quarantine, or failure timestamp is written. If invalid IDs sort first, each run consumes the entire limit and valid IDs behind them are never queried.
- Blast radius: Windows KB closure can be delayed indefinitely for valid CVEs behind malformed catalog data, with no per-row operator explanation.
- Root cause: Poison filtering is not converted into a durable terminal/quarantined state, and selection is not cursor-based past invalid records.
- Recommended fix: Validate/quarantine invalid records before slicing, persist a terminal `invalid-source` marker or error, and expose it in worker status/audit. Continue with valid rows in the same run where safe.
- Regression test strategy: Seed one invalid and one valid `*` Patch with `limit:1`, run refresh, and assert the valid CVE is queried and the invalid row has an observable terminal reason rather than recurring silently.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-020` evidence block
- Exact file and line: `backend/src/worker/lifecycle-feed.ts:249-265,306-329`.
- Affected user or operational flow: One product fetch or several cycle writes fail while another product succeeds. The feed status is set to `ok` because `added + updated > 0`; the detail string does not include the failed count, and per-cycle write errors are only logged.
- Reproduction or static proof: Product fetch failure increments `out.failed` at lines 262-265, but the success branch at lines 318-329 checks only `synced > 0`. Its detail is `${added} added, ${updated} updated, ${pinned} vendor-pinned, ${disagreements} disagreements`, with no `failed`. A cycle write catch at lines 306-308 logs and continues without incrementing `failed`.
- Blast radius: UI freshness/alerting can show a healthy timestamp while one or more product families remain stale, causing operators to trust incorrect EOL data.
- Root cause: Aggregate success is treated as whole-feed health; error accounting is not durable or complete.
- Recommended fix: Persist per-product success/failure and a `degraded/error` aggregate when any required product fails; include failed count and last error in status/detail, and use a transaction or compare-and-set for the three status keys.
- Regression test strategy: Mock one product failure and one success, then assert status is not plain `ok`, detail includes the failed product/count, and old rows remain. Add a cycle-write failure case.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-021` evidence block
- Exact file and line: `backend/src/worker/lifecycle-feed.ts:249-316,367-375`; indirect import is `backend/src/modules/lifecycle/routes.ts:17`.
- Affected user or operational flow: Multiple backend replicas can run the weekly lifecycle-feed timer against the same products concurrently. A slow timer pass can overlap the next replica's pass.
- Reproduction or static proof: The timer directly calls `refreshLifecycleFeed()` at `backend/src/worker/lifecycle-feed.ts:370-375`. The exported function has no `running` flag, lease, or database claim before fetching/writing. Product/cycle `upsert` makes ordinary writes idempotent, but the external requests, settings writes, and audit events are repeated and can interleave across replicas.
- Blast radius: Duplicate endoflife.date traffic, conflicting freshness/status timestamps, repeated audit events, and increased pressure on a public external service. Upserts reduce corruption risk but do not provide ownership or accurate run counts.
- Root cause: Import-side-effect scheduling is treated as singleton ownership without a distributed lease.
- Recommended fix: Use a database/advisory lease for the timer-owned feed and persist a run ID with started/completed status. Allow read-only consumers to see the last successful run while a new run is active.
- Regression test strategy: Invoke two timer-equivalent refreshes concurrently with a barrier and assert one lease owner/one external fetch sequence; add a slow-feed timer overlap test.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-022` evidence block
- Exact file and line: `backend/src/worker/command-bus.ts:39-50,59-77`; NATS behavior is `backend/src/lib/nats.ts:71-84,92-99,109-139`.
- Affected user or operational flow: `NATS_URL` and the optional `nats` package are configured. The import-time `ensureCommandBus()` is still connecting asynchronously when dispatch runs, or a broker connection later drops. `publishCommand()` returns `delivered:true` as soon as `nc.publish()` is called and skips the local push; the subscription has no readiness promise or reconnect/resubscribe loop.
- Reproduction or static proof: `backend/src/main.ts:48` imports the bus and the module calls `void ensureCommandBus()` at `backend/src/worker/command-bus.ts:76-77`. `natsPublish()` returns true after `publish()` without a broker flush/ack. If no subscriber is connected, the message is accepted with no local waiter wake. `natsSubscribeCommands()` exits on subscription failure and is never retried by the command bus.
- Blast radius: Cross-instance immediate delivery is delayed or missed until the agent's next DB-backed heartbeat collection. The API/worker can report a command as delivered when it was only queued to a non-durable broker. Default deployments with NATS unset are unaffected; the AGENTS contract currently says NATS is unwired.
- Root cause: Transport readiness, delivery acknowledgement, and subscription recovery are not represented; optional NATS is treated as a successful fire-and-forget path.
- Recommended fix: Keep the local push as a safety path, await a readiness/connected state before treating NATS as authoritative, use durable/acknowledged subjects where required, and reconnect/resubscribe with backoff. Expose transport readiness in health/metrics.
- Regression test strategy: Mock a NATS client whose `publish()` returns before a subscriber exists, call `publishCommand()` during bootstrap, and assert the local waiter still receives the command; terminate the subscription and assert automatic resubscription/recovery.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-023` evidence block
- Exact file and line: `backend/src/worker/trivy-release.ts:127-140,166-186,257-274,280-291`.
- Affected user or operational flow: On a tick, `checkTrivyRelease()` may call `syncTrivyMirror()` while `syncTrivyDbIfStale()` is already executing the staged Trivy binary and writing `trivy-db.tar.gz`. A second backend replica can run the same pair concurrently.
- Reproduction or static proof: `tick()` launches both promises without awaiting or a running guard at lines 284-287. Engine sync writes the executable, DB archive, and metadata at lines 215-274; DB sync executes that executable and writes the same archive at lines 166-181. There is no mutex, lease, atomic directory publish, or process lock.
- Blast radius: Agents can receive a partially replaced scanner or stale/partial DB archive; a failed engine/DB operation can be masked by the other path, causing incorrect vulnerability scanning and provisioning failures.
- Root cause: Two independent asynchronous operations share mutable files and an executable with no ownership protocol.
- Recommended fix: Serialize the whole watcher tick under a cross-process lock, stage every asset in a versioned temp directory, verify it, and atomically publish a complete mirror. Abort/clean temp files on shutdown and retry the next tick.
- Regression test strategy: Mock slow engine and DB child operations, start two ticks/replicas, and assert no concurrent writes and only the last complete version is published. Inject a mid-sync failure and assert the prior complete mirror remains usable.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-024` evidence block
- Exact file and line: `backend/src/worker/trivy-release.ts:173-186,257-270`.
- Affected user or operational flow: The staged `trivy` download or the `tar` command exits nonzero/times out, but an old `trivy.db` file already exists in the local cache. The callback resolves as if successful, the old DB is archived, `trivy.db_synced` is audited, and `{ok:true}` is returned.
- Reproduction or static proof: Both `execFile` callbacks discard their `err` argument and call `resolve()` at lines 174 and 180. The code then only checks `fs.existsSync(dbSrc/trivy.db)` and returns success at lines 176-186. The engine-sync path repeats the same ignored-error pattern at lines 260-269.
- Blast radius: Freshness telemetry and `trivy_auto_update_db` behavior become false; agents can receive an old DB while operators believe it was refreshed. A tar failure can also leave a partial archive at the published path.
- Root cause: Child-process completion is treated as success without checking exit status, output, freshness, or archive validity.
- Recommended fix: Reject nonzero/timeout results, write archives to temp files, verify size/hash and mtime, atomically rename, and emit `trivy.db_sync_failed` with backoff.
- Regression test strategy: Mock `execFile` to invoke its callback with an error while an old cache exists and assert `{ok:false}`, no success audit, and no replacement archive. Repeat for tar failure and timeout.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-025` evidence block
- Exact file and line: `backend/src/worker/trivy-release.ts:200-231,257-274`; the staged `trivy-windows-amd64.exe` is subsequently executed at `backend/src/worker/trivy-release.ts:258-262`.
- Affected user or operational flow: A release asset response is tampered with, redirected unexpectedly, or replaced upstream. The watcher writes the bytes as the server's scanner mirror and later executes the downloaded Windows binary to refresh the DB.
- Reproduction or static proof: `syncTrivyMirror()` follows the default `fetch` redirect behavior, checks only `res.ok`, streams the response, extracts it, and writes `trivy-meta.json`; there is no release checksum/signature verification in this in-process path. The separate `scripts/sync-trivy.ps1` is not called by the worker.
- Blast radius: A compromised upstream/release response can cause arbitrary code execution as the backend service account and distribute a malicious scanner to agents. This is a supply-chain boundary, not merely a stale-data issue.
- Root cause: The worker's comment says “verify, stage,” but the implementation verifies transport status only and has no trusted digest source.
- Recommended fix: Fetch a signed/checksum manifest from a pinned trusted source, verify every archive/binary before extraction, restrict redirects/hosts, and atomically publish only verified assets. Treat verification failure as a hard worker error.
- Regression test strategy: Mock a release asset with a valid HTTP response but altered bytes and assert no extraction, no metadata update, and no execution. Add redirect-to-untrusted-host and valid-checksum success cases.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `WK-026` evidence block
- Exact file and line: `backend/src/main.ts:634-652`; representative timer registrations are `backend/src/worker/task-timeouts.ts:229-232`, `backend/src/worker/auto-dispatch.ts:346-367`, `backend/src/worker/scan-scheduler.ts:239-243`, `backend/src/worker/scan-watchdog.ts:101-104`, `backend/src/worker/epss-refresh.ts:105-109`, `backend/src/worker/posture-sweep.ts:115-118`, `backend/src/worker/offline-bundle-gc.ts:186-189`, `backend/src/worker/lifecycle-feed.ts:367-375`, and `backend/src/worker/ingest-queue.ts:383-405`.
- Affected user or operational flow: SIGTERM/SIGINT closes the HTTP server and disconnects Prisma, but no worker is signaled to stop claiming work, no active job is drained, and no timer handle is cleared. A long worker operation can race `$disconnect()` or be killed by the 10-second force-exit timer.
- Reproduction or static proof: `shutdown()` calls only `server.close()` and then `prisma.$disconnect()` at `backend/src/main.ts:642-646`. There is no worker registry or `stop...()` call. The ingest worker has a separate `stopIngestWorker()` but main never invokes it; that function also resets `ingestActive` without awaiting active promises.
- Blast radius: Jobs may remain processing until restart, Trivy temp/archive writes can be interrupted, audit/dispatch side effects can be cut off, and a rolling restart can overlap old/new replicas without a lease handoff.
- Root cause: Worker lifecycle is decentralized module side effects rather than an application-owned dependency with coordinated shutdown.
- Recommended fix: Register worker handles and expose `stop/drain` functions; stop new claims, await bounded in-flight work, release/requeue leases, clear timers/subscriptions, then disconnect Prisma. Make shutdown idempotent and bounded separately from HTTP close.
- Regression test strategy: Start each worker with a controllable in-flight operation, invoke the shutdown coordinator, assert no new claims, active work drains or is requeued, timers are cleared, and Prisma disconnect occurs last. Add a force-timeout test that verifies restart replay recovers every claimed job.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `WK-027` evidence block
- Exact file and line: `backend/src/worker/ingest-queue.ts:325-350,353-374,383-405`.
- Affected user or operational flow: Two backend processes share a persistent ingest directory (or otherwise receive work for the same device) and both list the same pending job. Each local `Set` accepts its own claim, so `processInventoryJob()` runs concurrently for one device.
- Reproduction or static proof: The source explicitly labels the claim “in-process only” at lines 337-341. `tryClaimIngestDevice()` checks only a module-local `Set`; `ingestTick()` re-reads the file but performs no atomic rename/lock/owner compare. There is no database lease or file lock around the read/claim/write transition.
- Blast radius: Concurrent software upserts, scan completion, absence resolution, auto-remediation creation, and audit events can interleave. Finding uniqueness mitigates duplicate findings but does not protect software rows, side effects, or task creation.
- Root cause: The implementation assumes a single backend process even though the repository documents HA/N-replica operation and the campaign scope includes singleton ownership.
- Recommended fix: Use an atomic filesystem claim/lease suitable for the deployment, or move job ownership to a database queue with compare-and-set; retain the in-process Set only as a fast local optimization. Document/enforce the supported topology if single-process is intentional.
- Regression test strategy: Run two isolated worker module instances against one temporary queue directory and a shared test database, pause one after reading `pending`, and assert only one processes the device/job. Repeat with a crash/lease-expiry case.
- Lane source links: [2026-09-24-workers.md](2026-09-24-workers.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `AG-001` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:892-930,2059-2069`; `backend/src/modules/inventory/routes.ts:2073-2092`; `agent/supervisor/main.go:1497-1513,4665-4688,2695-2723`; `agent/supervisor/packages.go:113-142`.
- Affected user or operational flow: An operator schedules a signed remediation; the server adds mirrored MSU/MSI URL and digest fields, the heartbeat transports the command, and the agent executes the parameters as a privileged action.
- Reproduction or static proof: The create route computes and signs `payloadHash` at `backend/src/modules/remediation/routes.ts:892-893`, then mutates `params` with `msuUrl`/`msuSha256` or `msiUrl`/`msiSha256` at `:900-930`. The agent calls `verifyCommand(cmd.PayloadHash, cmd.Signature, ...)` at `agent/supervisor/main.go:1497-1513` and trusts `cmd.Params` at `:4665-4688`; it never hashes the received action, device, task ID, dry-run flag, nonce, or canonical parameter bytes. Scan, posture, and self-update generators have the same small-hash boundary at `backend/src/modules/inventory/routes.ts:2073-2092`.
- Blast radius: A response intermediary that can alter a command while retaining the old signature can change action parameters, substitute artifact URLs/digests, redirect a privileged install, or make a command apply to a different effective target. The statically missing boundary includes SYSTEM/root code execution through artifact installation and incorrect remediation state; no live attacker is claimed.
- Root cause: The protocol signs a mutable field rather than one versioned canonical command envelope, and server-side enrichment occurs after signing.
- Recommended fix: Define a versioned canonical envelope containing task ID, device ID, tenant, action, normalized params, dry-run, nonce, issued/expiry timestamps, and artifact references; sign exact bytes after enrichment; have the agent recompute and compare before allow-list/execute; bind results to the same nonce.
- Regression test strategy: Go should sign an envelope and reject independent mutation of action, device, task ID, dry-run, URL, and digest. The server should prove post-sign parameter enrichment cannot reach execution and that MSU/MSI bytes are accepted only when the signed envelope and hash both match; run the Go suite plus focused server route tests.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-002` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:58-69,932-956,2030-2035,2065-2069`; `agent/supervisor/main.go:2442-2556`.
- Affected user or operational flow: An operator creates a dry-run remediation and expects package, service, registry, firewall, script, reboot, snapshot, or self-update work not to occur.
- Reproduction or static proof: The schema and task row store `dryRun` at `backend/src/modules/remediation/routes.ts:58-69,932-956`. The AWX branch copies it into `extraVars` at `:2030-2035`, but the agent publish payload contains only `id`, `action`, `params`, `payloadHash`, and `signature` at `:2065-2069`. `execute()` has no `dryRun` branch and unconditionally dispatches platform handlers at `agent/supervisor/main.go:2442-2521`.
- Blast radius: A dry-run can perform the same side effect as a live task across every executable action family, silently violating operator intent.
- Root cause: Dry-run is a persistence/UI concern rather than a signed command-protocol invariant, and the alternate AWX adapter is the only consumer that receives it.
- Recommended fix: Include a signed `dryRun` field in the canonical envelope, branch before any provisioning or mutation, return a distinct simulated result, and make every adapter derive behavior from the signed field.
- Regression test strategy: Go should use a fake executor seam for one dry-run per mutating family and assert no external command, download, service call, or file mutation occurs. The server should prove a malicious parameter named `dryRun:false` cannot override the signed envelope and that retry/rollback preserve the simulated result.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-003` evidence block
- Exact file and line: `backend/src/main.ts:361-433`; `backend/src/modules/remediation/routes.ts:2078-2088,2115-2179,2361-2377`; `agent/supervisor/main.go:2523-2539`.
- Affected user or operational flow: A party holding a valid device identity, fingerprint/JWT fallback, or compromised device key posts a result for a live task and the server treats claimed exit/output as authenticated evidence.
- Reproduction or static proof: The route validates only that `attestationSig` is empty or Ed25519-looking at `backend/src/modules/remediation/routes.ts:2082-2088`; it does not verify an agent signature because the device certificate is RSA. With no signature and `exitCode===0`, the server signs the server-recomputed pre-hash and caller-supplied post-hash pair at `:2160-2174` and labels it `attestation:'server'`. A forged successful `uninstall_agent` result reaches device deletion at `:2361-2377`.
- Blast radius: A compromised or impersonated device credential can mark arbitrary live tasks successful, poison evidence and breaker/finding state, and trigger destructive device deletion. Even without malicious input, server-signed fallback evidence is presented as stronger than the actual receipt.
- Root cause: Device authentication and result attestation are conflated; the server acts as a notary for unverified result bytes rather than requiring a device-held signing key or command-bound proof.
- Recommended fix: Require a device-held result-signing key or cryptographically bound certificate proof bound to a server-issued command nonce, task, device, and action; verify it before terminal transition; never sign caller-supplied success as device-attested; retain an `unverified` state.
- Regression test strategy: Go should produce valid, wrong-key, wrong-task, replayed, and unsigned result proofs. The server should reject a syntactically valid unsigned/forged success from a valid test identity, refuse uninstall deletion, and accept only a valid signed result.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-004` evidence block
- Exact file and line: `backend/src/modules/auth/routes.ts:41-75,320-338,353-429,438-450`.
- Affected user or operational flow: An operator mints a 15-minute enrollment token, shares it with an installer, and an interceptor or copied installer reuses it during the validity window.
- Reproduction or static proof: The HS256 token contains only `scope:'enroll'` and `tenantId`; it has no `jti`, nonce, device binding, or consumed-record check at `backend/src/modules/auth/routes.ts:320-338`. `enrollDevice()` verifies the JWT and unconditionally generates a new device ID, issues a certificate, and creates a device/agent row on every successful call at `:353-429`. The IP rate limiter at `:41-75` bounds volume per IP but is not one-time consumption.
- Blast radius: Anyone obtaining the installer token can enroll additional rogue devices in the tenant during the 15-minute window, consume rate-limit capacity, create misleading fleet/audit records, and obtain valid certificates.
- Root cause: The code calls the token one-time in comments but implements a short-lived bearer token with no durable replay state.
- Recommended fix: Persist a hashed `jti`/nonce with tenant, expiry, and consumed state; atomically consume it on first successful enrollment; allow only a bounded idempotent retry tied to the same transaction; alert on replay.
- Regression test strategy: The server should submit one token sequentially and concurrently and assert one device/certificate issuance, with wrong-tenant, expired, malformed-CSR, and controlled-retry cases. The Go enrollment/identity path should prove a second certificate cannot be accepted under the consumed transaction identity.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-005` evidence block
- Exact file and line: `backend/src/lib/pki.ts:43-74,130-150`; `agent/supervisor/main.go:4403-4418,4652-4658,4781-4823`.
- Affected user or operational flow: The backend restarts after a partial write, disk cleanup, restore, or corruption and attempts to sign commands or verify agent certificates.
- Reproduction or static proof: `getOrCreateCa()` treats the CA as absent if either file is missing and generates a replacement at `backend/src/lib/pki.ts:43-52`. `getOrCreateSigningKey()` treats malformed JSON as a reason to generate a new Ed25519 key at `:133-150`; there is no key ID, overlap rotation, or fail-closed boot. The agent adopts an advertised server key only when its configured key is empty at `agent/supervisor/main.go:4403-4409,4652-4658`, so an old-key fleet rejects new commands after regeneration.
- Blast radius: One damaged key file can make all signed remediation delivery fail until re-enrollment or invalidate the CA relationship for all device certificates; silent regeneration also destroys diagnostic evidence.
- Root cause: Trust files are treated as disposable caches rather than durable key-lifecycle state; corruption is converted into trust rotation without a coordinated protocol.
- Recommended fix: Fail startup closed on missing/malformed key material, use atomic fsync/rename and encrypted backups, introduce versioned key IDs and overlap rotation, and require a signed server-key transition.
- Regression test strategy: The server should reject missing/corrupt CA and signing files rather than regenerate them and prove old/new key overlap behavior. The Go agent should reject an unauthorized key transition, accept a signed authorized transition, and continue using the old key until the new one is durably stored.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-007` evidence block
- Exact file and line: `agent/supervisor/main.go:302-306,372-445,4646-4658`; `agent/supervisor/failover.go:41-50,152-193,298-325`; `backend/src/lib/net.ts:41-66`; `backend/src/modules/inventory/routes.ts:22-29,2229`; `backend/src/modules/agent/routes.ts:289-307,426-432`.
- Affected user or operational flow: An agent rotates to a backup server, follows a redirect, receives an advertised server list, or is installed with a TLS server whose LAN failover list is generated from physical interfaces.
- Reproduction or static proof: `fingerprintRoundTripper` sets `X-VMR-Cert-Fingerprint` on every request at `agent/supervisor/main.go:302-306`. `tryDoTimeout()` constructs ordinary clients with no `CheckRedirect` at `agent/supervisor/failover.go:298-325`; Go's default redirect behavior permits a cross-origin request, and the round tripper reapplies the fingerprint. `merge()` admits any syntactically valid HTTP(S) URL at `agent/supervisor/failover.go:152-193`, and the heartbeat persists the server-advertised list at `agent/supervisor/main.go:4646-4658`. `getLanUrls()` emits `http://ip:port` at `backend/src/lib/net.ts:45-66`, and the heartbeat returns those URLs at `backend/src/modules/inventory/routes.ts:22-29,2229` even for HTTPS.
- Blast radius: A redirect target can receive the device fingerprint and, for body-preserving redirects, inventory/result bodies. A TLS deployment can rotate to an HTTP LAN address and expose the same data in clear text. A compromised primary can persist arbitrary backup URLs in `config.json`.
- Root cause: Origin authorization is delegated to URL syntax, redirect policy, and an untrusted server response rather than a pinned origin set; transport confidentiality is not tied to the advertised failover scheme.
- Recommended fix: Disable redirects by default or allow only exact same-origin redirects; strip identity headers and never reuse a body across origins; accept only operator-configured certificate-pinned HTTPS origins; never advertise HTTP in a TLS pool; authorize server-list updates.
- Regression test strategy: Go should use a loopback redirect and fake second origin and assert no fingerprint/body leaves the configured origin, including 301/302/307/308 and TLS-to-HTTP cases. The server should assert a TLS deployment never advertises HTTP and that a malicious server list is not persisted.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-009` evidence block
- Exact file and line: `agent/supervisor/main.go:5574-5617,5622-5655,5711-5748,5871-5958,796-815`; `agent/supervisor/packages.go:120-142`.
- Affected user or operational flow: A host without a server mirror falls back to public Trivy/osquery/GitHub artifacts, then runs the downloaded scanner or installs a downloaded package as root/SYSTEM.
- Reproduction or static proof: Linux fallback derives a release URL from the GitHub API and runs `wget`/`tar` without a checksum or signature at `agent/supervisor/main.go:5622-5655`. Windows fallback uses a plain download client and unzip at `agent/supervisor/main.go:5711-5748,5871-5958`; the client follows redirects and the extracted executable is used by inventory. Trivy can bootstrap a public DB at `agent/supervisor/main.go:796-815`. Task-carried MSI URLs use a plain client with integrity dependent on mutable params at `agent/supervisor/packages.go:120-142`.
- Blast radius: A compromised release response, redirect target, DNS/path interception, or malicious upstream artifact can execute with root/SYSTEM privilege and influence inventory/remediation decisions. The finding is conditional on public fallback being reachable; the server-mirror path is separately hash-pinned.
- Root cause: Public fallback is treated as a trusted executable source without independent digest/signature verification, origin restriction, or a bounded response contract.
- Recommended fix: Disable public executable fallback in production or require a signed pinned checksum manifest and explicit allow-list; verify before extraction/execution, restrict redirects, cap bytes, and verify final architecture.
- Regression test strategy: Go should serve altered bytes, a second-origin redirect, an oversized body, and a wrong architecture and assert no execution or persistent tool state. The server should prove a public fallback is either disabled in production or bound to the signed manifest and allow-list.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-010` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:58-76`; `agent/supervisor/main.go:2619-2685,2814-2819,3906-3964,4165-4180,4360-4379`.
- Affected user or operational flow: A write-role caller who can already schedule the existing `script_run_sandboxed` PowerShell capability submits a WUA action with a malformed KB filter, and the Windows service constructs a different WUA script from that value.
- Reproduction or static proof: The create schema validates `kb` only when `action === 'patch_install'` at `backend/src/modules/remediation/routes.ts:74-76`; no equivalent check exists for WUA. The same write-role task surface already reaches PowerShell execution through `script_run_sandboxed` at `agent/supervisor/main.go:2619-2685,4165-4180,4360-4379`. For WUA, `execWindows()` takes `params["kb"]`, uses `cleanKbId()` without enforcing digits, and inserts it into `$kbFilter = "%s"` at `agent/supervisor/main.go:3917-3964`. A quote and PowerShell statement separator changes the generated program before `runCmd()` executes it.
- Blast radius: A malformed or malicious WUA task can alter the WUA PowerShell program and produce incorrect command execution/reporting, but this is input-validation/injection inside an already-authorized write-role PowerShell capability rather than a distinct new privilege boundary over `script_run_sandboxed`.
- Root cause: The action-specific interpolation contract was hardened for patch installation but not repeated for WUA's separately constructed script, even though the caller already has an authorized script-execution capability.
- Recommended fix: Apply a strict numeric KB grammar to every WUA path and pass a validated value through an argv/environment boundary into a fixed script; never interpolate untrusted text into a double-quoted PowerShell string.
- Regression test strategy: Go should table-test quotes, `$()`, semicolons, pipes, backticks, empty values, and valid numeric forms and assert malicious forms never reach `exec.Command`; compare the result with the existing `script_run_sandboxed` authorization boundary. The server should reject non-numeric WUA KB values before task creation and preserve a valid numeric fixture.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-011` evidence block
- Exact file and line: `agent/supervisor/main.go:2619-2685,4165-4180,4350-4379`; `agent/supervisor/agentlog.go:60-90`.
- Affected user or operational flow: The privileged agent runs `config_hardening` or `script_run_sandboxed` on a host with unprivileged local users or a shared temporary directory.
- Reproduction or static proof: Linux writes `/tmp/vmr-script-<UnixNano>.sh` with mode `0644` at `agent/supervisor/main.go:4369-4379`; the name is predictable and `os.WriteFile` follows an existing path. Windows writes `os.TempDir()/vmr-script-<UnixNano>.ps1` at `agent/supervisor/main.go:4175-4180`; Windows mode bits do not establish a private ACL. `runScriptLowPriv()` falls back to the current user when no low-privilege backend exists at `agent/supervisor/main.go:2670-2685`, despite the action name implying sandboxing.
- Blast radius: A local attacker who predicts or wins the filename race may cause a privileged write/execution or read a root/SYSTEM script. Exact symlink/ACL behavior is platform-dependent, but the path and permission design is direct.
- Root cause: Temporary files use predictable shared-directory paths rather than a private no-follow directory, and the low-privilege contract has a privileged fallback.
- Recommended fix: Create a 0700 agent-owned per-run directory, use random `CreateTemp` names and no-follow/exclusive semantics, fsync/rename atomically, clean up on every exit, and require an explicit low-privilege runner or mark the action unavailable.
- Regression test strategy: Go should pre-create a predicted file/symlink on disposable Linux and Windows hosts and assert refusal/private creation, concurrent replacement, cleanup, and no-runuser fallback behavior. The server should reject a script task that lacks a supported runner capability instead of dispatching an unsafe fallback.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-012` evidence block
- Exact file and line: `agent/supervisor/main.go:5303-5320,5410-5432,5435-5487,5828-5868`; `agent/supervisor/managers.go:436-463`; `agent/supervisor/posture.go:157-191`.
- Affected user or operational flow: A server-mirrored Trivy DB, posture tarball, manager package, or public Trivy ZIP expands on a host with limited disk/CPU.
- Reproduction or static proof: Download helpers cap compressed bytes, but `extractTarGz()` has no expanded-byte, file-count, nesting, or per-file budget and writes directly into the live Trivy cache at `agent/supervisor/main.go:5435-5487`. `unzipFile()` copies every ZIP entry without an expanded cap at `agent/supervisor/main.go:5828-5868`; manager nupkg extraction does the same at `agent/supervisor/managers.go:436-463`. Posture extraction replaces a live tool tree after temporary extraction at `agent/supervisor/posture.go:157-191`, with no expansion budget.
- Blast radius: A validly hashed but malicious or accidentally enormous archive can exhaust disk/CPU or leave a partially replaced scanner/manager cache. Trivy DB corruption can make later scans fail or misreport coverage.
- Root cause: Transport-size limits are treated as extraction-size limits, and archive publication is not a bounded staging transaction.
- Recommended fix: Enforce compressed and expanded byte/file/depth limits while streaming, reject suspicious headers, extract into a private staging directory, validate required files/modes, and atomically publish only after complete success.
- Regression test strategy: Go should generate high-expansion, many-entry, traversal-shaped, and mid-extraction-failure fixtures and assert bounded work, cleanup, and no live-cache replacement. The server should prove manifest/archive size and digest limits are enforced before the agent receives a mirror or bundle.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-013` evidence block
- Exact file and line: `agent/supervisor/main.go:486-577,2523-2539`; `backend/src/main.ts:102-119`.
- Affected user or operational flow: A package manager, WUA, script, PowerShell, or auditor emits large stdout/stderr during a remediation or scan.
- Reproduction or static proof: `runCmdFull()` attaches both streams to one `bytes.Buffer` and waits without a byte cap at `agent/supervisor/main.go:529-541`. On timeout it kills the direct process and returns only `timeout after ...` at `agent/supervisor/main.go:570-577`, discarding `out.Bytes()`. Later result truncation at `agent/supervisor/main.go:2523-2525` cannot protect the earlier in-process buffer. Backend 1/25-MB parsers are unrelated to the agent buffer at `backend/src/main.ts:102-119`.
- Blast radius: A chatty or malicious child can exhaust agent memory; legitimate long operations lose useful output at timeout, producing generic diagnosis. The defect affects every `runCmd*` action, including privileged scripts and scans.
- Root cause: Resource limiting and evidence retention are applied only at the final JSON boundary, not at command capture.
- Recommended fix: Stream to a bounded head/tail ring buffer, enforce per-action byte/time budgets, preserve redacted partial evidence on timeout, and quarantine raw output only under strict access/retention controls.
- Regression test strategy: Go should run helpers that emit beyond the cap and continuously until killed, asserting bounded memory/output, a timeout, and redacted head/tail evidence. The server should accept only bounded structured output and reject or truncate oversized result/evidence fields with a stable diagnosis.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-014` evidence block
- Exact file and line: `backend/src/modules/remediation/timeouts.ts:8-40`; `backend/src/worker/task-timeouts.ts:70-110,127-170`; `agent/supervisor/main.go:570-577,2234-2282,3843-3905,4208-4306,5586-5615`.
- Affected user or operational flow: A legitimate slow package/patch/rollback or tool installer exceeds the server budget, or a timed-out manager leaves child processes and locks behind.
- Reproduction or static proof: Server budgets include `pkg_update:15m`, `software_remove:10m`, `patch_install:45m`, and `rollback:20m` at `backend/src/modules/remediation/timeouts.ts:10-31`; agent package/remove calls can run 30 minutes and Windows patch fallback can run WUSA, DISM, extraction, and DISM serially at `agent/supervisor/main.go:3843-3905,4208-4306`, while Linux rollback can try several managers at `agent/supervisor/main.go:2234-2282`. The timeout worker creates a retry on silence at `backend/src/worker/task-timeouts.ts:127-170`. `runCmdFull()` calls `Process.Kill()` only for the direct child at `agent/supervisor/main.go:570-577`; the tool installer has the same pattern at `agent/supervisor/main.go:5586-5615`.
- Blast radius: A still-working original install can be failed and retried concurrently, causing package locks and conflicting host state. Descendants can continue after the server and agent believe the task is terminal.
- Root cause: Timeouts are duplicated constants rather than one end-to-end budget, and cancellation is not process-tree/lease aware.
- Recommended fix: Define one per-action budget from download plus execution plus result transport, propagate cancellation/lease state, terminate the complete process tree/job object, and prevent retry until old execution is stopped or a durable lease expires.
- Regression test strategy: Go should spawn slow grandchildren for every action budget and assert the tree is gone, partial output is retained, and no retry overlaps. The server should compare the shared budget manifest with agent constants, cancel the execution lease before retry creation, and classify timeout/old-process outcomes deterministically.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-015` evidence block
- Exact file and line: `shared/types.ts:19-29`; `agent/supervisor/main.go:77-88,4661-4688`; `backend/src/modules/remediation/routes.ts:58-68`; `backend/src/modules/inventory/routes.ts:2073-2100`; `backend/src/modules/posture/routes.ts:170-188,670-725`; `frontend/components/format.ts:16-38`.
- Affected user or operational flow: A caller uses a shared action name, or an invalid/unsupported task remains at the front of a command batch while later work waits.
- Reproduction or static proof: Shared types omit `offline_pkg_install` and contain the split self-update aliases and `posture_audit`; the Go allow-list contains `posture_audit`/`offline_pkg_install` but not the aliases or `reboot`; the backend accepts `reboot`/`offline_pkg_install` but not the aliases or posture. An accepted `reboot` is delivered and dropped at `agent/supervisor/main.go:4661-4663`. `collectCommands()` always takes the first five dispatched remediation tasks at `backend/src/modules/inventory/routes.ts:2073-2075` without a rotating cursor.
- Blast radius: Tasks can remain `dispatched` until timeout despite an unsupported action; later tasks can be delayed indefinitely; type-level promises can have no executable route; the UI falls back to title-casing unknown actions.
- Root cause: Action names are duplicated in TypeScript, Go, schema, posture, and UI rather than generated from one protocol definition; command collection has no fair claim/ack cursor.
- Recommended fix: Define one versioned action registry with canonical names/aliases and generate/validate every layer; reject unsupported names before task creation; use a durable ordered claim with delivery acknowledgement and fair cursor; return an explicit unsupported-action result.
- Regression test strategy: Go should generate a matrix covering every shared, backend, agent, posture, and UI name and assert explicit accept/normalize/reject behavior. The server should reject unsupported names before persistence and prove more than five poison rows cannot starve later valid tasks.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-016` evidence block
- Exact file and line: `agent/supervisor/main.go:2726-2733,2774-2789,3862-3877,3955-3964`; `backend/src/modules/remediation/routes.ts:2180-2183,2238`; `frontend/app/devices/[id]/page.tsx:639-650`.
- Affected user or operational flow: A Windows patch or WUA installation succeeds but requires reboot; the task result and device UI should tell the operator that the change is not active until reboot.
- Reproduction or static proof: `wusaExitCode()` maps 3010 to code 0 and adds prose at `agent/supervisor/main.go:2726-2733`; `kbPostcheck()` returns the normalized code at `agent/supervisor/main.go:2774-2789`. WUA prints `wua_reboot_required` but its PowerShell exit remains 0 at `agent/supervisor/main.go:3955-3964`. The server sets `rebootRequired` only when `exitCode === 3010` at `backend/src/modules/remediation/routes.ts:2180-2183,2238`.
- Blast radius: Operators can see success and no pending-reboot signal, defer reboots indefinitely, and misjudge whether a vulnerability is actually remediated. Host collector state may later differ from the task result.
- Root cause: Reboot-required semantics are encoded as process exit/prose rather than a structured result field, and the agent normalizes away the machine-readable code.
- Recommended fix: Preserve `rebootRequired` as a signed structured result field, keep raw installer code separately, parse/validate WUA output, and have server/UI use the field rather than infer it.
- Regression test strategy: Go should emit synthetic WUSA 3010 and WUA reboot-required results and retain the field through the result path. The server should record `rebootRequired:true` for both while preserving raw code, and the device/remediation UI should render pending reboot consistently.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-017` evidence block
- Exact file and line: `backend/src/modules/remediation/validation.ts:31-40,43-63,67-103,106-175`; `backend/src/modules/remediation/routes.ts:2402-2406,2452-2532`; `agent/supervisor/main.go:2192-2303,3843-4203,4206-4400`.
- Affected user or operational flow: An operator rolls back a patch, package, service, registry, firewall, language, or configuration task and expects a compensating action to execute safely.
- Reproduction or static proof: `buildRollbackParams()` emits `action:'patch_install'` with `{rollback:true, uninstall:true}` at `backend/src/modules/remediation/validation.ts:31-40`; normal `execWindows()`/`execLinux()` switches have no rollback branch and continue through install/update logic at `agent/supervisor/main.go:3843-4203,4206-4400`, while the real rollback implementation is separate at `agent/supervisor/main.go:2192-2303`. The route marks the original `rolled_back` and publishes an already-dispatched inverse at `backend/src/modules/remediation/routes.ts:2452-2532` without the normal dispatch gates.
- Blast radius: A patch rollback can reinstall/update instead of uninstalling; package rollback can perform an upgrade-shaped command; configuration rollback can fail generically; an inverse can run outside maintenance/freeze/package serialization while the original is already terminal.
- Root cause: Rollback is represented as an ordinary action plus ad-hoc flags rather than a typed compensating operation with its own executor and dispatch policy.
- Recommended fix: Define typed inverse operations such as patch uninstall, package downgrade, and service restore; capture actual pre-state; route every inverse through the same gates/leases; publish only after durable inverse creation; fail closed when no supported inverse exists.
- Regression test strategy: Go should table-test every action family's success/failure fixture and assert the inverse handler and pre-state, including install-vs-uninstall mismatch detection and package serialization. The server should assert every inverse uses the common dispatch gates and cannot publish before durable task creation.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-018` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:1955-1956`; `backend/src/modules/remediation/validation.ts:43-63`; `agent/supervisor/main.go:2030-2087,2150-2165,3631-3733`.
- Affected user or operational flow: A package is upgraded from version A to B, then an operator requests rollback; the inverse should restore A, not select B or an empty derived value.
- Reproduction or static proof: Dispatch stores `preState` as a shallow copy of task params at `backend/src/modules/remediation/routes.ts:1955-1956`; the task normally contains `targetVersion` B. `buildRollbackParams()` chooses `preState.version || preState.targetVersion || preState.oldVersion || params.oldVersion` at `backend/src/modules/remediation/validation.ts:43-63`, so absent an explicit old version it chooses B. The agent queries installed version after execution at `agent/supervisor/main.go:2030-2087,3631-3733` and postcheck at `agent/supervisor/main.go:2150-2165`; it does not capture a pre-install baseline.
- Blast radius: Rollback can reinstall the vulnerable/current target, fail with a misleading downgrade error, or remove based on an empty target; evidence and finding state can claim compensation while the original version remains.
- Root cause: `preState` contains requested inputs, and no immutable pre-execution inventory/version record is bound to the task.
- Recommended fix: Capture actual installed package identity/version/release before execution, persist it atomically with the task, generate the inverse only from that baseline, and reject incomplete baselines.
- Regression test strategy: Go should seed installed A, task target B, execute, and assert rollback receives A and the host returns to A; cover no-old-version, release/epoch, package-removed, and crash-before-snapshot cases. The server should persist and validate the pre-execution baseline before allowing rollback publication.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-019` evidence block
- Exact file and line: `agent/supervisor/main.go:2030-2087,2150-2165,3631-3733`; `agent/supervisor/collectors.go:441-457`; `backend/src/lib/version.ts:1-180`.
- Affected user or operational flow: A Red Hat-family package with version `1.2.3-4.el9` is inventoried, updated, postchecked, or rolled back.
- Reproduction or static proof: `installedVersion()` queries RPM with `%{VERSION}` only at `agent/supervisor/main.go:2061-2065`; native inventory uses `%{VERSION}` at `agent/supervisor/collectors.go:447-454`. The release and architecture/epoch context are discarded, while the backend's dialect-aware comparison path at `backend/src/lib/version.ts:1-180` expects complete package identity.
- Blast radius: Postcheck can call an older/newer package fixed or failed incorrectly; rollback can target an unavailable release; evidence and SLA/compliance conclusions lose the installed build.
- Root cause: RPM's version tuple is reduced to one field at collection time rather than represented according to the vendor dialect.
- Recommended fix: Capture epoch, version, release, architecture, and package name in a canonical RPM identity, compare with the same dialect on agent/server, and preserve the complete tuple in evidence/rollback state.
- Regression test strategy: Go should test RPM fixtures with epochs, releases, embedded epoch strings, and architecture suffixes through inventory, postcheck, and rollback. The server should compare the complete identity using its canonical dialect helper and reject lossy evidence.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-020` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:1809-1831`; `agent/supervisor/main.go:2510-2520,4660-4688`.
- Affected user or operational flow: Two package/patch tasks are dispatched concurrently, or one heartbeat response contains multiple package commands.
- Reproduction or static proof: The server checks for another live task with `findFirst` and later updates the current task in separate operations at `backend/src/modules/remediation/routes.ts:1809-1831`; no transaction or unique lease makes check and dispatch atomic. The agent starts every accepted command in its own goroutine at `agent/supervisor/main.go:4660-4688` and has no per-device package mutex. One heartbeat can launch `pkg_update`, `wua_update`, and `software_remove` concurrently.
- Blast radius: apt/dpkg/WUSA/manager locks, interleaved package database writes, duplicate reboot/service/package effects, and breaker/audit divergence. `ignoreMutex` makes the unsafe path explicitly reachable.
- Root cause: Mutual exclusion is a best-effort database read plus operator override, with no execution owner/lease at the host process.
- Recommended fix: Claim a durable per-device execution lease transactionally before publishing; have the agent maintain a per-device FIFO/priority queue for package actions; return a busy/queued acknowledgement; make `ignoreMutex` separately authorized and audited with a host lock.
- Regression test strategy: Go should deliver multiple package commands in one heartbeat and assert serialized execution, timeout handling, restart behavior, and `ignoreMutex` authorization. The server should race two schedule requests and assert one lease/one command.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-021` evidence block
- Exact file and line: `backend/src/modules/remediation/routes.ts:1839-1882`; `backend/src/modules/remediation/precheck.ts:3-21`; `agent/supervisor/main.go:1529-1574,1711-1754`.
- Affected user or operational flow: A package/patch task is scheduled while the host has no fresh disk telemetry, a full volume, or a caller-supplied synthetic value.
- Reproduction or static proof: The server prefers body/task `freeDiskMb`, then a heartbeat value, and otherwise sets `freeDiskMb=2048` and proceeds with an audit warning at `backend/src/modules/remediation/routes.ts:1840-1876`. `runPrecheck()` treats any number >=500 as sufficient at `backend/src/modules/remediation/precheck.ts:14-21` and has no provenance check. The agent's real measurement returns `-1` for unknown and fails closed at `agent/supervisor/main.go:1529-1574,1718-1753`, but that stricter path is not used for the normal server decision.
- Blast radius: A full or nearly full volume can receive a patch/offline install, causing failed operations, partial extraction, disk exhaustion, or corrupted package state. A caller can make an unsafe task appear prechecked.
- Root cause: Scheduling prioritizes backward compatibility over a trustworthy host-measured precondition; injected values are labeled but not separated from measured values.
- Recommended fix: Require a fresh device-signed measurement from the target volume for production dispatch; fail closed when unavailable; restrict synthetic values to an explicit lab/admin path; include staging overhead and per-volume estimates.
- Regression test strategy: Go should return missing, empty, low, stale, and normal disk measurements and assert only measured values authorize execution. The server should reject unknown/stale/unsafe cases and prevent synthetic body values from authorizing production work.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-022` evidence block
- Exact file and line: `agent/supervisor/main.go:4665-4720`; `backend/src/modules/inventory/routes.ts:2073-2075,2082-2100`; `backend/src/worker/task-timeouts.ts:119-170`.
- Affected user or operational flow: A service restart, crash, deploy, or command timeout occurs after the server marked a task dispatched but before its result was durably accepted.
- Reproduction or static proof: `seenSet`/`seenOrder` live only in the current process and are FIFO-capped at 4096 at `agent/supervisor/main.go:4693-4720`; they are not persisted or tied to a server execution lease. The server continues selecting all `status:'dispatched'` rows at `backend/src/modules/inventory/routes.ts:2073-2075`, and timeout creation can produce another task at `backend/src/worker/task-timeouts.ts:119-170`. After restart or FIFO eviction, reboot, service, script, package, or uninstall work can be delivered again.
- Blast radius: Duplicate reboot/service/script/package/uninstall effects, contradictory finding/audit state, and loss of the first result when the queue is evicted or process restarts. Risk is highest for non-idempotent actions.
- Root cause: Idempotency is a bounded in-memory observation rather than a durable task attempt/lease with result reconciliation.
- Recommended fix: Persist command attempt IDs/execution leases, claim a task before delivery, journal started/completed attempts atomically, and reconcile uncertain outcomes before retrying; treat reboot/uninstall/script/package actions as non-idempotent unless proven otherwise.
- Regression test strategy: Go should simulate process restart, 4097 IDs, crash before result, timeout, and late result, asserting uncertain outcomes are reconciled rather than blindly re-executed. The server should claim a durable attempt and suppress/redirect retry until the old execution lease is resolved.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-023` evidence block
- Exact file and line: `agent/supervisor/main.go:2487-2550,4873-4926,5086-5201`; `backend/src/modules/inventory/routes.ts:2040-2062`; `backend/src/modules/remediation/routes.ts:2090-2098,2354-2358`.
- Affected user or operational flow: A fleet rollout sends `self_update`; the agent downloads and stages bytes, but swap, service restart, architecture check, or new heartbeat fails.
- Reproduction or static proof: `handleSelfUpdate()` returns exit code 0 after download, plausibility check, and expectation sidecar at `agent/supervisor/main.go:4873-4926`. `execute()` posts the result before calling `performStagedSwap()` at `agent/supervisor/main.go:2535-2550`. `performStagedSwap()` has no return value and logs/returns on backup, rename, health, or restart failures at `agent/supervisor/main.go:5086-5201`; the server has already received success through the generic result path.
- Blast radius: The console can report a successful fleet update while the old binary remains active, the new binary is incompatible, or the service fails to restart; cooldown and later hash checks can delay detection/retry.
- Root cause: Staging, installation, restart, and post-restart liveness are separate operations, but the protocol uses the staging result as the terminal rollout receipt.
- Recommended fix: Use `staged`, `installing`, `restart_pending`, and `verified` states; report success only after the new process heartbeats with the expected hash; report swap/restart failures explicitly; retain the old binary until verification.
- Regression test strategy: Go should inject failures at download, backup, rename, post-rename hash, helper start, service restart, and first new heartbeat and assert only final verified state is successful. The server should expose each intermediate state and refuse to mark a fleet rollout complete before the expected hash is observed.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-024` evidence block
- Exact file and line: `agent/supervisor/main.go:2523-2539,4686-4688`; `agent/supervisor/agentlog.go:60-90,102-145`; `backend/src/modules/remediation/routes.ts:2145-2179,2280-2288,2335-2337,2871-2877`; `frontend/app/remediations/page.tsx:1141-1155`; `backend/src/modules/report/evidence.ts:75-113`.
- Affected user or operational flow: A signed script, registry/config action, package manager, or posture tool emits credentials, URLs, host details, or operator code in stdout/stderr or task parameters.
- Reproduction or static proof: The agent logs the entire `cmd.Params` map with `%v` at `agent/supervisor/main.go:4686-4688` into a rolling file. It sends up to 4,000 characters of combined stdout/stderr at `agent/supervisor/main.go:2523-2539`; the server persists output and evidence hashes at `backend/src/modules/remediation/routes.ts:2145-2179,2280-2288,2871-2877`, and the UI displays raw output at `frontend/app/remediations/page.tsx:1148-1155`. `runCmdFull()` combines stderr into stdout, increasing leakage risk.
- Blast radius: Operators, support exports, local administrators, or result/evidence readers may see secrets or sensitive host data; the rolling log preserves a second copy. This is a confidentiality/observability defect, not proof every output contains a secret.
- Root cause: Diagnostics are treated as harmless text even though task params and output are untrusted, potentially sensitive, and retained across local, server, evidence, and UI boundaries.
- Recommended fix: Use structured allow-listed diagnostics, redact URLs/query strings/tokens/passwords/environment values before logging or persistence, cap by field and total bytes, separate sensitive evidence access, and apply retention/deletion policies.
- Regression test strategy: Go should execute a fake remediation with sentinel tokens, URLs, and multiline output and assert logs/results retain only redacted bounded fields. The server should apply the same redaction to API JSON/evidence and the frontend should render only the safe structured diagnosis.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `AG-025` evidence block
- Exact file and line: `backend/src/lib/agent-binary.ts:19-54`; `backend/src/modules/inventory/routes.ts:1982-2038`; `backend/src/modules/agent/routes.ts:468-479`; `backend/src/worker/qa-hardening.test.ts:15-31`.
- Affected user or operational flow: A Windows host reports an OS/build string and the heartbeat self-update path selects the artifact to download and execute.
- Reproduction or static proof: The shared library accepts 4–6 digit build families and product-name rules at `backend/src/lib/agent-binary.ts:19-54`. Inventory defines a second router with a 4–5 digit regex and different Server 2012 fallback at `backend/src/modules/inventory/routes.ts:2019-2038`; the download route has another local-supervisor fallback at `backend/src/modules/agent/routes.ts:468-479`, while `distBinarySha()` hashes only the dist path. A Server 2012 or six-digit/custom build can therefore receive a different flavor than the canonical router.
- Blast radius: A self-update can push a modern binary to a host needing the legacy artifact, causing service failure or an update loop; the inverse can strand a legacy host on an obsolete build.
- Root cause: A security/OS compatibility derivation is copied into the heartbeat module instead of imported from one library, and artifact resolution/hashing is separately duplicated.
- Recommended fix: Import the canonical router everywhere, generate one cross-language action/artifact manifest, resolve exact file and digest once, and fail closed when host family is ambiguous.
- Regression test strategy: Go should use a shared Win7/8/Server 2012/10/11, UBR, six-digit/custom, Linux-architecture, and unknown corpus and assert one selected artifact. The server should assert heartbeat, download, installer, and self-update all use the canonical function and digest.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-026` evidence block
- Exact file and line: `agent/supervisor/main.go:5574-5617,5683-5705`.
- Affected user or operational flow: A dnf/yum host has no server Trivy mirror and relies on the agent's public/repository bootstrap path.
- Reproduction or static proof: The helper `run()` splits its string with `strings.Fields` and calls `exec.Command(parts[0], parts[1:]...)` at `agent/supervisor/main.go:5586-5595`; it never invokes a shell. The dnf/yum repository command is built with `&&` at `agent/supervisor/main.go:5683-5694`, so `&&` becomes literal dnf arguments rather than sequencing commands.
- Blast radius: Trivy provisioning fails on Red Hat-family hosts, leaving vulnerability inventory and remediation evidence without the scanner; the agent continues degraded rather than reporting a capability failure.
- Root cause: A shell command language was assumed in a helper that deliberately uses direct argv execution.
- Recommended fix: Express repository setup and package installation as separate validated argv calls, verify the repository step before installing, and return a typed provisioning failure to heartbeat/retry state.
- Regression test strategy: Go should test dnf/yum argument lists with a fake executable and assert no `&&` token, first-step success/failure, and second-step invocation. The server should not report a scanner capability as healthy until the agent returns a verified provisioning result.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `AG-027` evidence block
- Exact file and line: `agent/supervisor/collectors.go:1483-1528`; `backend/src/modules/remediation/routes.ts:1622-1657,1697-1715`; `agent/supervisor/main.go:3321-3397`.
- Affected user or operational flow: A host has only `python`/`python3`/`py -m pip` and an operator schedules `pip_update`.
- Reproduction or static proof: `managerCapabilities()` probes `pip` only as `pip3`/`pip` at `agent/supervisor/collectors.go:1506-1513,1523-1524`; the server gate requires the exact `pip` key at `backend/src/modules/remediation/routes.ts:1637-1646`. Yet `pipCandidates()` and `pipInstallArgv()` execute `python`, `python3`, and `py -m pip` at `agent/supervisor/main.go:3321-3397`.
- Blast radius: Valid pip remediations are refused or delayed across Python launcher/store installations; operators may install an unnecessary system package manager or work around a false capability diagnosis.
- Root cause: Capability discovery, executor fallback candidates, and server gate vocabulary are independently maintained.
- Recommended fix: Define versioned capability facts (`executable`, `module`, version, freshness) generated from the same candidate list used by execution; have the server gate accept healthy module-backed capability and report the exact probe failure.
- Regression test strategy: Go should build fixtures with only `python -m pip`, only `py`, and only a `pip` binary and assert inventory and `handlePipUpdate()` agree. The server should accept the same capability facts, reject stale/broken interpreters, and return a precise manager diagnosis.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-028` evidence block
- Exact file and line: `agent/supervisor/service_windows.go:91-124`; `agent/supervisor/main.go:2442-2550,5965-6076`.
- Affected user or operational flow: An operator stops/restarts the Windows service during inventory, scan, posture audit, or remediation.
- Reproduction or static proof: `Execute()` starts `s.run()` in a goroutine and has no cancellation channel. On SCM stop/shutdown it sleeps three seconds and calls `os.Exit(0)` at `agent/supervisor/service_windows.go:109-119`; `runAgent()` is an infinite heartbeat loop with no stop path at `agent/supervisor/main.go:6037-6076`. Command handlers are separate goroutines and can be killed without posting a result or releasing a host execution lease.
- Blast radius: In-flight work can be interrupted after changing the host but before result delivery; restart can redeliver tasks, duplicate side effects, leave package locks/children, and cause server timeout/retry of a still-running action.
- Root cause: Service control is a delayed process kill rather than an application lifecycle protocol.
- Recommended fix: Add a process-wide context/cancel signal, stop accepting commands, wait for or requeue in-flight work within a grace period, terminate child trees, flush an uncertain result, and make service stop idempotent; apply the contract to Linux/systemd.
- Regression test strategy: Go should inject stop/shutdown during fake long-running command, inventory, and posture work and assert bounded drain, no new claim, child handling, and exactly-once reconciliation. The server should treat an uncertain execution lease as unresolved and avoid automatic duplicate retry.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-029` evidence block
- Exact file and line: `backend/src/modules/agent/est.ts:258-316,498-519`; `agent/supervisor/est.go:288-314,351-424,570-623`; `agent/supervisor/main.go:4722-4832`.
- Affected user or operational flow: A device at or above 80% certificate lifetime renews with EST; the server updates `Device.certFingerprint`/expiry and the agent writes the new certificate/key/fingerprint.
- Reproduction or static proof: `issueAndRotateDeviceCert()` updates the database pin at `backend/src/modules/agent/est.ts:281-290` before returning issuance. The agent persists the new pair only after receiving/parsing the response at `agent/supervisor/est.go:394-424,614-622`; `persistDeviceCert()` writes cert, chain, and fingerprint as separate direct writes at `agent/supervisor/est.go:292-314`. A crash or disk error between server commit and final local write leaves the database expecting the new fingerprint while the agent still has the old pair. The normal enrollment writer has similar non-atomic persistence at `agent/supervisor/main.go:4781-4823`.
- Blast radius: One renewal fault can permanently remove a device from command/result channels until manual identity repair; partial writes can leave a mismatched cert/chain/fingerprint set.
- Root cause: Rotation is a two-party state transition without a two-phase commit, acknowledgment, atomic pair write, or rollback to the old pin.
- Recommended fix: Use two-phase issuance: issue a new pair, atomically persist/verify locally, acknowledge the new fingerprint, then atomically promote the server pin; retain old material until acknowledgment/recovery; use temp-file/fsync/rename and a durable identity journal.
- Regression test strategy: Go should inject failure after each local write boundary, restart, and assert either the old pair is fully usable or the new pair is fully promoted, never mixed. The server should retain the old pin until acknowledgment, then promote atomically and test EST renewal, missing cert, and chain corruption.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `AG-030` evidence block
- Exact file and line: `agent/supervisor/main.go:917-1027,4281-4289`; `AGENTS.md:37-38`; `agent/supervisor/kernel_purge_test.go:1-52`.
- Affected user or operational flow: A superseded Linux kernel package is routed to `software_remove{purge:true}` and the agent decides whether it belongs to the currently running kernel.
- Reproduction or static proof: `kernelRunningRelease()` caches `uname -r`; unavailable/empty output is represented as `""` at `agent/supervisor/main.go:1021-1027`. `kernelPkgIsRunning()` explicitly returns false when `runningRel == ""` at `agent/supervisor/main.go:996-1013`, and `execLinux()` proceeds to purge at `agent/supervisor/main.go:4281-4289`. Thus an unreadable/failed `uname` path is treated as proof that the kernel package is not running, despite the documented invariant that the agent must refuse removal of the running-kernel family.
- Blast radius: A transient command failure, restricted container, unusual initramfs, or permission issue can remove kernel components required for the active kernel, causing boot failure or an unbootable recovery path. The action is privileged and safety-critical.
- Root cause: Unknown host state is collapsed into the safe-looking boolean `not running` rather than a fail-closed tri-state.
- Recommended fix: Return `running`, `not-running`, or `unknown`; refuse purge/kernel-family mutation when unknown; require a second independent kernel identity source and operator/recovery checks.
- Regression test strategy: Go should inject `uname` failure, empty output, timeout, and a normal release and assert unknown never reaches remove, running packages are refused, and superseded packages can be removed. The server should carry the tri-state evidence and block unsafe purge tasks when the agent reports unknown.
- Lane source links: [2026-09-24-agent.md](2026-09-24-agent.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-002` evidence block
- Exact file and line: `backend/prisma/migrations/migration_lock.toml:1-3`; `backend/prisma/schema.sqlite.prisma:5-8`; `backend/prisma/schema.prisma:5-8`; `backend/prisma/migrations/20260902000350_init/migration.sql:1-35`; `backend/prisma/migrations/20260828190810_init/migration.sql:1-248`; `setup-onprem.sh:288-300`; `backend/Dockerfile:20-25`; `docker-compose.yml:53-58`; `docs/install.md:70-74`.
- Affected user or operational flow: Fresh PostgreSQL installation, PostgreSQL upgrades, and the Docker production migration/seed sequence.
- Reproduction or static proof: The migration lock explicitly says `provider = "sqlite"`. The migration SQL contains SQLite-only `PRAGMA` statements, `DATETIME`, and SQLite-shaped `REAL`/index definitions. There is no separate PostgreSQL migration directory. The Docker image generates a PostgreSQL Prisma client, while setup and Docker run `prisma migrate deploy` against the same migration directory. A read-only `npx prisma migrate diff --from-schema-datamodel prisma/schema.sqlite.prisma --to-schema-datamodel prisma/schema.prisma --script` probe exited 1 in Prisma's schema engine with an `AddPrimaryKey on SQLite` internal error; that probe is supplemental, while the SQL and lock mismatch are direct proof.
- Blast radius: A clean PostgreSQL deployment can fail before the application is usable; an upgrade can fail or require manual database repair. The static parity suite can pass while the production database remains unmigrated.
- Root cause: One SQLite-generated migration history is being treated as a portable history for a different provider. Source-schema parity is tested, but migration SQL/provider compatibility is not part of `pg-parity.test.ts` (`backend/src/lib/pg-parity.test.ts:5-14,26-54`).
- Recommended fix: Maintain provider-specific migration histories or a provider-aware migration runner, generate and review PostgreSQL migrations against `schema.prisma`, and pass an explicit migration path/schema in Docker/setup. Add a disposable PostgreSQL migration gate rather than treating the SQLite lock as portable.
- Regression test strategy: From an empty disposable PostgreSQL volume, run the documented production deploy/seed path and assert all tables, indexes, and native JSON columns exist; then run an upgrade migration and assert the migration table is consistent. Run the separate SQLite path against a disposable file and assert its migrations still pass.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-003` evidence block
- Exact file and line: `docker-compose.yml:1-6,53-75`; `setup-onprem.sh:167-169,178-216,259-267`; `backend/src/main.ts:549-567`; `README.md:36-43`; `docs/install.md:47-55,76-80`.
- Affected user or operational flow: `docker compose up --build` and the default `setup-onprem.sh` installation/upgrade flow.
- Reproduction or static proof: Compose labels its defaults development-only but sets the backend `NODE_ENV` to production while supplying development secret defaults and empty TLS paths. The production guard rejects the development JWT/enroll defaults and requires existing TLS key/certificate files. The setup script generates strong non-default secrets but intentionally leaves TLS disabled by default, then starts a production-mode backend. README/install instructions present plain HTTP/default startup as the quick path.
- Blast radius: Docker users and the standard Linux installer can hit a restart loop/exit before the console is available. Operators may weaken secrets or disable the production guard to work around it, creating a larger security exposure.
- Root cause: Dev-safe defaults, a production fail-closed boot policy, and the documented quick-start path were not made mutually consistent; there is no explicit dev profile or preflight that requires the production variables before starting.
- Recommended fix: Split explicit development and production Compose profiles, or make production startup require a preflighted env file with non-default secrets and TLS. Make setup either provision a usable HTTPS pair by default for production or explicitly label its HTTP mode as development-only. Update the quick-start instructions to match the actual supported mode.
- Regression test strategy: From a clean checkout, run the exact README command and the exact default setup command in disposable environments. Assert the documented mode either starts with the expected protocol or fails before container creation with an actionable message; assert a production profile never uses development secret defaults.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-004` evidence block
- Exact file and line: `docker-compose.yml:70-75,96-102`; `setup-onprem.sh:121-169,200-238,317-358`; `backend/src/main.ts:560-575,596-601`; `backend/src/lib/net.ts:74-115`; `backend/.env.example:14-16`; `frontend/.env.example:3-8`; `README.md:78`; `docs/install.md:76-81`.
- Affected user or operational flow: Installing with `--tls`, serving a remote console, generating agent install commands, and health-checking a TLS deployment.
- Reproduction or static proof: The backend switches to HTTPS when TLS files exist, but Compose hard-codes `http://` for `SERVER_URL`, `CORS_ORIGIN`, and the frontend build/runtime API URL. Setup writes HTTP values into backend/frontend env files and only appends TLS paths; it never derives all public URLs from a shared scheme. The self-signed certificate SAN contains the configured certificate CN plus localhost/127.0.0.1, not necessarily the operator's `VMR_PUBLIC_HOST` IP/FQDN. Setup's TLS readiness probe uses `curl -k`, so it can pass despite a hostname mismatch. The environment example says TLS can be avoided when a proxy terminates TLS, but `main.ts` has no proxy-termination exception.
- Blast radius: Browser API calls can target the wrong protocol or be rejected by CORS; generated agent installers can point at HTTP; remote clients can fail hostname verification; reverse-proxy deployments are blocked or misdocumented. This affects the documented TLS path, not only a cosmetic banner.
- Root cause: Protocol, public host, certificate names, CORS, baked frontend API URL, and agent URL generation are maintained independently rather than derived from one deployment contract.
- Recommended fix: Define one public URL/scheme source, derive Compose build args and environment values from it, include the actual public host in SANs, use certificate-validating health checks, and either implement an explicit trusted-proxy mode or remove the proxy exception from documentation. Update CLI/agent defaults and migration instructions with the same source.
- Regression test strategy: Run a disposable TLS deployment with both an IP and an FQDN, build the frontend, log in through a browser/API, test CORS, fetch a generated agent installer, and validate `/health` with normal certificate verification. Assert no HTTP public URL remains and that proxy mode is either tested or explicitly unsupported.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-005` evidence block
- Exact file and line: `backend/package.json:13-14`; `.github/workflows/ci.yml:23-29,80-84`; `AGENTS.md:19,25`; `docs/superpowers/plans/2026-09-24-production-readiness-audit.md:141-150`; `.superpowers/sdd/2026-09-24-production-readiness-audit/progress.md:36-40`; correct contrasting command in `run-windows.ps1:81-94`.
- Affected user or operational flow: `npm run prisma:generate`, `npm run prisma:migrate`, the CI backend job, and the CI E2E job.
- Reproduction or static proof: The workspace scripts omit `--schema=prisma/schema.sqlite.prisma`; `prisma:migrate` is `prisma migrate dev`, not a guarded deploy command. CI uses bare `npx prisma generate` and bare `npx prisma migrate deploy`. From `backend/`, Prisma resolves the default `schema.prisma`, which is PostgreSQL. The approved plan explicitly records that the default command generated a PostgreSQL client and caused false Windows test failures; the campaign progress ledger records the same result. The Windows launcher shows the intended explicit SQLite form.
- Blast radius: Developers can generate the wrong client, run tests against an incompatible provider, or invoke `migrate dev` against an unintended database. CI can fail before meaningful tests or produce a false result while appearing configured.
- Root cause: Provider selection is implicit in a shared package script and duplicated in CI instead of being encoded in provider-specific commands.
- Recommended fix: Add explicit `prisma:generate:sqlite`, `prisma:generate:postgres`, and provider-specific migration commands; use `migrate deploy` only in a controlled deployment path and reserve `migrate dev` for an explicitly local workflow. Make CI select the provider per job and assert the generated client/provider.
- Regression test strategy: From a clean checkout, run every package script under a disposable SQLite DB and a disposable PostgreSQL DB. Assert generation targets the intended schema, migration commands cannot run without the expected provider/DB, and the CI commands match the documented command exactly.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-007` evidence block
- Exact file and line: `setup-onprem.sh:68-82,187-224`; `docker-compose.yml:14-19,53-75`.
- Affected user or operational flow: Re-running the on-prem setup script or invoking it with `REPO_URL` from outside the checkout.
- Reproduction or static proof: In external-clone mode the script executes `rm -rf "$VMR_DIR"` before cloning. In every in-repo run it unconditionally overwrites top-level, backend, and frontend env files with newly generated random secrets and URLs. There is no merge, backup, existing-value check, or explicit destructive-force gate. Existing Docker volumes are retained by a normal Compose restart, so changing the Postgres/MinIO credentials in env files does not rotate the credentials inside already-initialized volumes.
- Blast radius: A routine re-run can invalidate JWTs, break access to an existing Postgres/MinIO volume, overwrite operator-specific settings, or destroy a configured checkout/data directory in the external-clone path.
- Root cause: The installer assumes a fresh installation and treats env files as disposable generated output.
- Recommended fix: Refuse a nonempty target unless an explicit force/upgrade mode is selected; preserve and validate existing secrets; rotate credentials through a database/storage-aware procedure; back up env/data before replacement; clone to a temporary directory and switch atomically only after validation.
- Regression test strategy: In a disposable installation, run setup twice and assert the second run preserves data, credentials, and custom settings. Separately provide an existing external target and assert the script aborts without deleting it unless an explicit destructive acknowledgment is present.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-008` evidence block
- Exact file and line: `docker-compose.yml:14-19,22-27,35-50,111-145`; `setup-onprem.sh:178-198,360-368`; `backend/src/seed.ts:24-30`; `README.md:46-51`.
- Affected user or operational flow: Any deployment where the host is reachable beyond the local console, especially the documented full/on-prem profile.
- Reproduction or static proof: Compose publishes Postgres, Redis, NATS, and MinIO ports with host-wide port mappings rather than loopback/internal-only bindings. The default profile uses development credentials; the full profile leaves Redis/NATS without authentication and uses a weak/default MinIO credential path. The seed creates five fixed-password users, and the installer/README print those bootstrap logins. The production guard does not force a password change after seeding.
- Blast radius: A reachable host or LAN can expose the database, cache/command services, evidence object store, or a known bootstrap account. The impact is conditional on host firewall/network reachability, but the Compose syntax itself does not restrict reachability.
- Root cause: Development-safe service defaults and bootstrap users are exposed through a path presented as on-prem/production, without a network-exposure or credential-rotation gate.
- Recommended fix: Bind infrastructure ports to loopback or an internal network, require authentication/strong generated credentials, remove unused public service ports, and force a unique bootstrap password/change before production readiness. Keep lab-only services in an explicitly isolated profile.
- Regression test strategy: Run `docker compose config` and a host/LAN port scan for a disposable deployment; assert no unauthenticated infrastructure port is reachable from an untrusted interface and that documented bootstrap credentials cannot be used after production setup.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-009` evidence block
- Exact file and line: `backend/src/lib/vault.ts:24-35,61-68`; `backend/.env.example:98-109`; `docker-compose.yml:57-76`; `setup-onprem.sh:178-216`.
- Affected user or operational flow: Production secret-vault reads/writes, webhook delivery/test flows, and the documented environment contract.
- Reproduction or static proof: The vault refuses to derive its production encryption key from JWT and requires `VAULT_MASTER_KEY`; webhook secret access requires a production secret. Compose and the setup-generated env files do not generate or pass either value. The env example and runbook still describe the vault key as an optional JWT-derived fallback.
- Blast radius: Operators can complete the documented install but later receive runtime failures when using vault-backed settings or webhooks, or may weaken the key separation to work around the failure.
- Root cause: The production secret dependency set is not centralized or provisioned by the installer; documentation retained the old lab fallback contract.
- Recommended fix: Generate independent high-entropy vault/webhook secrets during production setup, pass them through the top-level secret store, require them at boot for enabled features, and update the examples/runbook with rotation and backup requirements.
- Regression test strategy: In a disposable production-mode environment, boot with and without each required secret and assert an actionable fail-closed result; with provisioned values, exercise vault and webhook flows and verify no plaintext is logged.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-010` evidence block
- Exact file and line: `backend/Dockerfile:17-25`; `frontend/Dockerfile:7-11`; `docker-compose.yml:53-55,92-98`; root `package.json:6-23`; `package-lock.json:1-25`.
- Affected user or operational flow: Every backend/frontend Docker image build and production deployment.
- Reproduction or static proof: Compose uses `./backend` and `./frontend` as build contexts. Each Dockerfile copies only its local `package.json` and runs `npm install`; the tracked root `package-lock.json` is not in either context or copied into the image. CI's root `npm ci` therefore does not govern image contents.
- Blast radius: A Docker rebuild can resolve different versions from the tested root graph, producing non-reproducible images, build-only failures, or unreviewed dependency/security changes.
- Root cause: The workspace/lockfile contract is not preserved when the build context is narrowed to a child directory.
- Recommended fix: Build from the repository root with workspace-aware lockfile input, or copy the exact lock/workspace manifests into an intentionally designed context and use `npm ci`. Pin base images and add a CI image build that uses the same lock contract.
- Regression test strategy: Modify a dependency resolution in a disposable branch, build both images with network access restricted after cache population, and assert installed versions exactly match the root lock graph. Run the production image build as a required CI step.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-011` evidence block
- Exact file and line: root `package.json:21-23`; `backend/Dockerfile:1`; `frontend/Dockerfile:1`; `backend/package.json:39`; `package-lock.json:12900-12907`; `backend/src/lib/msu-egress.ts:1,61-67`.
- Affected user or operational flow: Installing/building/running the documented Node 20 deployment, especially proxy-aware MSU egress.
- Reproduction or static proof: The lockfile resolves direct `undici` 8.10.2 with `engines.node >=22.19.0`. The root engine and docs claim Node 20 is sufficient, while both Dockerfiles use `node:20-alpine`. `msu-egress.ts` imports `undici` at module load and is reached through lifecycle routes. Current CI and the local baseline run Node 24, so the declared minimum is untested.
- Blast radius: Node 20 installs can emit engine warnings and may fail at import/runtime on the minimum supported version; operators may receive a Docker image that cannot run the declared dependency.
- Root cause: A transitive/direct dependency floor was not propagated to the root engine, container images, or documentation.
- Recommended fix: Either pin a Node-20-compatible `undici` line or raise the project/container floor to the dependency's actual requirement. Add a Node 20/22 build-and-start matrix if Node 20 remains supported.
- Regression test strategy: Run `npm ci`, backend build, and a startup/import probe in each declared Node image. Assert no engine incompatibility and that the MSU egress module loads with the supported runtime.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-012` evidence block
- Exact file and line: `backend/e2e-test.ps1:1,15-16,251`; documented invocation in `AGENTS.md:28` and `README.md:114-118`.
- Affected user or operational flow: Manual/automated invocation of `backend/e2e-test.ps1` and any release job that trusts its process exit code.
- Reproduction or static proof: The script increments `$F` for failed `T` checks, but its final line only prints the pass/fail counts. It never executes `exit 1` when `$F` is nonzero. `$ErrorActionPreference` is `Continue`, so cmdlet/API errors do not automatically produce a failing process status.
- Blast radius: A failed live smoke can be reported as a successful script to an operator or automation, allowing a broken release to advance.
- Root cause: Test-result state is not translated into a process exit contract.
- Recommended fix: Use strict error handling for required operations, make unexpected exceptions fail immediately, and exit nonzero when any assertion fails. Keep a single final cleanup/result path.
- Regression test strategy: Run the script with a controlled failing assertion or mocked request error in a disposable environment; assert nonzero exit and preserved diagnostics, then assert a fully passing run exits zero.
- Merged lane evidence: RT-C001 (E2E reports success while scan-trigger cmdlet errors remain uncounted): `backend/e2e-test.ps1:1,15-16,39-40,132-133,181-185,212-251`. Flow: An operator or release job trusts the E2E process exit code and final `E2E RESULT` line as proof that every scan/ingest step ran, even when PowerShell recorded a timed-out request and null dereference on stderr. Proof: The deterministic retry ran from `2026-09-25T04:47:38.4725665Z` to `2026-09-25T04:49:36.5782027Z` against the isolated ignored database. Stdout contains 36 `PASS` lines, zero `FAIL` lines, `PASS 16 E2E device cleaned up (deleted, 2454 findings removed)`, and `=== E2E RESULT: 36 passed, 0 failed ===`. The same run's stderr contains `The request was aborted: The operation has timed out.` at `backend/e2e-test.ps1:132` and two `Cannot index into a null array` errors at `:133`; stdout has no `PASS 9a` line even though later `PASS 9b`/`PASS 9c` lines and the final result appear. Temporary payload handling is at `:39-40`, MFA disable at `:181-185`, and device/process cleanup at `:212-251`; the isolated fixture query returned no device after the run. Root cause: `$ErrorActionPreference` is `Continue`, the `T` counter only sees explicit boolean assertions, and the final result path does not convert non-terminating cmdlet errors or missing assertion output into a failed run. Blast radius: Manual/automated release confidence, scan/ingest coverage claims, and cleanup reporting. The demonstrated boundary is an isolated test database; no live remediation or package mutation was performed. Fix: Use terminating/strict error handling for required E2E operations, assert every expected step (including scan 9a), and make the final result incorporate stderr/error records and a machine-readable error count. Preserve the existing isolated fixture cleanup paths and test them independently. Regression: run a controlled failing scan or assertion and assert nonzero process status with preserved diagnostics.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md); [2026-09-24-runtime.md](2026-09-24-runtime.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-013` evidence block
- Exact file and line: `backend/e2e-test.ps1:5-11,18-25,36-45,212-251`; `scripts/rebuild.ps1:77-90`.
- Affected user or operational flow: The documented live E2E smoke, especially any run that fails after enrollment, MFA, or inventory creation.
- Reproduction or static proof: The E2E script first calls `rebuild.ps1 -Backend`; that script stops the old backend, starts a new backend, and waits for health. The E2E script then starts another hidden `node dist/main.js` on the same port. There is no outer `try/finally`; early exits at login/startup failure and ordinary errors can bypass the device deletion, MFA disable, temp-file removal, and process cleanup at the end. The script's `$ErrorActionPreference` is `Continue`.
- Blast radius: Port conflicts, tests against an unintended process, leftover E2E devices/tasks/users/MFA state, and polluted live `dev.db` after an interrupted run.
- Root cause: A live-server bootstrap layer is stacked on a rebuild operation that already owns the service, and resource cleanup is implemented as a normal tail path rather than an invariant.
- Recommended fix: Make rebuild support a build-only/no-start mode or let E2E own exactly one process; wrap the entire flow in `try/finally`; use unique fixture IDs and guaranteed temp cleanup; prefer an isolated DB for destructive assertions.
- Regression test strategy: Inject a failure before enrollment, after enrollment, during MFA, and during cleanup. Assert exactly one backend owner remains or is intentionally stopped, the fixture device/user/MFA state is absent, and no temporary enrollment payload remains.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-014` evidence block
- Exact file and line: `backend/scripts/chain-check.ts:7-13,16-40`; `run-windows.ps1:103-105`; `backend/scripts/restore-windows.ps1:109-118`; canonical verifier behavior in `backend/src/modules/audit/routes.ts:482-493`.
- Affected user or operational flow: Audit-chain validation after restore, the Windows start script's claimed chain check, and operator release/rollback decisions.
- Reproduction or static proof: `chain-check.ts` prints a mismatch count but never sets a failing exit code when `bad > 0`. Its payload helper receives the prior computed/stored hash and does not compare the row's persisted `prevHash` field to that prior value; a link-field-only edit can therefore evade this standalone checker. The Windows start script's inline check tests only database availability, not chain integrity. Restore prints post-restore instructions and exits successfully without running or gating the checker.
- Blast radius: A corrupted or link-broken backup can be reported as successfully restored/checked, undermining audit evidence and compliance decisions.
- Root cause: A separate, weaker verifier duplicates the canonical chain logic and is treated as an operator check without a machine-readable failure contract.
- Recommended fix: Reuse the canonical verifier, explicitly validate the stored link field, return nonzero for any mismatch or query error, and make restore/start workflows fail or block promotion when the check is not clean.
- Regression test strategy: Against an isolated DB, mutate only a stored link field and then a hash, run `chain-check.ts`, and assert nonzero for both; run it on a valid chain and assert zero. This is separate from BE-001's full-chain timeout/performance risk and should not be merged with it without triage.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-015` evidence block
- Exact file and line: `backend/scripts/backup-windows.ps1:19-35,56-95`; `run-windows.ps1:64-80`; `run-windows.bat:36-47`; `docs/install.md:158-164`; `docs/runbook.md:147-152`.
- Affected user or operational flow: Backup preview, pre-migration backup creation, and retention of SQLite WAL/journal sidecars.
- Reproduction or static proof: In the full backup script, `-WhatIf` suppresses the call to `stop-windows.ps1`, but the subsequent hot-copy guard still throws if ports 3000/3001 are listening; preview therefore fails on a normal running stack instead of showing a plan. The PowerShell launcher prunes grouped `dev-*.db*` sidecars, while the BAT launcher prunes only `dev-*.db` files and leaves old sidecars behind. The docs promise a working `-WhatIf` preview and seven retained backups.
- Blast radius: Operators cannot reliably preview a backup, old sidecars accumulate indefinitely, and a partially copied sidecar set can be mistaken for a complete retained backup.
- Root cause: `ShouldProcess` handling is split from the safety precondition, and the two Windows launchers implement retention independently.
- Recommended fix: Implement a shared backup routine with an explicit preview branch before the hot-copy guard, group/prune main and sidecar files together, verify each copy, and make both launchers call the same implementation.
- Regression test strategy: Run the documented `-WhatIf` command with a disposable listener and assert a non-writing successful preview. Run repeated pre-migration backups in a fixture directory and assert exactly seven complete timestamp groups remain.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-016` evidence block
- Exact file and line: `backend/scripts/restore-windows.ps1:56-118`; `backend/scripts/backup-windows.ps1:70-93`.
- Affected user or operational flow: Restoring `dev.db`, PKI, and evidence after a failure or migration rollback.
- Reproduction or static proof: Restore extracts into a temporary directory, then copies each recognized file directly over live destinations in a loop. It does not remove stale destination files absent from the archive, validate a signed/hash manifest, atomically swap directories, or roll back a partial copy. The backup manifest contains descriptive metadata but no per-file hashes. A failure after the first file leaves a mixed old/new live state; a successful exit only means the loop completed, not that the resulting snapshot is coherent.
- Blast radius: Interrupted or maliciously altered archives can leave stale evidence/PKI, mismatched database files, or a partially restored audit chain while the script reports success.
- Root cause: Restore is implemented as an in-place merge rather than a validated, transactional snapshot installation.
- Recommended fix: Validate archive paths, manifest membership, and hashes before touching live data; stage and verify the complete snapshot; use an atomic directory/database swap with rollback; run the fail-closed chain checker before declaring success.
- Regression test strategy: Test an archive with a missing file, altered hash, path anomaly, and injected mid-copy failure. Assert nonzero exit and that the original live snapshot remains intact or is automatically rolled back.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-static-reachable` or `verified-probe` basis is recorded in the proof text and linked lane evidence; no hostile live mutation was used. The finding remains open until a fix and regression gate exist.

#### `OP-017` evidence block
- Exact file and line: `run-windows.ps1:178-207`; `run-windows.bat:83-101`; `stop-windows.ps1:1-14`; `scripts/rebuild.ps1:29-41,88-108`.
- Affected user or operational flow: Starting, stopping, and rebuilding the Windows production services.
- Reproduction or static proof: The PowerShell launcher warns but does not exit nonzero if backend readiness times out, and it never checks frontend readiness. The BAT launcher performs no health check before printing a running banner. The stop script catches/ignores process-query and stop failures and never verifies that ports are free. Rebuild uses a fixed two-second sleep and starts a new window after the stop routine without a port-free/old-PID postcondition.
- Blast radius: Operators can receive a false “running/stopped/rebuilt” result, encounter stale/duplicate processes, or lose time diagnosing a port race.
- Root cause: Process ownership and readiness are not represented by a shared, verified state machine; several failures are deliberately swallowed.
- Recommended fix: Share a scoped stop routine, wait for port release and process exit, poll both backend and frontend readiness, retain process handles, and propagate any readiness/stop failure as a nonzero script result.
- Regression test strategy: Use disposable child processes and controlled failures to simulate a delayed exit, port race, and frontend-only failure. Assert the scripts do not print success, start a duplicate owner, or return zero.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-018` evidence block
- Exact file and line: `setup-onprem.sh:259-291,317-338`; `docker-compose.yml:83-103`.
- Affected user or operational flow: `setup-onprem.sh` Docker startup and first-run migration/seed.
- Reproduction or static proof: The script runs `docker compose up -d --build`, waits only for Postgres, and then executes `docker compose exec backend npx prisma generate` and `migrate deploy`. Compose has no dedicated one-shot migration service or migration-success dependency; the application can start before the schema is ready. Waiting on database-aware backend readiness before the first migration would be circular if application startup or readiness depends on the migrated schema.
- Blast radius: A clean database can have the application start or retry while migration is pending, and setup can fail or leave a partially configured stack. A naive fix that gates migration on application readiness can instead deadlock the first-run bootstrap.
- Root cause: First-run migration is performed as an administrative command against an already-started application rather than as an explicit bootstrap phase with a defined ordering boundary.
- Recommended fix: Add a dedicated one-shot migration service/job that depends on Postgres readiness, runs the provider-specific generate/migrate step (and seed as appropriate), and gates application startup on migration success. Then health-gate backend/frontend startup; do not use database-aware backend readiness as the precondition for the first migration.
- Regression test strategy: In a disposable Compose project, delay Postgres and migration independently and assert that the migration job waits only for database readiness, the application does not start until migration exits successfully, and only then does health-gated application startup proceed. Inject a migration failure and assert the application is not started.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-019` evidence block
- Exact file and line: `.gitignore:46-52` (raw bytes; the intended visual-artifact rules are encoded as UTF-16 fragments without a BOM).
- Affected user or operational flow: Preventing generated screenshots, visual fixtures, and Playwright artifacts from entering Git/package reviews.
- Reproduction or static proof: A byte inspection shows the first part of the file is normal UTF-8/CRLF, followed by NUL-interleaved UTF-16LE text for the intended `enroll-visual.spec.ts`, PNG, Playwright config, and visual-output patterns. `git check-ignore --no-index` returned no match for representative intended names, including a PNG and a visual output path.
- Blast radius: Generated screenshots or temporary Playwright configuration can be accidentally tracked, dirtying the tree and potentially shipping host evidence in source control. Other normal ignore rules remain effective; the issue is limited to the malformed tail patterns.
- Root cause: A file rewrite used mixed encodings, so Git's line-based ignore parser sees NUL-containing pattern lines instead of the intended names.
- Recommended fix: Rewrite `.gitignore` as UTF-8 without BOM using a byte-safe editor, preserve the intended patterns, and add a repository check that asserts representative generated paths are ignored.
- Regression test strategy: Run `git check-ignore -v --no-index` for every intended visual pattern and assert a matching `.gitignore` rule; inspect the file for NUL bytes.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-020` evidence block
- Exact file and line: `README.md:23-27`; `docs/install.md:28-32`; `backend/src/main.ts:141,504-507`; `AGENTS.md:39`.
- Affected user or operational flow: The first post-install verification shown to a Windows operator.
- Reproduction or static proof: README/install call `GET /api/v1/findings` without an Authorization header. The backend defines `PUBLIC_READ` only when `VMR_PUBLIC_READ` is exactly `true`; with the default configuration, GETs pass through JWT authentication. The docs present the unauthenticated command as a successful health/verification check.
- Blast radius: A new operator sees a 401 and may conclude the install failed, or may enable public reads on a production deployment to make the documented command work.
- Root cause: Documentation inherited a public-read development assumption after the production read gate became opt-in.
- Recommended fix: Show a login/token/header sequence, or explicitly label the public-read override as development-only and never recommend it for production. Update both README and install docs from the same executable contract.
- Regression test strategy: Run the exact documented command with a clean default environment and assert it either succeeds with a valid token or clearly states the required authentication step; assert unauthenticated access remains denied when public reads are off.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

#### `OP-021` evidence block
- Exact file and line: `AGENTS.md:4,24-33`; `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md:197-218`; `docs/superpowers/plans/2026-09-24-production-readiness-audit.md:141-150`; `agent/supervisor/go.mod:3-7`; `.github/workflows/ci.yml:54-65`; `run-windows.ps1:1-3`; `run-windows.bat:3-5`; `docs/install.md:3,7`; `setup-onprem.sh:12,294-300`; `backend/src/seed.ts:114-117`; `README.md:16-21,80-95`; `docs/runbook.md:154-158`; `backend/tests/e2e/t01-t10.e2e.test.ts:12`; `docker-compose.yml:30-34`; `backend/src/lib/nats.ts:22-30,56-102,109-139`; `backend/src/worker/command-bus.ts:20-77`; `backend/src/modules/remediation/routes.ts:2058-2069`; `backend/src/modules/scan/routes.ts:111-117`.
- Affected user or operational flow: Selecting a supported toolchain, interpreting seed results, running agent builds, judging route/test coverage, and understanding whether NATS transport is available or active.
- Reproduction or static proof: The Go module, CI, and PowerShell launcher use Go 1.27, while AGENTS/install/plan still state 1.25 and the BAT launcher says 1.21+. Setup comments and summary say four/CVE reference data, while seed and README explicitly seed zero CVEs. README/install state 15 routes and the runbook states 12, while the current production build classified 17 app routes. The backend E2E file documents a Jest-only `--runInBand` flag although the repository contract uses Vitest's `--fileParallelism false`. The operational NATS wording is stale: `backend/src/lib/nats.ts:22-30,56-102,109-139` implements a conditional lazy transport, `backend/src/worker/command-bus.ts:20-77` selects it when enabled and otherwise uses the local path, and the remediation/scan dispatch paths call that bus (`backend/src/modules/remediation/routes.ts:2058-2069`; `backend/src/modules/scan/routes.ts:111-117`). With the default empty `NATS_URL`, this transport is inactive by default; it is not an unconditional active client.
- Blast radius: Operators can install an unsupported toolchain, expect seeded vulnerabilities that are intentionally absent, misjudge route coverage, run a command with the wrong test-runner flag, or incorrectly conclude that NATS is absent rather than conditionally available. These are documentation/maintenance defects rather than a demonstrated runtime security failure.
- Root cause: Multiple operational documents were updated independently and were not included in a documentation/CI consistency check.
- Recommended fix: Establish one generated/checked command-and-toolchain contract, update all documents together, and add a lightweight docs lint or CI grep for version/route/seed/test flags and the conditional NATS configuration contract.
- Regression test strategy: On a clean checkout, compare documented Go/Node floors and commands with manifests/workflows; grep for stale route counts/seed wording/invalid test flags and fail CI on a match.
- Lane source links: [2026-09-24-operations.md](2026-09-24-operations.md)
- Fix commit: not-applicable-before-fix
- Verification: `verified-lane-static` or the lane's existing focused-test/observation basis is recorded in the proof text; no fix is claimed.

## Deferred/Rejected Candidates

The following records are intentionally not in remediation queues. They are not missing classifications: each is either rejected by a lane, merged under a primary row, or deferred as a contract/runtime limitation requiring more evidence.

### Lane-rejected candidates

| Lane rejection ID | Candidate | Reason | Evidence |
| --- | --- | --- | --- |
| `FE-R001` | HeroUI v2 API usage / missing Provider | The repository uses HeroUI v3.2.4; v3 compound components do not require the old Provider pattern. Typecheck, lint, tests, and production build pass. | `frontend/package.json:14-15`; HeroUI v3 docs consulted; `frontend/components/ui.tsx:16-19`. |
| `FE-R002` | Missing `middleware.ts` | Next 16 uses the `proxy.ts` convention; the current file is intentional and type/build checks pass. | `frontend/proxy.ts:6-8,37-39`; Next 16 documentation. |
| `FE-R003` | Findings table cap is silently truncating all results | The findings page explicitly accumulates pages, exposes `serverTotal`, and displays a truncation message/cap. | `frontend/app/findings/page.tsx:232-242, 394-443, 1783-1785`. |
| `FE-R004` | Report summary cap is always mislabeled | The reports page displays `N of M` and a capped-matrix clarifier when the backend supplies the fields. | `frontend/app/reports/page.tsx:215-231, 281, 404`; backend `backend/src/modules/report/routes.ts:305-317,422-449`. |
| `FE-R005` | EvidenceDiff component cannot render hashes/verified data | The shared component supports the fields and existing tests cover correct prop-based rendering. The defect is the route caller dropping fields. | `frontend/components/evidence-diff.tsx:5-17,58-72`; `frontend/components/evidence-diff.test.tsx:7-54`. |
| `FE-R006` | Login demo credentials are always shipped | The block is guarded by `process.env.NODE_ENV !== "production"` and is explicitly documented as a development convenience. | `frontend/app/login/page.tsx:177-186`. |
| `FE-R007` | 401 API bounce loses the current page | `fetchApi` intentionally preserves the path/query in the login `next` parameter; the behavior is a deliberate session-expiry flow. | `frontend/components/api.ts:69-89`; `frontend/proxy.ts:21-32`. |
| `FE-R008` | Disabled action buttons are universally unreachable by keyboard | The findings/remediations wrappers deliberately keep a focusable explanation trigger and the source test locks that pattern; the remaining confirmed issue is duplicate tooltip semantics, not universal absence of a focus target. | `frontend/app/findings/page.tsx:1154-1179`; `frontend/components/disabled-focus.test.ts:6-40`. |
| `FE-R009` | 429 during the browser sweep is a product rate-limit defect | It occurred during rapid automated navigation and the separate authenticated browser continued to work; no normal user flow was shown to trigger it. | Audit limitation recorded in Status and Verification sections. |
| `FE-R010` | Frontend unit pager failure | The earlier 21-file/141-test extended-timeout pass is historical/baselined evidence, not current proof. An earlier post-triage run intermittently hit the default 5-second findings-pager timeout (2026-09-25 local Vitest start 06:58:07); the controlled 15-second run passed. The latest root `npm test` run from `2026-09-25T06:47:14.8504169Z`–`06:52:05.8339012Z` was green (21/21 files, 141/141 tests). The earlier timeout remains intermittent evidence, not a current rejection based only on the old pass. | Historical: `npx vitest run --testTimeout=15000` produced 21/21 files and 141/141 tests. Earlier intermittent: default 5-second timeout; focused control: `npx vitest run components/findings-pager.test.ts --testTimeout=15000 --fileParallelism false`, 1 file/2 tests passed. Latest: `npm test`, green. |
| `BE-R001` | `/api/v1/findings/vulns/list` is swallowed by the earlier `/:id` declaration | Rejected: the authenticated safe read returned 200 with the catalog shape, and `/:id` only matches one path segment. | `backend/src/modules/vuln/routes.ts:534-586,748-760`; live probe recorded in §2 |
| `BE-R002` | Production JSON columns are queried with incompatible substring filters | Rejected as a current backend finding: `backend/src/lib/pg-parity.test.ts` passed and the indexed evidence/task fields are present and used. | `backend/src/lib/pg-parity.test.ts:5-102`; `backend/src/lib/finding-index.ts:82-103`; `backend/src/lib/denormalize.ts:14-70` |
| `BE-R003` | Unauthenticated health is an authorization defect | Rejected as a duplicate/misclassification: health is an intentional liveness surface; readiness/database concerns are assigned to operations `OP-C001`. | `backend/src/main.ts:128-132,361-363`; `OP-C001` |
| `BE-R004` | `VMR_PUBLIC_READ=true` is an accidental auth bypass | Rejected: it is an explicit opt-in read-only mode, documented in the environment contract; the write gate remains enforced. | `backend/src/main.ts:134-143,495-510`; `AGENTS.md` auth contract |
| `BE-R005` | Installer shell metacharacters execute directly | Rejected for the escaping claim: URL shape/newline/script escaping helpers and route tests cover the injection surface. The arbitrary valid origin remains `BE-C001`. | `backend/src/lib/net.ts:118-154`; `backend/src/modules/agent/routes.test.ts:242-276` |
| `BE-R006` | All tenant/device reads are globally unscoped | Rejected as overbroad: `deviceInTenant`, task guards, report ownership, and many list predicates fail closed and have tenant tests. Only the specific unresolved-tenant paths are retained in `BE-C004`. | `backend/src/lib/tenant.ts:55-90`; tenant-window, posture, remediation, and export tests |
| `BE-R007` | The vulnerability catalog must be tenant-filtered | Rejected: the catalog is intentionally tenant-global; findings, not CVE rows, carry tenant ownership. | `backend/src/modules/vuln/routes.ts:748-753`; schema `Vulnerability` has no tenant column |
| `BE-R008` | The inventory 25 MB parser is ordered after the global parser and therefore ineffective | Rejected: the route-specific parser is mounted before the global parser and matches the inventory paths first. | `backend/src/main.ts:102-119` |
| `BE-R009` | Approval/status vocabulary drift is currently confirmed | Rejected: Finding transitions use `lib/statuses.ts`; the observed task `verified` value is a task state, not a Finding status drift. | `backend/src/lib/statuses.ts:15-35`; `backend/src/modules/remediation/finding-status-flow.test.ts` |
| `BE-R010` | Direct report/evidence fallback is itself a proven cross-tenant read in normal DB mode | Rejected as the specific broad claim: the degraded fallback is documented; the confirmed defects are the separately scoped compliance list/persistence and evidence substring filter. | `backend/src/modules/report/routes.ts:11-27,736-764`; `BE-C020`, `BE-C021` |
| `BE-R011` | Worker-owned scan/ingest/GC races should be counted again as backend findings | Rejected to avoid cross-lane duplication: those ownership and retry races are already reserved in the worker report (`WK-C...`); this report keeps route/database boundaries only. | `.superpowers/sdd/2026-09-24-production-readiness-audit/task-7-audit-report.md` |
| `BE-R012` | Any authenticated user can download any offline bundle by SHA and this is a proven confidentiality breach | Rejected absent stronger evidence: the route requires device identity or a write-role JWT and serves content-addressed package bytes; no task/tenant secret disclosure was demonstrated. The auth/revocation source error is retained in `BE-C007`. | `backend/src/modules/remediation/routes.ts:2958-3047,3185-3227`; `backend/src/modules/remediation/offline-fallback.test.ts` |
| `WK-R001` | SLA checker drops the 501st overdue row because of `take:500` | Rejected: the implementation uses an id-ascending keyset loop, not a single capped query, and the existing 501-row test passes | `backend/src/worker/slaChecker.ts:40-58`; `backend/src/worker/slaChecker.test.ts:5-38` |
| `WK-R002` | MSRC's mapped-ID query silently drops references past 20,000 | Rejected as the specific cap claim: the current code queries mapped IDs in 900-item chunks and uses the complete star-ID set; memory/duplicate concerns are separate candidates | `backend/src/worker/msrc-refresh.ts:42-55` |
| `WK-R003` | Offline GC's `take:500` drops live bundle references | Rejected: `referencedBundleShas()` keyset-pages all nonterminal tasks; the test covers referenced/recent/expired selection. The remaining issue is the snapshot/delete TOCTOU (`WK-C012`) | `backend/src/worker/offline-bundle-gc.ts:102-128`; `backend/src/worker/offline-bundle-gc.test.ts:56-110` |
| `WK-R004` | Task-timeout sweep overwrites a concurrent agent result without CAS | Rejected: the claim is inside a transaction and matches id, live status, and `updatedAt`; a result that wins first causes count 0 and suppresses retry/audit side effects | `backend/src/worker/task-timeouts.ts:119-173` |
| `WK-R005` | In-process same-device ingest jobs run concurrently | Rejected for the single-process path: the synchronous per-device Set and active counter prevent the tested overlap; cross-process protection is separately recorded in `WK-C027` | `backend/src/worker/ingest-queue.ts:329-374`; `backend/src/worker/ingest-queue.test.ts:159-202` |
| `WK-R006` | Scan watchdog's null `startedAt`/`lastHeartbeat` predicate silently disables the sweep | Rejected: both columns are non-null in the schemas, the query uses plain age predicates, and a static test explicitly rejects `equals:null` | `backend/src/worker/scan-watchdog.ts:45-58,78-85`; `backend/src/worker/scan-watchdog.test.ts:7-23` |
| `WK-R007` | Lifecycle vendor-pinned rows are overwritten by the feed | Rejected: non-`endoflife.date` sources are skipped and disagreements are recorded; the existing vendor-pin test passes | `backend/src/worker/lifecycle-feed.ts:190-195,275-289`; `backend/src/worker/lifecycle-feed.test.ts:151-181` |
| `WK-R008` | MSRC no-data CVEs are re-fetched forever | Rejected as the primary claim: a `msrc-none` row is included in the `have` set, and the lookup dependency also caches results for 6h. The remaining no-lease/duplicate-write issue is `WK-C018` | `backend/src/worker/msrc-refresh.ts:42-55,88-100`; `backend/src/modules/intel/kb-lookup.ts:270-284` |
| `WK-R009` | NATS is active in the default deployment | Rejected: `isNatsEnabled()` is false unless `NATS_URL` is set, and the optional package is absent by default. The configured-NATS readiness gap is scoped separately as `WK-C022` | `backend/src/lib/nats.ts:22-30,56-67`; `AGENTS.md` NATS contract |
| `WK-R010` | Auto-dispatch core can stomp a cancelled task | Rejected for the normal core path: its dispatch CAS allows only nonterminal states and a lost race returns conflict. The separate doomed-worker post-core update is `WK-C004` | `backend/src/modules/remediation/routes.ts:1993-2024` |
| `WK-R011` | Existing worker tests demonstrate an intermittent failure | The earlier 14-file/56-test directory-form pass is historical/baselined, not current proof. An earlier post-triage `npm test` run (2026-09-25 local Vitest starts 06:52:58/06:58:07) intermittently failed the ingest poison-job test; the focused reproduction at 06:58:53 failed 6/1 with `done` rather than `dead`. The newer root run from `2026-09-25T06:47:14.8504169Z`–`06:52:05.8339012Z` was green (186/186 files, 1,186 passed, 2 skipped). This rejected claim is not a product rejection based only on the old pass. | Historical: `npx vitest run src/worker --fileParallelism false` passed 14 files/56 tests. Earlier intermittent: `npm test`; focused: `npx vitest run src/worker/ingest-queue.test.ts --fileParallelism false` (6 passed, 1 failed). Latest green: `npm test`. |
| `WK-R012` | `trivy-release` runs external sync during Vitest imports | Rejected for the normal test environment: `main.ts` guards the explicit start with `NODE_ENV !== 'test'`, and the worker has no module-level self-start. The production watcher races/verification gaps remain `WK-C023`–`WK-C025` | `backend/src/main.ts:49-50`; `backend/src/worker/trivy-release.ts:280-292` |
| `AG-R001` | Unsigned `run_scan` is an arbitrary command-execution bypass | Rejected as a write/action bypass: without a configured key it is limited to inventory collection; with a key it is signed. Resource/queue consequences remain `AG-C013` and `AG-C015`. | `agent/supervisor/main.go:2468-2488,4673-4684` |
| `AG-R002` | Public CISA/GitHub clients leak the VMR fingerprint header | Rejected: public KEV/download clients deliberately use plain transports rather than `buildTransport`; the confirmed leak is server/failover/redirect in `AG-C007`. | `agent/supervisor/main.go:1161-1179,5707-5714` |
| `AG-R003` | Archive extraction permits arbitrary path traversal | Rejected as the direct traversal claim: tar, ZIP, and manager extraction have root/entry checks. Expansion, atomicity, and partial-publication risks remain `AG-C012`. | `agent/supervisor/main.go:5435-5487,5828-5868`; `agent/supervisor/managers.go:436-463` |
| `AG-R004` | Spaces allowed by `safeShellToken` make package commands injectable | Rejected for the generic package path: Linux interpolation uses `shQuote`, Windows package names reach argv/validated PowerShell strings, and existing tests cover the gate. The missing WUA-specific gate is `AG-C010`. | `agent/supervisor/main.go:1756-1760,4247-4267`; `agent/supervisor/review_fixes_test.go:370-386` |
| `AG-R005` | `reboot` is only a cosmetic frontend alias | Rejected: it is accepted by the backend schema and silently blocked by the agent, so it is a protocol/lifecycle defect in `AG-C015`, not presentation. | `backend/src/modules/remediation/routes.ts:58-68`; `agent/supervisor/main.go:77-88,4661-4663` |
| `AG-R006` | Production offline-bundle origin validation can be bypassed with a foreign URL | Rejected for the configured production deployment: production boot requires `VMR_PUBLIC_URL`/`SERVER_URL`, and server plus agent origin checks reject nonmatching origins. The broader signature/redirect/failover boundary remains `AG-C001`/`AG-C007`. | `backend/src/main.ts:568-575`; `backend/src/modules/remediation/routes.ts:163-195`; `agent/supervisor/main.go:3567-3617` |
| `AG-R007` | Enrollment token is exposed by a replayable GET query | Rejected: the current implementation removed the GET enrollment route and uses POST/body validation. Replay of the remaining POST JWT is confirmed separately as `AG-C004`. | `backend/src/modules/auth/routes.ts:438-454` |
| `AG-R008` | `downloadFileHashed` has no compressed response cap | Rejected: it uses `Content-Length`, a `LimitReader(max+1)`, and a final size check. Expanded archive and unbounded command output are separate findings. | `agent/supervisor/main.go:5777-5825` |
| `AG-R009` | Duplicate/late results can overwrite terminal task state | Rejected: terminal result branches and live-status `updateMany` provide compare-and-set for ordinary remediation tasks. Result authenticity remains `AG-C003`, not absence of CAS. | `backend/src/modules/remediation/routes.ts:2130-2143,2273-2310` |
| `AG-R010` | Re-delivery is harmless because the agent deduplicates task IDs | Rejected: deduplication is bounded and process-local; restart/FIFO eviction can repeat work. That limitation is `AG-C022`. | `agent/supervisor/main.go:4693-4720` |
| `AG-R011` | There is no server package-operation mutex | Rejected as an absolute claim: an advisory mutex exists. Its check-then-dispatch race and missing agent-side lock are retained in `AG-C020`. | `backend/src/modules/remediation/routes.ts:1809-1831` |
| `AG-R012` | Kernel matching still uses unsafe substring comparison | Rejected: the current helper compares parsed version cores/flavors and has positive known-kernel tests. The separate empty-detection fail-open is `AG-C030`. | `agent/supervisor/main.go:922-1018`; `agent/supervisor/kernel_purge_test.go:1-52` |
| `OP-R001` | Current npm audit vulnerabilities from the lockfile | `npm audit --package-lock-only --json` exited 0 with zero advisories. Deprecation metadata alone is not proof of an exploitable vulnerability. | `package-lock.json:414,2420,2478,7498,8501,10259,10312,11513`; audit result recorded above. |
| `OP-R002` | Playwright spec is accidentally executed by Vitest | Frontend and root Vitest configs explicitly exclude the Playwright path; the Playwright config selects it separately. | `frontend/vitest.config.ts:8-12`; root `vitest.config.js:21-32`; `playwright.config.ts:7-17`. |
| `OP-R003` | File-parallel test execution is enabled | All root/backend/frontend configs set `fileParallelism: false`, and the approved plan requires that setting. | `vitest.config.js:3-7`; `backend/vitest.config.js:17-20`; `frontend/vitest.config.ts:3-7`. |
| `OP-R004` | Root lockfile is missing declared workspace dependencies | Programmatic manifest-to-lock comparison and `npm ls` found no missing direct package. | `package-lock.json:1-68,13576-13579`; `npm ls --depth=0 --json` exit 0. |
| `OP-R005` | Tracked `agent/dist` metadata is an accidental generated-artifact leak | The two tracked files are small mirror metadata records; the directory is ignored for binaries and generated payloads. No secret or binary was exposed. | `agent/dist/posture/posture-meta.json:1-10`; `agent/dist/trivy/trivy-meta.json:1-4`; `.gitignore:17`. |
| `OP-R006` | NATS delivery is silently active without explicit configuration | A conditional transport exists and is called by the command bus and dispatch paths, but `NATS_URL` is empty by default, so the transport is inactive in the default deployment; the evidence does not show an unconditional active delivery path. | `backend/src/lib/nats.ts:22-30,56-102,109-139`; `backend/src/worker/command-bus.ts:20-77`; `backend/src/modules/remediation/routes.ts:2058-2069`; `backend/src/modules/scan/routes.ts:111-117`; `backend/package.json:32`; `docker-compose.yml:30-34`. |
| `OP-R007` | PowerShell 5.1 cannot parse the lane scripts | All seven scripts parsed successfully with the available PowerShell parser. Encoding concerns remain an operational consideration but lacked a reproducible corruption proof. | Read-only parser check; script paths listed in the brief. |
| `OP-R008` | Backup pre-migration copy is itself a confirmed data-loss defect | The launcher explicitly documents the copy as non-fatal; the confirmed issues are the broken `-WhatIf` path, divergent retention, and in-place restore semantics. | `run-windows.ps1:64-80`; `docs/install.md:24`; OP-C015/OP-C016. |
| `OP-R009` | Anonymous Docker volumes definitely serve stale builds | The volume declarations create a credible risk, but Docker was unavailable and no container lifecycle proof was performed. | `docker-compose.yml:88-104`; follow-up only. |
| `OP-R010` | `cache=memory` in `/health` proves the database is down | The cache field describes Redis/token/rate-limit cache, not the Prisma database. The confirmed issue is that health has no DB/readiness field, not that the current service is database-down. | `backend/src/main.ts:128-131`; `backend/src/lib/cache.ts:1-12,142-144`. |
| `OP-R011` | BE-001 is an operations finding | BE-001 is already a backend audit-chain timeout/performance finding. This lane did not duplicate it; OP-C014 concerns verifier correctness/exit semantics. | [BE-001 evidence block](#be-001-evidence-block); `backend/src/modules/audit/chain.test.ts:25-41,57-59`. |
| `OP-R012` | BE-002 is a new operations finding | BE-002 already owns ignored `dev.db`/MSU fixture hermeticity. OP-C006 references that root cause for CI provisioning but does not count it again. | [BE-002 evidence block](#be-002-evidence-block); `backend/tests/global-setup-isolated-db.mjs:19-49`. |

Lane-rejected count: **58** (frontend 10, backend 12, workers 12, agent 12, operations 12).

### Frontend questions and non-promoted observations

The six frontend questions remain follow-up questions rather than findings: reports-period product intent, async settings default value, chart keyboard alternatives, broader cron grammar, explicit posture route role policy, and browser console coverage under the rate-limited sweep. Each has a stated next evidence need in `2026-09-24-frontend.md`; none enters a queue.

### Task 6 parked contradiction register

Task 6's final review produced documentation-consistency corrections, not a complete semantic guarantee. The current claims below are deliberately honest; historical `PASS` rows remain historical and are not used as current proof.

| Review record | Current disposition | Reason/evidence needed |
| --- | --- | --- |
| `T6-R5-01` bulk-create unresolved caller tenant | Confirmed as `BE-031` | Reachable route source proves the skipped ownership comparison and default/finding-tenant stamping. |
| `T6-R5-02` fallback-resolve creates no task | Rejected as a defect; contract clarification retained | The route intentionally returns bundle params and can return 502; confirm product intent only if task creation is expected. |
| `T6-R5-03` verify response after guarded update | Confirmed as existing `BE-029` | Direct response/update-count contradiction is in the backend evidence block. |
| `T6-R5-04` lifecycle evaluate mixed persistence | Confirmed as `BE-032` | Direct source proves the read wrapper ends before evaluator writes. |
| `T6-R5-05` MSRC DB-unavailable zero success | Confirmed as existing `BE-030` | Direct route/worker source and available focused-test ownership are recorded. |
| `T6-R5-06` KB fetch waits before 202 | Confirmed as `BE-034` | Direct route and job-promise source proves the synchronous contract; next evidence is a delayed fake-download test. |
| `T6-R5-07` MSU upload is filesystem-only | Rejected as a defect; contract clarification retained | The route is intentionally a verified filesystem/catalog operation; no missing Prisma write is inferred. |
| `T6-R5-08` Trivy check is mixed persistence | Covered by `WK-023`–`WK-025` and the cross-lane resource boundary | No new ID; worker mirror ownership and error handling remain the fix boundary. |
| `T6-R5-09` enrollment validation is stateless | Rejected as a defect | Stateless JWT verification is the intended validation contract. |
| `T6-R5-10` users create is direct Prisma | Rejected as a defect | Direct creation plus best-effort audit is documented behavior; last-admin/session concerns remain covered separately. |
| `T6-R4-01` evidence ownership synthetic fallback | Confirmed as `BE-033` | Direct report-route fallback reaches read/write without tenant proof when the DB is unavailable. |
| `T6-R4-02` compatibility `/agents` identity map | Rejected as a defect; corrected documentation | The method-sensitive map is intentional and now explicitly recorded. |
| `T6-R2-01` retry/verify body and status wording | Rejected as a defect; historical wording corrected | The handlers derive state from stored rows and do not read the disputed body fields. |
| `T6-R2-02` bulk per-item error status wording | Rejected as a defect; contract clarification retained | The endpoint intentionally returns aggregate HTTP 200 with per-item result data. |
| `T6-R2-03` enrollment IP guard omission | Rejected as a defect; corrected documentation | The route-local guard and 429 response are present. |
| `T6-R2-04` logout/role descriptions | Rejected as defects; corrected documentation | Explicit exemptions and route roles were verified in source. |
| `T6-R2-05` reject transition CAS gap | Confirmed as existing `BE-015` | The route still performs eligibility check followed by unconditional update. |
| `T6-R2-06` null lifecycle tenant predicates | Confirmed as existing `BE-006` | Conditional unscoped predicates are directly visible in the route/checklist. |

The 146-row appendix and 67-write classification are retained as detailed documentation inventories. They are not claimed as a complete semantic proof of every production route; the structural/citation checks prove structure and bounds only. The remaining route/auth/fallback concerns are either represented above or explicitly deferred here.

## Runtime and Audit Limitations

- The configured Playwright browser download timed out; required revision `1243` was unavailable, so the configured Playwright suite did not execute. An alternate Chromium matrix is evidence only, not configured-suite success.
- The deterministic E2E retry exited 0 with stdout `36 passed, 0 failed`, but stderr recorded a timed-out scan trigger and two null-array dereferences; the 36/0 result is not treated as unqualified green.
- The authorized live scan reached terminal `failed`; no second scan was requested and no manual remediation was issued.
- No cross-tenant live isolation probe was performed. Static tenant proofs and the existing default-tenant reads are not a claim of dynamic two-tenant validation.
- Worker runtime logs/stdout were unavailable in the worktree; absence of log lines is not evidence of healthy workers.
- Docker/Compose was unavailable for lifecycle execution; Docker-related findings remain static configuration findings, and anonymous-volume behavior remains unproven.
- Hostile redirect, forged result, malicious archive, WUA injection, reboot, EST rotation, service-stop, and destructive remediation scenarios were not run live. Their P0/P1 status is based on direct reachable static proof and focused tests where available.

## Remediation Queues

| Queue | Finding IDs | Count | Promotion rule |
| --- | --- | ---: | --- |
| P0 | `BE-003`, `AG-001`, `AG-002`, `AG-003`, `AG-007`, `AG-030` | 6 | Begin before lower severities. |
| P1 | `BE-002`, `FE-001`, `FE-002`, `FE-003`, `FE-004`, `FE-005`, `BE-004`, `BE-005`, `BE-006`, `BE-007`, `BE-008`, `BE-009`, `BE-010`, `BE-011`, `BE-012`, `BE-013`, `BE-014`, `BE-015`, `BE-016`, `BE-017`, `BE-018`, `BE-019`, `BE-020`, `BE-021`, `BE-022`, `BE-023`, `BE-024`, `BE-027`, `BE-028`, `BE-029`, `BE-030`, `WK-002`, `WK-003`, `WK-004`, `WK-005`, `WK-006`, `WK-007`, `WK-008`, `WK-011`, `WK-012`, `WK-013`, `WK-023`, `WK-025`, `AG-004`, `AG-005`, `AG-009`, `AG-010`, `AG-011`, `AG-012`, `AG-013`, `AG-014`, `AG-015`, `AG-016`, `AG-017`, `AG-018`, `AG-019`, `AG-020`, `AG-021`, `AG-022`, `AG-023`, `AG-025`, `AG-027`, `AG-028`, `AG-029`, `OP-002`, `OP-003`, `OP-004`, `OP-005`, `OP-007`, `OP-008`, `OP-012`, `OP-013`, `OP-014`, `OP-016`, `BE-031`, `BE-032`, `BE-033` | 77 | Resolve only after higher queues are clear. |
| P2 | `BE-001`, `FE-006`, `FE-007`, `FE-008`, `FE-009`, `FE-010`, `FE-011`, `FE-012`, `FE-013`, `FE-014`, `FE-015`, `FE-016`, `FE-017`, `FE-018`, `FE-019`, `FE-020`, `FE-021`, `FE-022`, `FE-023`, `FE-024`, `BE-025`, `BE-026`, `WK-009`, `WK-010`, `WK-014`, `WK-015`, `WK-016`, `WK-017`, `WK-018`, `WK-019`, `WK-020`, `WK-021`, `WK-022`, `WK-024`, `WK-026`, `WK-027`, `AG-024`, `AG-026`, `OP-009`, `OP-010`, `OP-011`, `OP-015`, `OP-017`, `OP-018`, `OP-019`, `OP-020`, `BE-034` | 47 | Resolve after P1 is clear. |
| P3 | `OP-021` | 1 | Resolve after P2 is clear. |

Every queue member is a confirmed canonical row with an evidence block. Deferred and rejected records do not appear in queues.

## Triage Decisions

1. Baseline `BE-001` and `BE-002` remain confirmed/open. `BE-002` is raised to P1 only because the operations lane adds a CI/E2E release-gate consequence; its original hermeticity evidence is preserved.
2. Lane IDs are normalized one-for-one except for the explicit root-cause merges in `Cross-Lane Duplicates`. A merged alias is never assigned a second canonical ID and its full evidence remains linked.
3. Backend review-only contradictions are assigned `BE-031`–`BE-034`; documentation-only corrections are explicitly rejected/deferred rather than promoted.
4. `RT-C001` is merged into `OP-012` because the demonstrated root cause is the E2E script's false success accounting. Cleanup that actually passed remains evidence for `OP-013`, not a second RT ID.
5. P0/P1 promotion requires reachable static proof or a safe probe/focused existing test. No candidate is promoted solely because a lane called it confirmed; conditional deployment risks remain scoped in the proof and blast-radius fields.
6. Severity is based on the approved definitions: security, wrong remediation, data integrity, and silent state transitions outweigh visual inconsistency; operational fragility and documentation drift remain P2/P3.
7. Current Task 6 route/write inventory results are structural/citation evidence, not a claim of complete semantic coverage. Stale historical `PASS` rows are labeled historical/superseded.

## Follow-up Plan Inputs

This is an ordered input list for the later remediation-plan task, not an implementation plan and not authorization to change source.

1. **P0 containment and identity boundary:** `BE-003`, `AG-001`, `AG-002`, `AG-003`, `AG-007`, `AG-030`; establish signed/allow-listed origin and command/artifact identity before any fleet rollout. `AG-001` is a P0/cross-cutting command-contract dependency, not a P1 queue member. Verification prerequisites include disposable hostile probes and explicit authorization boundaries.
2. **P1 security and tenant foundations:** `BE-002`, `BE-004`, `BE-005`, `BE-006`, `BE-007`, `BE-008`, `BE-009`, `BE-010`, `BE-011`, `BE-012`, `BE-031`, `BE-033`, `AG-004`, `AG-005`, `AG-009`, `AG-010`, `AG-011`, `AG-012`, `AG-015`, `AG-025`, `OP-002`, `OP-003`, `OP-004`, `OP-007`, `OP-008`; preserve tenant, identity, persistence, and deployment preconditions before state-changing remediation.
3. **P1 remediation/state correctness:** `BE-012`, `BE-013`, `BE-014`, `BE-015`, `BE-016`, `BE-017`, `BE-018`, `BE-019`, `BE-020`, `BE-021`, `BE-022`, `BE-024`, `BE-027`, `BE-028`, `BE-029`, `BE-030`, `BE-032`, `WK-002`–`WK-008`, `WK-011`–`WK-013`, `WK-023`, `WK-025`, `AG-014`, `AG-016`–`AG-023`, `AG-027`–`AG-029`, `OP-005`, `OP-012`, `OP-013`, `OP-014`, `OP-016`; sequence durable claims/CAS, truthful failure responses, timeout/lease handling, and atomic publication before UI polish. Merged `OP-C001`/`OP-C006` evidence is carried by `BE-012`/`BE-002`.
4. **P2 reliability and consistency:** `BE-001`, `BE-025`, `BE-026`, `BE-034`, `FE-006`–`FE-024`, `WK-009`, `WK-010`, `WK-014`–`WK-022`, `WK-024`, `WK-026`, `WK-027`, `AG-024`, `AG-026`, `OP-009`–`OP-011`, `OP-015`, `OP-017`–`OP-020`; use focused resource, accessibility, UI contract, and operational tests.
5. **P3 documentation:** `OP-021`; update toolchain, route-count, seed, command, and conditional-NATS contracts together with a consistency check.
6. **Final gate inputs:** clean ignored-fixture provisioning, configured Playwright browser availability, honest E2E stderr accounting, two-tenant live isolation, worker log capture, and Docker lifecycle evidence must be obtained before claiming the campaign complete.

## Verification Log

### Historical evidence retained

The Task 1–10 records remain in the lane reports and Git history. The key historical outcomes are preserved here: Task 2 backend typecheck/build and hydrated full suite passed; the pre-hydration fixture run failed; the large-chain run timed out before a later pass; Task 3 frontend gates passed with warnings; Task 4 Go/build/health/device reads passed; Task 5 browser/static lane produced 24 candidates; Task 6 structural checks passed while semantic completeness remained parked; Task 7 worker suite passed 14 files/56 tests; Task 8 Go suite/vet/builds passed; Task 9 operations checks were static because Docker was unavailable; Task 10 runtime evidence is partial with the limitations above.

Historical Task 6 `PASS` rows and earlier allocator values are superseded for current triage. They are not current proof of complete route semantics.

### Task 11 verification

The current Task 11 validation, including this documentation-only review fix, was run from the worktree root against the seven permitted audit documents. The final synchronization commit changes three of those seven documents (canonical ledger, frontend, and workers); the results below are the exact captured results, and line-ending normalization warnings from Git are not whitespace errors.

| Check | Command | Exact result |
| --- | --- | --- |
| Structure, queues, dispositions, citations | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task11_check.py` | `STRUCTURE=PASS ROWS=131 BLOCKS=131 QUEUES=131 DISPOSITIONS=131 REJECTED=58`; `CITATIONS=PASS FILES=144 RANGES=3114 BRACKET_PATH=PASS` |
| Markdown table shape | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task11_table_check.py` | `TABLE_CHECK=PASS` (9/6/13/5/4/3/6 tables in ledger/frontend/backend/workers/agent/operations/runtime) |
| Candidate and ID-reference consistency | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task11_id_check.py` | `ID_REFERENCES=PASS CANDIDATES=131 CANONICAL=131 BE_OFFSET=+2 MERGES=6 MERGED_DISPOSITIONS=6 TASK6_REFERENCES=8` |
| Placeholder-marker scan | PowerShell `Select-String` over the seven changed documents | `FORBIDDEN_MARKERS=PASS` |
| Whitespace | `git diff --check` | `DIFF_CHECK=PASS`; no whitespace errors, with only expected LF/CRLF normalization warnings |
| Historical cumulative review-fix scope (`94cbc65`) | `git diff --name-only` compared with the seven permitted audit paths | `ALLOWED_SCOPE=PASS CHANGED=4 ALLOWED=7` (historical) |
| Fix-round-1 re-review scope (`3a0beec`) | `git diff-tree --no-commit-id --name-only -r 3a0beec` | `ALLOWED_SCOPE=PASS CHANGED=1 ALLOWED=7` (one canonical ledger file) |
| Final synchronization scope (current round) | permitted-document scope check before commit | `ALLOWED_SCOPE=PASS CHANGED=3 ALLOWED=7` (canonical ledger, frontend, workers) |
| Review-fix semantics | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task11_fix_check.py` | `FIX_SEMANTICS=PASS MERGED_DISPOSITIONS=6 CONFIRMED_DISPOSITIONS=125 STABLE_LINKS=4 AG001_P0_ONLY=1 STALE_REJECTIONS=0 SCOPE=CANONICAL_LEDGER+FRONTEND+WORKERS` |
| Historical intermittent workspace regression observation | `npm test` from the repository root (earlier captured run; local Vitest starts 06:52:58/06:58:07) | `EXIT 1`; backend: 185 files passed, 1 failed (186 total); 1,185 tests passed, 1 failed, 2 skipped (1,188 total); frontend: 20 files passed, 1 failed (21 total); 140 tests passed, 1 failed (141 total). Backend failure: `src/worker/ingest-queue.test.ts` poison-job dead-letter assertion; frontend failure: `components/findings-pager.test.ts` default 5-second timeout. |
| Latest workspace regression observation | `npm test` from `2026-09-25T06:47:14.8504169Z` through `2026-09-25T06:52:05.8339012Z` | `EXIT 0`; backend: 186 files passed (186 total); 1,186 tests passed, 2 skipped (1,188 total); frontend: 21 files passed (21 total); 141 tests passed. |
| Historical backend focused reproduction | `npx vitest run src/worker/ingest-queue.test.ts --fileParallelism false` from `backend/` (2026-09-25 local start 06:58:53) | `EXIT 1`; 6 passed, 1 failed; the same poison-job assertion received `done` instead of `dead`. |
| Historical frontend extended-timeout control | `npx vitest run components/findings-pager.test.ts --testTimeout=15000 --fileParallelism false` from `frontend/` (2026-09-25 local start 06:59:17) | `EXIT 0`; 1 file and 2 tests passed. |

The earlier root regression/timeout runs are retained as intermittent historical evidence. The latest root `npm test` run is green with the exact timestamp and counts above; the earlier poison-job failure and frontend timeout remain reproducibility evidence, not current non-green status. The final synchronization changes the canonical ledger, frontend audit, and workers audit only; no source or test file was modified. Historical Task 1–10 execution results and the runtime limitations remain recorded above and in the lane reports. The final commit hash and post-commit checks are recorded in `.superpowers/sdd/2026-09-24-production-readiness-audit/task-11-report.md`.

## Report Handoff

- Canonical ledger: `docs/audits/2026-09-24-production-readiness-findings.md`
- Lane evidence: `docs/audits/2026-09-24-baseline.md`, `2026-09-24-frontend.md`, `2026-09-24-backend.md`, `2026-09-24-workers.md`, `2026-09-24-agent.md`, `2026-09-24-operations.md`, `2026-09-24-runtime.md`
- Task report: `.superpowers/sdd/2026-09-24-production-readiness-audit/task-11-report.md`
