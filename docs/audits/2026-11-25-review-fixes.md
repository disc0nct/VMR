# Review findings — fix ledger (2026-11-25)

## Scope and execution mode

- **Trigger:** "activate the fixing protocol" against the 20-row codebase review delivered earlier the same day.
- **Mode:** direct, sequential work in the main agent for the coupled cluster, plus one independent read-only QA subagent at the end.
  - Why not parallel subagents per finding: every fix touched the same contracts (`lib/statuses.ts` / `lib/finding-due.ts`, the audit vocabulary, the triage path). Splitting them would have produced conflicting edits to `vuln/routes.ts`, `auto-verify.ts`, `slaChecker.ts` and `findings/page.tsx`. Only the final review was delegated.
- **Baseline:** backend 369 files / 3,270 passed + 5 skipped; frontend 79 / 1,129; Go green; documentation contract 23/23; Windows lifecycle contract 16/16.
- **Database:** no schema change was needed — `Finding.dismissedUntil` already existed in both Prisma schemas. Both dialects remain untouched.

## Findings ledger

| ID | Severity | Status | Files changed | Notes |
|---|---|---|---|---|
| F-01 KEV urgency disconnected from overdue | High | **Fixed** | `backend/src/lib/finding-due.ts` (new), `modules/vuln/routes.ts`, `modules/report/routes.ts`, `worker/slaChecker.ts`, `frontend/app/findings/page.tsx` | One derivation: effective due = earlier of `slaDue` and CISA `kevDueDate`; settled rows excluded. Stats, scoped stats, report `fleet.overdue`, `nextKev`, the SLA sweep and the UI now use it. Live: `stats.overdue` 0 → **120**, `fleet.overdue=120`, `nextKev.effectiveDue=2021-11-17`, UI header "120 overdue" + "KEV OVERDUE" badges. |
| F-02 weak/alias match auto-remediated; success task vs failed finding | Critical | **Fixed** | `agent/supervisor/main.go`, `pkg_candidate_test.go`, `backend/src/lib/auto-verify.ts`, `modules/remediation/routes.ts`, `lib/failure-diagnosis.ts`, `frontend/app/remediations/page.tsx`, matching tests | The review's proposed `matchedAlias` gate was rejected: that flag is set on every correlation row. Instead the agent now reports `apt-cache policy` as structured `pkgPreflight`; the backend owns one dialect-aware `candidateVerdict`. A candidate below target with installed==candidate parks the task `verify_failed` on the result itself, fails the finding with audits, and blocks the next dispatch with `409 CANDIDATE_BELOW_TARGET` + fixPath (6h fact TTL, installed-identity guard, old agents fail open). Final QA tightened provenance: only a non-dry-run device execution whose durable receipt stores the exact preflight, signature and exit code may supply a fact; operator-claimed, dry-run and simulated facts are ignored at ingest, dispatch, manual verify and auto-verify. A completed inventory scan after `observedAt` retires the fact; a heartbeat does not. Replay recovery compares Date instants correctly. |
| F-03 automatic transitions not audited | High | **Fixed** | `modules/inventory/routes.ts`, `lib/auto-verify.ts` | Added `finding.reopened` (actor `system`, prior status, package/installed/risk) and `finding.auto_resolved` / `finding.auto_failed` (actor `system`, method, prior status, task/CVE/versions). Live reopen proof is the extended `verify-reopen-loop.test.ts`. |
| F-04 no expiry for risk acceptance/dismissal | High | **Fixed** | `modules/vuln/routes.ts`, `worker/exception-expiry.ts` (new), `main.ts`, `frontend/app/findings/page.tsx` | Triage persists `dismissedUntil` (validated future date, only for `dismissed`/`risk_accepted`), clears it on every other status, and audits it. A 15-minute worker reopens expired decisions with `finding.exception_expired`. Live UI round-trip saved `2026-12-20T23:59:59.999Z`; past date → 400; reopen clears it. |
| F-05 no `mitigated` CVE state | High | **Fixed** | `lib/statuses.ts`, `modules/vuln/routes.ts`, `worker/exception-expiry.ts`, findings UI | `mitigated` is evidenced (control type + reference + optional review date), Operator+, NOT settled and NOT fixed; automation cannot create/demote it, but a real fix may resolve it. Expiry returns it to open and audits `finding.mitigation_expired`. |
| F-06 no owner/assignee | High | **Fixed (individual)** | `prisma/schema.{sqlite,}.prisma`, migration `20261125191123_finding_assignee_mitigation`, `vuln/routes.ts`, findings UI | `Finding.assigneeId` (same-tenant user, Analyst+), single/bulk assign, unassign, `assigneeId=unassigned` filter, audited `finding.assigned`, CAS on `expectedStatus`. Team/queue ownership remains a later decision. |
| F-07 ticketing one-way / demo ticket id | High | **Implemented (two-way core)** | `backend/src/modules/integration/ticketing-links.ts`, `backend/src/modules/integration/ticketing-actions.ts`, `backend/src/modules/integration/routes.ts`, `backend/src/modules/integration/dispatcher.ts`, `backend/src/lib/integration-credentials.ts`, migrations `20261127002000_ticket_links`, 8 authored tests, `docs/decisions/2026-11-27-ticketing-links.md` | Ticket creation no longer mints a ticket id (BE-045/BE-047). Added a durable `TicketLink` per `(finding, provider)` created only from a provider-issued key, with idempotent retries and a conflict on a different key; outbound comment/close through the pinned SSRF dialer (Jira close requires a configured transition id); and a pre-auth inbound webhook authenticated by HMAC over the exact raw body, idempotent by delivery id, which updates the link state only and never the finding lifecycle. GLPI two-way and automatic finding transitions remain out of scope by decision. |
| F-08 stub delivery counted as notified | High | **Fixed** | `worker/slaChecker.ts` | `dispatch()` results are classified: `delivered` = non-stub ok, `simulated` = stub ok, `channels` = results. The `sla.overdue` audit now carries `notified`, `delivered`, `simulated`, `channels`, `kevOverdue`. Live audit: `notified:120, delivered:0, simulated:1, kevOverdue:120` — the demo webhook is no longer reported as a human notification. |
| F-09 duplicate task creation | High | **False positive** | — | Re-probed live: `POST /remediations` for a finding with an open task returns **409 `DUPLICATE_OPEN_TASK`** naming the existing task. The guard is `lib/remediation-dedupe.ts` + `createTaskGuarded` inside the create transaction. The campaign's extra task must have targeted a finding whose prior task was terminal (allowed by design: a failed task may be retried). No change made. |
| F-10 full-chain verify / capped totals at scale | High | **Service integrated (supplemental); sealed-prefix content still limited** | `backend/src/lib/audit-checkpoint.ts`, `backend/src/lib/audit-checkpoint-verify.ts`, `backend/src/lib/audit-checkpoint-store.ts`, `backend/src/worker/audit-checkpoint.ts`, `backend/src/modules/audit/routes.ts`, `backend/prisma/migrations/20261127001000_audit_checkpoints`, `backend/src/lib/pki.ts`, `backend/scripts/create-audit-checkpoint-keyring.ts`, 43 authored tests, `docs/decisions/2026-11-25-audit-checkpoints.md` | Capped totals were already labelled. Signed v1 prefix/tail checkpoint core, dedicated active/retired Ed25519 keyring, UTC window planner, and Prisma-free verifier are implemented. Final QA proved the v1 verifier cannot detect an in-place edit to a sealed event body when row count and boundary head remain unchanged. Every result now exposes `verificationScope`, `sealedPrefixContentVerified:false` and `SEALED_PREFIX_CONTENT_NOT_VERIFIED`; checkpoint verification is supplemental and never replaces the authoritative full-chain `/audit/verify`. Schema, twin PostgreSQL migration, reader adapter, service/worker, routes, and the one-time keyring provisioning script are now implemented and tested; a real sealed-content integrity design (for example Merkle inclusion proofs) remains. |
| F-11 launcher reports `UP (PID 0)` | High | **Fixed** | `scripts/rebuild.ps1` | A 200 with an unresolvable listener PID is now a RETRY, not success; after the budget it fails with “refusing to claim a restart it cannot attribute”. Live rebuild printed that retry and then `UP (... PID 23760)` / `UP (... PID 33732)`. |
| F-12 no optimistic concurrency on triage | Medium | **Fixed** | `modules/vuln/routes.ts`, `frontend/app/findings/page.tsx` | Optional `expectedStatus` compare-and-set inside the durable transaction; a stale tab gets **409 `CONFLICT`** with current status and the UI reloads. Live: second triage with the stale status → 409. |
| F-13 in-memory rate limiting / unwired NATS | Medium | **Fixed** | `backend/src/worker/command-bus.ts`, `backend/src/lib/realtime.ts`, `docker-compose.yml`, `setup-onprem.sh`, `backend/package.json`, `package-lock.json`, current docs + decision record | NATS is removed. Local long-poll delivery is authoritative; Redis is the optional second hop and the existing rate limiter already uses Redis when `REDIS_URL` is set. The verdict is exactly `{delivered,outcome}` with `local-delivered|local-queued`; installer upgrades remove legacy env wiring and orphan containers. |
| F-14 integration secrets not encrypted at rest | High | **Fixed** | `backend/src/lib/secret-box.ts` (new), `backend/src/lib/integration-credentials.ts` (new), `backend/src/lib/vault.ts`, `backend/src/modules/settings/routes.ts`, integration adapters/dispatcher, `docs/decisions/2026-11-25-secret-key-hierarchy.md` | Versioned AES-256-GCM envelopes, fresh per-secret DEKs, row-key/kid AAD, key ring, legacy read compatibility, CAS keyset rewrap, deletion/cache invalidation, and decision record were already implemented. The adapter/settings migration now routes Jira, ServiceNow, AWX, Wazuh/SIEM, Tactical, OCS, GLPI, Grafana, and webhook credentials through `integration:<provider>:<field>` vault rows (environment remains the explicit fallback). `GET/PUT /settings/integrations` exposes metadata and audited SuperAdmin writes without plaintext; `POST /settings/vault/rotate` is the authenticated rewrap entry point. Writes/clears commit the vault mutation and audit in one transaction. Residual: the per-key lock is process-local, and KMS/HSM is out of scope. |
| F-15 no container/cloud asset sources | Medium | **Needs decision** | — | XL product scope; the review's recommendation (first-class sources with rebuild/IaC actions) is a roadmap item, not a fix. |
| F-16 no scheduled reports | Medium | **Implemented** | `backend/src/modules/report/schedule.ts`, `backend/src/worker/report-scheduler.ts`, `backend/src/lib/smtp.ts`, `backend/src/modules/report/routes.ts`, `backend/src/lib/integration-credentials.ts`, migration `20261128001000_report_schedules`, 14 authored tests, `docs/decisions/2026-11-28-scheduled-report-delivery.md` | Per-tenant `ReportSchedule` (daily/weekly, UTC hour, period, recipients) driven by `lastRunAt`; SMTP transport through the encrypted integration registry with STARTTLS/implicit TLS and AUTH PLAIN; the period-contract summary is rendered as text+HTML. `delivered` is only claimed after the relay's DATA 2xx; a failure is recorded and retried at the next cadence. `GET/PUT /reports/schedule`, `POST /schedule/test`, `POST /schedule/run` are SuperAdmin/TenantAdmin except the read. No attachments and no OAuth relays (documented). |
| F-17 snapshot preflight absent | Medium | **Fixed (unit)** | `agent/supervisor/main.go`, `snapshot_preflight_test.go` | LVM path queries `lvs`/`vgs` and refuses `lvcreate` when free bytes < 2 GiB + 20% headroom, with `preflight=insufficient-vg-free`, `freeBytes`, `requiredBytes`, exit 5. Fails OPEN on unparseable output. Proven by Go test; **not deployed to the lab VMs** (their agent binaries are older), so no live exit-5 replay. |
| F-18 oversized modules | Medium | **Fixed** | `backend/src/modules/integration/ticketing-routes.ts`, `backend/src/modules/report/summary.ts`, `backend/src/modules/remediation/command.ts`, `backend/src/modules/remediation/candidate.ts`, `backend/src/modules/remediation/package-gates.ts`, `backend/src/modules/remediation/task-store.ts`, `backend/src/modules/remediation/task-support.ts`, `backend/src/modules/remediation/task-memory.ts`, `backend/src/modules/remediation/offline-contract.ts`, `backend/src/modules/remediation/dispatch.ts`, `backend/src/modules/inventory/ingest.ts`, `backend/src/modules/inventory/auto-remediate.ts`, `backend/src/modules/inventory/fallback-store.ts`, `backend/src/modules/inventory/device-management.ts`, `backend/src/modules/remediation/agent-routes.ts`, `backend/src/modules/remediation/agent-result-routes.ts`, `backend/src/modules/remediation/agent-verify-routes.ts`, `backend/src/modules/remediation/agent-offline-routes.ts`, `backend/src/modules/remediation/task-routes.ts`, `backend/src/modules/remediation/task-helpers.ts`, `docs/superpowers/plans/2026-11-28-module-splits.md` | The staged plan's six stages shipped. Stage 1 moved the F-07 ticketing surface into its own router (integration 1,180 → ~920), stage 2 moved `computeSummaryData` and helpers into `report/summary.ts` (report 1,745 → ~1,165), stage 3 moved the remediation command-envelope cluster into `remediation/command.ts` (5,983 → ~5,872), stage 4 moved the candidate-availability gate into `remediation/candidate.ts` (5,872 → ~5,780), stage 5 moved the pre-dispatch gate stack, task store/effects, leaf helpers, offline URL contract and `dispatchTaskCore` itself (remediation 5,783 → 4,341), and stage 6 moved the inventory ingest pipeline, auto-remediation trigger and fallback stores (inventory 4,017 → 2,226). URLs, tenant predicates, caps, signatures, redaction, transaction boundaries, route order and the memory-store identity are unchanged; every stage landed with the full backend gate (404 files / 3,505 tests). **Stages 7–10:** inventory device lifecycle/heartbeat/self-update into `inventory/device-management.ts` (inventory routes 2,226 → 1,017); the remediation agent lifecycle into `agent-result-routes.ts`/`agent-verify-routes.ts`/`agent-offline-routes.ts`; and the task lifecycle into `task-routes.ts` plus the shared contracts in `task-helpers.ts` (remediation routes 4,341 → 679). Every route module is now under the 1,500-line ceiling, and every stage landed with the full backend gate (404 files / 3,505 tests). |
| F-19 launcher process ownership / post-rebuild death | High | **Fixed (observed defect)** | `scripts/rebuild.ps1` | The `UP (PID 0)` evidence is fixed. The “both processes were dead minutes later” root cause was not reproducible in this run; the honest fix is the readiness attribution above plus monitoring/HA (F-10/F-13), not a guess. |
| F-20 composite closure-trust finding | Critical | **Fixed** | as F-01/F-02/F-03/F-05/F-06; `backend/src/modules/inventory/auto-remediate.ts`, `backend/src/modules/inventory/ingest.ts`, `backend/src/worker/auto-dispatch.ts`, `backend/src/modules/inventory/auto-remediate-open-status.test.ts`, `backend/src/worker/auto-dispatch.test.ts`, `docs/decisions/2026-11-29-weak-match-auto-remediation.md` | KEV urgency, no-op task state and audited automatic transitions are fixed; the mitigated state and individual ownership shipped in F-05/F-06. Weak/alias auto-remediation is now gated by finding source: correlation-only findings require analyst confirmation (ingest audits `window:'weak-match'`, backlog counts them blocked), while scanner-confirmed trivy findings retain the automatic path. The frontend already labels matched-alias evidence "weak match — confirm before remediating". |

## Independent QA pass

A read-only subagent reviewed the whole diff and found no critical defect, but nine major correctness/performance issues in the new code. All were fixed before the final verification:

| # | Issue | Fix |
|---|---|---|
| M1 | The two SLA/KEV walks append in walk order, so the 500-row notify cap would drop every KEV-only row behind the SLA rows. | `overdue` is sorted by effective deadline (id tiebreak) before the cap. |
| M2 | `nextKev` is selected by the union, but the dashboard countdown still rendered `slaDue` (which can be null → 1970). | `nextKev.effectiveDue` is returned and `KevCountdown` prefers it, sorts on it, labels it "Due", and renders an explicit "no deadline" state instead of epoch. |
| M3 | `finding.auto_resolved` hardcoded `before: {status:'open'}` although the resolver closes five statuses. | The resolver selects `status` and records the real prior value. |
| M4 | Auto-closure updated by id alone, so an operator decision made during the pass could be overwritten (and mis-audited). | Both resolvers use a status compare-and-set and audit only the winner. |
| M5 | `expectedStatus` was find-then-update: atomic by accident on SQLite, racy on Postgres READ COMMITTED. | The status predicate is now on the `updateMany` itself; the loser gets the 409 from the database. |
| M6 | A date-only `dismissedUntil` expired at 00:00Z on the chosen day. | Date-only values are normalised to 23:59:59.999Z, matching the existing `firstTo` convention. |
| M7 | Settled KEV rows still displayed “KEV OVERDUE”. | The badge derives from the server's `overdue` + `overdueSource`, which exclude settled rows. |
| M8 | The sweep audit wrote `notified: slice.length` even when dispatch failed or no channel existed. | The audit writes the local `notified`, which is 0 without a channel or on a failed dispatch. |
| M9 | One audit transaction per resolved finding would cost ~3N serial writes on a 4,074-row resolution. | New `appendAuditBatch` chains a whole pass in one transaction (one head read, one advisory lock); both resolvers use it, pinned by `audit/append-batch.test.ts`. |
| M10 | `actorId: 'system'` is a foreign key to `User`; a fresh DB has no such row, so every auto-transition audit was **failing silently** inside its `try/catch`. The batch test exposed it as an FK violation. | `null` is the schema's system actor and is now preserved end-to-end; the new audits pass `actorId: null`, and `AuditEventInput` accepts it. Verified by the batch chain test on the provisioned DB. The existing single-append default (`'system'`) is unchanged for compatibility, and is noted as a pre-existing hazard. |

Minor fixes also applied: the expiry worker clears `dismissedReason`, refuses overlapping passes, and carries `tenantId` on its audit rows; the no-op matcher covers zypper/pacman/pip/npm and requires the absence of a positive upgrade marker; auto-verify uses `FINDING_SETTLED` (so a legacy `verified` row is never demoted); the detail memory arm returns the due fields; sibling bulk triage carries the expiry; `rebuild.ps1` falls back to `netstat -ano` when `Get-NetTCPConnection` is unavailable (Windows 7), so the new attribution rule cannot brick the supported legacy build.

One further performance defect was found while re-running the evidence suites: `getEvidenceBundle` walked the entire evidence tree and `lstat`ed every file even after the 500-file archive cap (a 33k-file lab tree made the SuperAdmin bundle take **>8s**, failing the BE-060 control request on its 8s deadline). The walk now has a counting phase that reads dirents only after the cap, and a device-scoped bundle prunes other device directories at the root. Measured live: 33,309 matched, 500 included, **2.87s** (was >8s), truncation still reported.

## Decisions answered (2026-11-25)

| Decision | Choice | Status |
|---|---|---|
| F-05 compensating controls | Add a `mitigated` status | **Implemented** (see the decision record) |
| F-06 ownership | Individual assignee first | **Implemented** (single + bulk, same-tenant, audited) |
| F-07 ticketing | Two-way Jira/ServiceNow | **Implemented** (links, dedupe, comment/close, signed inbound link-state sync; see `docs/decisions/2026-11-27-ticketing-links.md`) |
| F-02 candidate preflight | Agent reports `apt-cache policy` | **Implemented** (structured fact + backend verdict + dispatch gate) |
| F-10 audit verification | Signed daily checkpoints | **Service integrated** (schema/twin migration, store adapter, worker, routes, keyring provisioning); sealed-prefix content integrity still limited (see `docs/decisions/2026-11-25-audit-checkpoints.md`) |
| F-13 NATS/throttling | Remove NATS, use Redis | **Implemented** (see `docs/decisions/2026-11-25-command-delivery-local-plus-redis.md`) |
| F-14 integration secrets | Envelope encryption + rotation | **Implemented** — crypto core plus adapter/settings migration and authenticated rotation route; KMS/HSM remains out of scope |
| F-15 asset coverage | Out of scope | Closed as a product decision |
| F-16 scheduled reports | Email delivery | **Implemented** (per-tenant SMTP schedule, encrypted credential, period-contract body; see `docs/decisions/2026-11-28-scheduled-report-delivery.md`) |
| F-17 agent rollout | Roll to lab VMs now | **Done (2026-11-28)** — both lab VMs re-enrolled on `0.2.0+8a5ffced2200`; stale pinned origins (`10.0.0.67`, `10.109.169.94`) repointed to `http://192.168.1.130:3001`; the orphaned identities were reset and re-enrolled; heartbeats are active (see the item below for the fixture-port collision that forced a second enrollment) |

## Verification

### Automated

- **Backend full suite:** first run after the change — 374 files, **3,280 passed, 5 skipped, 3 failed**. All three failures were guard tests reacting to the change itself: the derived worker-set contract required the new worker's registration name to match its file (`exception-expiry`), and `fixture-clock-decay` flagged `.toISOString()` in the new pure test. Both fixed; targeted re-runs green. The final full run is recorded at the end of this file.
- **New/affected tests:** `finding-due.test.ts`, `sla-kev-due.test.ts`, `exception-expiry.test.ts`, `triage-expiry.test.ts`, `auto-verify-noop.test.ts`, `scoped-stats.test.ts` (KEV case), `verify-reopen-loop.test.ts` (reopen audit) — all green. Every new test carries a positive control (settled row excluded, future window untouched, real fix still verifies, formula still labelled).
- **Frontend:** `tsc --noEmit` clean; `vitest run` **79 files / 1,129 passed**; `eslint .` **0 errors** (1,448 warnings, by design for API payloads).
- **Go:** `go vet ./...` clean; `go test ./... -count=1` **ok** (includes the new preflight tests).
- **Contracts:** `windows-lifecycle.contract.test.ps1` **16/16**; `documentation-contract.test.mjs` **23/23**.

### Live (backend :3001, console :3000, both lab hosts online)

| Check | Result |
|---|---|
| KEV drives overdue | `GET /findings` → `overdue 120` (was 0); first rows `overdueSource=kev`, `effectiveDue` = CISA date; `/reports/summary` `fleet.overdue=120`; `nextKev` is now the earliest CISA deadline (2021-11-17), not the nearest SLA. |
| Console | Findings header “5612 total · 250 KEV · 0 critical · **120 overdue**”; 15/15 rows show **KEV OVERDUE**; Reports “SLA 99%” (the capped slice now carries the overdue rows). |
| Dashboard countdown | KEV COUNTDOWN now renders the CISA deadline (`Due 11/17/2021`) with OVERDUE, not the internal SLA and not `1970` (M2). |
| SLA sweep honesty | Latest `sla.overdue` sweep audit: `count:120, notified:120, delivered:0, simulated:1, channels:1, kevOverdue:120`, sample rows carry `dueSource:"kev"`. |
| Expiry | Created a risk acceptance through the **UI date input**; API returned `dismissedUntil=2026-12-20T23:59:59.999Z`. After the QA pass, a **date-only** API value (`2026-12-21`) normalised to `2026-12-21T23:59:59.999Z`; past date → 400; reopen → `dismissedUntil=null`; audit row carries the real actor and the date. |
| Concurrency | Stale `expectedStatus` → **409** `{code:"CONFLICT"}` naming the current status; the CAS now lives on the `updateMany` predicate itself (M5). UI catch reloads the row. |
| Ticketing honesty | `/integrations/ticketing/test` → `{ticketing:"not_configured", lastTicket:null, ...}`. |
| Audit chain | `GET /audit/verify` → `valid:true` after the new automatic-transition and triage events. Batch append is pinned by a chain-linkage test. |
| Rebuild readiness | `rebuild.ps1` refused the first 200 (“listening PID could not be resolved”), then printed real PIDs 28188/25112; contract suite green. |

### Evidence files

`docs/audits/2026-11-25-remediation-scenarios/`:
`fix-triage-expiry.png`, `fix-findings-kev-overdue.png`, `fix-reports-overdue.png`.

## Remaining work (not silently skipped)

1. **Two-way ticketing** (F-07) - **done**: durable per-finding links created only from provider-issued keys, dedupe, outbound comment/close, and a signed inbound webhook that updates the link's state without touching the finding lifecycle. GLPI two-way and automatic finding transitions are out of scope by decision.
2. **Scheduled email reports** (F-16) - **done**: per-tenant UTC schedules, encrypted SMTP integration, text+HTML period-contract body, and a worker that records only a relay-accepted delivery. Attachments and OAuth relays are out of scope by decision.
3. **Audit checkpoint service integration** (F-10) - **done**: schema/twin migration, store adapter, worker, routes, manual pass, and keyring provisioning are implemented and tested. Sealed-prefix content integrity (Merkle/proofs) remains, and `/audit/verify` stays authoritative for full content.
4. **Credential writer/reader migration + trusted rotation entry point** (F-14) — **done**: adapters read vault-first with env fallback, `/settings/integrations` writes are audited, and `/settings/vault/rotate` is the authenticated rewrap route. Process-local locking and KMS remain documented limits.
5. **Agent rollout** (F-17) - **done**: both lab VMs now run `0.2.0+8a5ffced2200` from the rebuilt `agent/dist` artifact. Their configs were repointed from stale origins (`10.0.0.67`, `10.109.169.94`) to `http://192.168.1.130:3001`; because the platform no longer held their device rows, the orphaned identities were moved to `/var/lib/vmr/identity.pre-reroll-<stamp>/` and each host re-enrolled with a fresh single-use token. Live devices: `HOST-debian-TZLCFYKC` (`cmx0rh78x0003139btzlcfykc`) and `HOST-ubuntu-server-HDL7I6TQ` (`cmx0rhln70292139bhdl7i6tq`), both `active`, `lastSeen` advancing. A parallel AI-fixture session briefly owned :3001 with a different database; its 404s made both agents wipe their identities, so they were re-enrolled once the real backend reclaimed the port. Final `GET /devices` shows both agents on `0.2.0+8a5ffced2200`, and `/reports/summary?period=7d` serves from the DB (devices=2). Observation: the lab CA predates the positive-serial fix, so enrollment logs `cannot derive CA pin ... negative serial number` and continues with CA-chain verification; re-keying the CA was deliberately not done (it would invalidate every enrolled device).
6. **Module splits** (F-18) - **stages 1–10 done, target met**: staged plan published at `docs/superpowers/plans/2026-11-28-module-splits.md`; integration ticketing routes, the report summary computation, the remediation command cluster, the candidate gate, the dispatch orchestration, the inventory ingest/auto-remediation/fallback pipeline, the inventory device lifecycle, and the remediation task/agent/offline routers are extracted with no URL, metric, tenant-predicate, signature, verdict, route-order or transaction change. Every route module is under 1,500 lines (remediation routes 679, inventory routes 1,017).
7. **Container/cloud sources** (F-15) — closed as out of scope by product decision.

## Verification (current tree)

- **Backend:** `npx vitest run --fileParallelism false` — **381 files, 3,363 passed, 5 skipped, 0 failed** (1,119 s).
- **Frontend:** `npx vitest run` — **80 files, 1,132 passed**; `tsc --noEmit` clean; `eslint .` **0 errors** (warnings by design).
- **Go:** `go vet ./...` clean; `go test ./... -count=1` **ok**.
- **Targeted integration gate:** 25 files / 256 tests green before the full run.
- **Contracts:** `documentation-contract.test.mjs` **23/23**; `scripts/compose-exposure.test.mjs` **14/14**. The Windows lifecycle contract was 16/16 in Phase 0; Phase 1 did not change the lifecycle scripts, and the derived worker drain/shutdown suites are green in the full backend run.

### Live proof

- Stack rebuilt with real PIDs **7024 / 10332**; health `ok`, console 200, fleet **2/2 online**, audit chain `valid:true`.
- `GET /findings/assignees` returned 6 users; assigning and unassigning a live finding persisted and wrote `finding.assigned` with the real actor.
- A live finding was marked `mitigated` with `WAF` evidence and review date `2026-12-31T23:59:59.999Z`; the `status=mitigated` filter returned it, and reopening cleared the evidence. All transitions are in the audit chain.
- Browser: the Mitigated tab, assignee select, control-type/reference fields and review-date input render; the Remediations page loads without error. Screenshot: `docs/audits/2026-11-25-remediation-scenarios/fix-mitigated-assignee.png`.
- A synthetic prior `apt-cache policy` fact made the live dispatch gate return **409 `CANDIDATE_BELOW_TARGET`** with candidate/installed/target/observedAt/sourceTaskId/fixPath; `remediation.dispatch_conflict` recorded the refusal. Both synthetic tasks were deleted.
- The updated Linux agent artifact remains staged at `%TEMP%\vmr-agent-candidate-linux-amd64` (SHA256 `590C6154F62069099166E011DE141C483EE74E07B1E72EC520A511570745588D`) and was **not** published, per the user's clean-commit decision.

The earlier Phase 0 run exposed three contract failures (worker registration name, fixture-clock literal, and the new status/mutation/migration contracts). All were fixed; the current full run is clean.

## Final QA closure (2026-11-26)

A second independent read-only QA pass found ten major issues in the Phase 1 work. All ten were addressed before the final verification:

| # | Issue | Fix |
|---|---|---|
| Q1 | Finding audits lost tenant attribution. | Triage, assignment and automatic transitions now carry the finding's real tenant; durable audit actor typing accepts the schema's `null` system actor. |
| Q2 | Dismissal/mitigation expiry and its audit were separate writes. | `withDurableWrite` now commits the reopen and audit together; the loser of the status/expiry CAS is not audited as an expiry. |
| Q3 | An invalid command envelope could still be reported as queued/delivered work. | The local-only command bus verifies every envelope before waking a waiter and returns `{delivered:false,outcome:'local-queued'}` for invalid input. |
| Q4 | Candidate facts required only receipt presence, not matching authenticated content. | One shared provenance guard requires a non-dry-run device execution and a durable receipt whose preflight, signature and exit code match the task result. |
| Q5 | A heartbeat was treated as an inventory refresh. | Only a completed scan finished after `observedAt` retires a candidate fact; heartbeats leave it in force. |
| Q6 | The timeout sweeper could fail a task whose receipt had committed but whose transition had not. | Receipt presence is a timeout veto inside the claim transaction, preserving authenticated replay recovery. |
| Q7 | Replay after result-key rotation verified with the new active key. | Receipts persist the authenticating public key and key id; replay verifies with that key. Twin migrations add both columns. |
| Q8 | A corrupt persisted vault row fell back to an environment secret. | Existing-but-unopenable rows now fail closed with `SecretOpeningError`; only missing rows use the environment fallback. |
| Q9 | Vault cache races could resurrect stale or deleted plaintext. | Per-key serialization now covers get/set/delete/rewrap; deterministic reader-vs-writer and reader-vs-delete tests prove the final cache state. |
| Q10 | Count-based checkpoints cannot detect sealed-prefix content edits. | The verifier now publishes an explicit limited assurance scope and machine-readable limitation; full-chain `/audit/verify` remains authoritative and F-10 remains open pending a content-integrity design. |

A full-suite isolation defect was also found and fixed: `trivy-install-action.test.ts` used the real `agent/dist` mirror, so the route's DB-freshness check launched the operator's real Trivy binary, timed out, and left `.staging-db`. The suite now uses a minimal `VMR_TEST_AGENT_MIRROR` fixture; `agent/dist` remains unchanged.

### Final automated verification

- **Backend:** `npx vitest run --fileParallelism false` — **381 files, 3,378 passed, 5 skipped, 0 failed**; provisioned `test.db` untouched by the suite; `agent/dist` unchanged.
- **Backend typecheck:** `npx tsc -p tsconfig.check.json --noEmit` — clean.
- **Frontend:** `npx tsc --noEmit` clean; `npx eslint .` **0 errors** (warnings by design); `npx vitest run` **80 files, 1,132 passed**; `npx next build` with `NEXT_PUBLIC_API_URL=http://localhost:3001` clean.
- **Go:** `go vet ./...` clean; `go test ./... -count=1` clean; Linux amd64 and Windows amd64 cross-builds clean.
- **Contracts:** documentation **23/23**; compose exposure **14/14**; build-agents **14/14**; sync-trivy **9/9**; live E2E process contract **20/20**; Windows lifecycle **16/16**. The two port-exclusive Pester suites were re-run sequentially after an invalid concurrent attempt interfered with their fixture listeners.

### Final live proof

- Launcher applied **26/26** SQLite migrations, backed up `dev.db`, verified **121,488** audit rows with zero mismatches/link breaks, built both services, and started backend PID **14028** / frontend PID **5928**. Mode remains explicit development, not a production security boundary.
- `GET /health` → `status:ok`; console `/login` → 200; audit chain → `valid:true`.
- Current fleet: **5,618 findings, 250 KEV, 5 overdue**; both lab hosts report `active` with recent heartbeats and version `0.2.0+16f0e2988ec3`. The earlier 120-overdue observation changed after the live KEV/catalog refresh; the current server-derived count is 5.
- The lab agents' root-owned identity files had disappeared and they were crash-looping on expired tokens. They were re-enrolled onto the **same device IDs** with fresh certificates; no duplicate devices were created. The restored `device_fingerprint` now matches the enrolled pin and both heartbeats succeed.
- Browser verified the Findings queue, Mitigated status and required control-type/reference/review-date fields, the Remediations queue, and both lab hosts **Online** after identity repair. Evidence: `.openchamber/screenshots/final-qa-mitigated-controls-2026-11-26T01-21-43-148.jpg` and `.openchamber/screenshots/final-qa-hosts-online-2026-11-26T01-35-16-461.jpg`.
- The launcher's normal agent-build step briefly staged fresh fleet binaries. They were immediately restored from the pre-run `.bak` files. The published Linux artifact remains SHA-256 `16F0E2988EC33B6B7E4322424859690FCD944F728DAAFB4134FEFBC3F91A1594`; the candidate artifact remains only in TEMP at SHA-256 `590C6154F62069099166E011DE141C483EE74E07B1E72EC520A511570745588D`. No fleet rollout was performed.

## Post-QA remediation (2026-11-26)

The independent QA pass found additional defects after the verification above. The following fixes are implemented and have targeted regression coverage; final full-suite and live re-verification are recorded separately below when complete.

| ID | Severity | Status | Files changed | Notes |
|---|---|---|---|---|
| QA-H1 | High | **Fixed** | `shared/result-proof.ts`, `agent/supervisor/result_proof.go`, `agent/supervisor/main.go`, `backend/src/lib/result-proof.ts`, `backend/src/modules/remediation/routes.ts`, `backend/src/lib/auto-verify.ts` | Result proof v2 binds `pkgPreflightHash`, computed over canonical UTF-8 JSON with recursively UTF-8-byte-sorted keys, JSON string escaping, safe integers and `-0` normalized to `0`. TypeScript and Go publish matching hash/signature vectors. Structured preflight without v2 is refused; copied proof metadata must match the durable receipt. |
| QA-H2 | High | **Fixed** | `backend/src/lib/task-result-lock.ts`, `backend/src/lib/command-store.ts`, `backend/src/worker/task-timeouts.ts` | Result receipt persistence and timeout claims share a per-task process lock and PostgreSQL row lock. Receipt-first vetoes timeout; timeout-first revalidation refuses a new receipt without consuming the nonce. Both orderings have deterministic tests. |
| QA-H3 | High | **Fixed** | `backend/src/lib/vault.ts` | Redis `GET`, `SETEX`, `DEL`, and `SCAN` failures now raise fixed-text `VAULT_CACHE_UNAVAILABLE`. Durable mutations invalidate before writing; memory plaintext is published only after Redis acknowledges. |
| QA-H4 | High | **Fixed** | `backend/src/modules/remediation/routes.ts`, `backend/src/modules/remediation/result-attestation.test.ts` | Independently supplied `exitCode` and optional `resultKind`, `simulated`, `kernelState`, `rawExitCode`, and `rebootRequired` must match the signed proof. Omitted optional fields remain backward-compatible. |
| QA-M1 | Medium | **Fixed** | `backend/src/modules/remediation/routes.ts`, `backend/src/modules/remediation/candidate-gate.test.ts` | The candidate lookup skips newer unauthenticated/no-fact/dry-run results instead of allowing them to mask an older genuine candidate block. |
| QA-M2 | Medium | **Fixed** | `backend/src/lib/secret-box.ts`, `backend/src/lib/deploy-contract.ts`, matching tests | Production ring entries and legacy master keys reject obvious low-entropy material; deployment preflight validates the authoritative ring rather than only the ignored legacy key. |
| QA-M3 | Medium | **Fixed** | `backend/src/modules/users/routes.ts`, `backend/src/modules/vuln/routes.ts`, `backend/src/lib/user-row-lock.ts`, matching tests | User deletion transactionally clears scalar finding assignments without changing `lastSeen`; assignment and deletion share a PostgreSQL user-row lock. Disabled ownership is preserved and rendered without raw IDs. |
| QA-M4 | Medium | **Fixed** | `backend/src/worker/command-bus.test.ts`, `backend/src/worker/exception-expiry.test.ts` | Added behavioral coverage for invalid-envelope waiter suppression and expiry tenant/system-actor attribution plus audit-failure rollback. |

Known limitations remain explicit: pre-migration result receipts do not persist their authenticating key and may not replay after key rotation; vault serialization is process-local and multi-instance deployments still need distributed coordination; F-10 checkpoint verification remains supplemental because sealed-prefix content integrity is not yet designed.

## Independent recheck and final closure (2026-11-26, evening)

The counts in the earlier sections are historical. This section is the current final state of the tree.

A third read-only independent pass found one high-severity regression from the QA-H2 hardening plus four missing fail-on-revert tests. All were fixed:

| ID | Severity | Status | Files changed | Notes |
|---|---|---|---|---|
| QA-R1 | High | **Fixed** | `backend/src/lib/command-store.ts`, `backend/src/modules/remediation/result-attestation.test.ts` | The receipt-time task veto was narrowed to the two timeout terminals (`failed`, `verify_failed`). A device-signed late result on a cancelled task now reaches the forensic branch: `409 CANCELLED`, `lateResult` retained with `attested:true`, `remediation.result_after_cancel` audited, receipt recorded, task stays cancelled. |
| QA-R2 | Medium | **Fixed (test)** | `backend/src/modules/auth/mfa-reenrollment.test.ts` | Added a race test that replaces `mfaPendingSecret` after code verification but before promotion; it requires `409 MFA_SETUP_CHANGED`, the original active seed, and the replacement pending seed. The test was proven red with the `mfaPendingSecret` predicate removed, then the predicate was restored. |
| QA-R3 | Low | **Fixed (test)** | `backend/src/lib/auto-verify-atomic.test.ts` | Added a settled-finding CAS-loser case: task becomes `verify_failed`, finding stays `dismissed`, zero `finding.auto_failed`, one `remediation.needs_attention`. Proven red with the CAS guard removed. |
| QA-R4 | Low | **Fixed (test)** | `backend/src/modules/inventory/automatic-transition-audit.test.ts` | Added a SQLite `RAISE(IGNORE)` trigger so one resolution update loses its CAS; the winner closes and is audited, the loser stays `open` with zero `finding.auto_resolved`. |
| QA-R5 | Low | **Fixed (test)** | `backend/src/modules/remediation/result-attestation.test.ts` | The timeout-wins test now requires the specific `COMMAND_TASK_CONFLICT` code, so it cannot pass through a generic 409 or proof failure. |

A final read-only recheck then returned **PASS** with no actionable defects.

### Final automated verification

- **Backend:** `npx vitest run --fileParallelism false` — **387 files, 3,443 passed, 5 skipped, 0 failed** (1,434 s), provisioned `test-full-final-20261126.db`; live `dev.db` and `agent/dist` unchanged.
- **Backend typecheck:** `npx tsc -p tsconfig.check.json --noEmit` — clean.
- **Frontend:** `npx tsc --noEmit` clean; `npx eslint .` **0 errors** (1,487 warnings, the repository's by-design `any` policy); `npx vitest run` **81 files, 1,147 passed**; production `next build` clean during rebuild.
- **Go:** `go vet ./...` clean; `go test ./... -count=1` **ok**.
- **Targeted remediation gate:** 18 backend files / 120 tests green, including real-HTTP MFA, audit-atomicity, result-proof, candidate, timeout, and CAS-loser suites; 2 frontend files / 16 tests green.
- **Contracts:** live E2E process contract **20/20**; documentation contract **23/23**; Windows lifecycle **16/16** earlier in the campaign and unaffected by the backend/frontend-only remediation; compose exposure 14/14, build-agents 14/14, sync-trivy 9/9, migration-drift + chain-check 21/21, compose bootstrap 20/20 previously green.
- **Migrations:** the isolated test provisioner applied **27/27** migrations; the PostgreSQL/SQLite twin guard and provisioned-schema integration test passed.

### Final live proof

- Rebuild built both services and restarted backend PID **33984** / frontend PID **2052**; the readiness gate initially refused an unattributable 200, then resolved the real PIDs. `prisma migrate deploy` applied `20261126163200_user_mfa_pending_secret`, bringing the live SQLite database to **27/27** migrations.
- `GET /health` → `status:ok`; console `/login` → 200; final full-chain `GET /audit/verify` → `valid:true`, **133,704** verified events, `durability.degraded:false`, within budget.
- Current live fleet: **5,654 findings, 258 KEV, 5 overdue, 2 devices, 2 active agents**. Both lab hosts report version `0.2.0+16f0e2988ec3` and their restored `device_fingerprint` matches the enrolled pin.
- Independent DB/API cross-check: no mismatches between API totals and SQLite counts; audit row count and verified-event count agree; no pending MFA secrets.
- Browser verification (admin, no console/page errors): Findings, Remediations, Devices, Audit, and Account Security modal all rendered. Devices shows both `ubuntu-server` and `debian` **Online**; Audit shows **CHAIN VALID** and the event ledger; Account Security shows **MFA OFF** for the admin account. Evidence: `.openchamber/screenshots/final-closure-devices-1795714543797.png`, `.openchamber/screenshots/final-closure-account-1795714545693.png`, `.openchamber/screenshots/final-closure-audit-1795714545451.png`.
- The agent binaries were not rebuilt or published. Published Linux artifact remains SHA-256 `16F0E2988EC33B6B7E4322424859690FCD944F728DAAFB4134FEFBC3F91A1594`; every `agent/dist/vmr-agent-*` hash matched its pre-run value.
- No commit, push, fleet rollout, or password change was performed.

## F-14 closure: live credential proof and the Redis readiness defect (2026-11-26, final)

The F-14 adapter migration had passed its targeted suites, but the first LIVE
credential write answered `503 VAULT_WRITE_FAILED` with
`VaultCacheError: Vault cache invalidate failed; refusing to risk stale plaintext`.
The cause was not the vault. `backend/src/lib/redis-shared.ts` created its client
with `lazyConnect:false` and immediately sent `PING`; with
`enableOfflineQueue:false`, ioredis rejects a command issued while the socket is
still `connecting`. A healthy Redis was therefore reported unreachable for the
negative-cache window. `lib/vault.ts` correctly treats a CONFIGURED Redis as
mandatory, so every integration-credential write failed closed even though the
server was healthy.

Fixed in `backend/src/lib/redis-shared.ts`: the client is lazy, `connect()` is
awaited through one shared in-flight promise, a failed connect drops the client,
and a subscriber `duplicate()` is connected before it is handed out.
`backend/src/lib/redis-shared.test.ts` drives a real in-process RESP listener;
all 4 cases fail against the pre-fix file (verified by restoring the HEAD copy
and observing `expected null not to be null` four times), then pass on the fix.

### Final automated verification

- **Backend:** `npx vitest run --fileParallelism false` -> **391 files, 3,455 passed, 5 skipped, 0 failed** (1,045 s); provisioned `test-final-20261126.db`; `agent/dist` unchanged by the suite; live `dev.db` untouched.
- **Backend typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Targeted Redis/vault/realtime/credential gate:** 6 files, 27 tests green.
- **Documentation contract:** 23/23.
- **Frontend and Go:** unchanged by F-14 and the Redis fix; their last full gates remain 81 files / 1,147 tests and `go vet` + `go test ./...` clean.

### Final live proof (F-14)

- Rebuild restarted backend PID **21916** and frontend PID **740**, both health-attributed by `scripts/rebuild.ps1`.
- `backend/.env` configures `REDIS_URL=redis://127.0.0.1:6379`, but no Redis was running on this box. It was started from the installed `C:\tools\redis` for this proof, so the configured shared-cache path was exercised rather than disabled.
- `PUT /settings/integrations/jira` (url/email/apiToken) -> **200**; neither the write response nor the subsequent status response contained the secret.
- `GET /settings/integrations` -> 9 providers; Jira `apiToken` reported `configured:true`, `source:"vault"`, with no value field.
- SQLite `SecretVault`: exactly **3** `integration:jira:*` rows, every value a `v2.` envelope; cleanup deleted them (**0** remaining).
- `POST /settings/vault/rotate` -> **409 `VAULT_NOT_CONFIGURED`**: the dev process has no `VAULT_KEYS`/`VAULT_ACTIVE_KEY_ID` operator ring. This is the typed refusal, not a crash; keyset rotation itself is covered by the unit suites with a configured ring.
- Browser regression (admin, headless Chromium): Findings, Remediations, Devices, Audit and the Account Security modal all rendered with **no page or console errors**; audit `valid:true`; 5,654 findings and 2 devices. Evidence: `.openchamber/screenshots/final-closure-findings-1795720212971.png`, `...-devices-1795720216386.png`, `...-audit-1795720218078.png`.
- No agent binary was rebuilt or published. The published Linux artifact remains SHA-256 `16F0E2988EC33B6B7E4322424859690FCD944F728DAAFB4134FEFBC3F91A1594`.

This tree was then committed locally. No push, fleet rollout, password change, or
credential migration was performed; the temporary Jira credential was removed by
the proof's cleanup.

## Quality-pass follow-up (2026-11-26, final)

An independent read-only pass over the first commit (`eda9944`) found one
dangerous documentation inversion, one pre-existing credential leak in the
access log, and several F-14/Redis edge cases. The actionable items were fixed
in a follow-up commit; the cross-instance cache TTL is a documented design
residual, not silently changed.

| ID | Severity | Status | Files changed | Notes |
|---|---|---|---|---|
| QP-1 | High | **Fixed** | `docs/api/README.md`, `backend/src/main.ts`, `scripts/documentation-contract.test.mjs` | The API route map said "other GETs are public unless `VMR_PUBLIC_READ=true`", inverting the gate: `VMR_PUBLIC_READ=true` OPENS anonymous reads. Corrected the doc and the stale `main.ts` comment, and added a docs-contract test that cross-checks the code's actual `if (PUBLIC_READ && req.method === 'GET')` form. |
| QP-2 | High (pre-existing) | **Fixed** | `backend/src/lib/http-logging.ts` (new), `http-logging.test.ts`, `backend/src/main.ts` | `pinoHttp({ logger })` logged every request `Authorization`/`Proxy-Authorization`/`Cookie` AND every response `Set-Cookie` in clear; the response path carries the same eight-hour `vmr_token` session JWT as the cookie. The shared options now redact all four paths; the test runs a real pino-http middleware, sets a response session cookie, and fails if any credential appears. |
| QP-3 | Medium | **Fixed** | `backend/src/lib/redis-shared.ts`, `redis-shared.test.ts` | Concurrent `getSharedSubscriber()` callers each created a `duplicate()` before readiness and leaked all but the last. One in-flight `subscriberWait` promise is now shared; a two-caller test asserts one command connection plus exactly one subscriber. |
| QP-4 | Medium | **Fixed** | `backend/src/lib/integration-credentials.ts`, `modules/settings/integration-credentials.test.ts` | `providerDef.fields[field]` accepted `constructor`/`toString` from Zod's record, sealing an undeclared `integration:jira:constructor` row. The lookup now requires an own property; the test rejects both names. |
| QP-5 | Medium | **Fixed** | `backend/src/modules/settings/routes.ts`, `modules/settings/integration-credentials.test.ts` | Rotation answered `200 ok:true` even when `counts.failed > 0`. Failed or conflicting rows now answer `409 VAULT_ROTATION_INCOMPLETE` and are audited as `vault.rotation_incomplete`; the success test asserts a scanned row, no failures/conflicts, and the count identity. |
| QP-6 | Medium | **Fixed (doc)** | `docs/modules/integration.md` | Production preflight still requires `WEBHOOK_SECRET` in the environment when `N8N_WEBHOOK_URL` is set; the vault copy is read first at dispatch but does not replace the boot check. Documented explicitly. |
| QP-7 | Low | **Fixed** | `backend/src/modules/settings/routes.ts`, test | `GET /settings/integrations` was any-authenticated while the docs said SuperAdmin. The route now requires SuperAdmin; a Viewer/Operator gets 403. |
| QP-8 | Low | **Fixed** | `backend/src/lib/vault.ts`, settings test | A clear of an absent field still appended `integration.credential_cleared`. The delete now audits only when `deleteMany().count > 0`; the test performs a second empty clear and requires the audit count to stay unchanged. |
| QP-9 | Low | **Fixed** | `backend/src/lib/redis-shared.ts`, test | The 30 s negative cache was not keyed to the URL. It now stores `negativeUrl` and only reuses a refusal for the same endpoint; tests cover a changed URL and the same-URL time window. |
| QP-10 | Low | **Fixed** | `backend/src/lib/write-durability.test.ts` | Rotation was classified `ALREADY_BEHIND_THE_BOUNDARY` although its completion audit is a separate append. Moved to `NOT_A_DURABLE_WRITE` with the honest reason. |
| QP-11 | Low | **Fixed** | settings test | The rotation test asserted only `expect.any(Number)`, so an all-zero no-op passed. It now seeds an active row and asserts `scanned >= 1`, `alreadyActive >= 1`, `failed === 0`, `conflicts === 0`, and `rewrapped + alreadyActive + conflicts + failed === scanned`. |
| QP-12 | Low | **Fixed** | `backend/src/lib/integration-credentials.ts`, settings route | A mid-body failure committed earlier fields but answered a bare 503. The error now carries the committed `changed` list, the response includes it, and internal error text (`detail`) is no longer returned to the client. |
| QP-13 | Medium | **Documented residual** | `docs/security.md`, `backend/src/lib/integration-credentials.ts` | Invalidation is immediate in the writing process and for the shared Redis key, but another backend process can serve its own plaintext memory entry for up to the five-minute TTL. Immediate cross-instance revocation needs pub/sub or versioned cache keys; the docs now state this instead of implying instant global effect. |

A second focused pass over the follow-up found the response half of the same
access-log leak: pino-http also serializes `res.headers`, so login's
`Set-Cookie: vmr_token=…` wrote the session JWT in clear while the request
headers were already redacted. `res.headers["set-cookie"]` and
`req.headers["proxy-authorization"]` were added to the same list, and the test
now sets a response cookie and asserts its token never appears. The four
operational docs were also updated for the rotation `409`/`vault.rotation_incomplete`
behavior.

### Final automated verification (follow-up)

- **Backend:** `npx vitest run --fileParallelism false` -> **392 files, 3,461 passed, 5 skipped, 0 failed** (1,197 s); provisioned `test-final3-20261126.db`; `agent/dist` unchanged by the suite.
- **Backend typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Documentation contract:** **24/24**, including the new public-read direction check.
- **Revert-proof:** restoring `redis-shared.ts`, `integration-credentials.ts`, `settings/routes.ts`, and `vault.ts` to the previous commit produced 5 failures (subscriber dedup, URL-keyed negative cache, status-read RBAC, no-op clear audit, rotation 409); the prototype field was accepted with `200` on the old file; removing `redact` emitted the raw bearer token and cookie.

### Final live proof (follow-up)

- Rebuild restarted backend PID **33760** and frontend PID **5528**, both health-attributed.
- `PUT /settings/integrations/jira` -> **200**; the status read reported `apiToken` `configured:true source:"vault"` with no value; SQLite held exactly 3 `v2` rows; cleanup left **0**; no secret appeared in either response.
- `POST /settings/vault/rotate` -> **409 `VAULT_NOT_CONFIGURED`** (this dev process has no operator key ring), the typed refusal rather than a false success.
- An Operator login received **403 `FORBIDDEN`** on `GET /settings/integrations`, confirming the SuperAdmin read gate live.
- Browser regression: Findings, Remediations, Devices, Audit and the Account Security modal rendered with **no page or console errors**; audit `valid:true`; 5,654 findings and 2 devices. Both lab hosts correctly read **Offline** with their last heartbeat at 19:10, before the stack was stopped for the test gate - a fleet-state fact, not a UI regression. Evidence: `.openchamber/screenshots/final-closure-findings-1795724110204.png`, `...-devices-1795724113518.png`, `...-audit-1795724115146.png`.
- The access log now shows `"authorization":"[redacted]"` and `"cookie":"[redacted]"` on the same requests that previously carried the bearer token and session cookie (visible in the full-suite output).
- Direct live log proof for the response path: a real backend was started with stdout captured; `POST /auth/login` returned `200` with `Set-Cookie: vmr_token=…`; the captured pino output contained `"set-cookie":"[redacted]"` and `"authorization":"[redacted]"`, and neither the JWT nor the substring `vmr_token=` appeared anywhere in the log.
- No agent binaries were rebuilt or published. The published Linux artifact remains SHA-256 `16F0E2988EC33B6B7E4322424859690FCD944F728DAAFB4134FEFBC3F91A1594`.

### Final automated and live verification (F-10, 2026-11-27)

- **Backend:** `npx vitest run --fileParallelism false` (lane `test-f10-final5-20261127.db`) -> **397 files, 3,472 passed, 5 skipped, 0 failed**; `agent/dist` unchanged by the suite; provisioned database unwritten by the suite.
- **Backend typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Frontend:** `tsc --noEmit` clean; `eslint .` **0 errors** (1,487 warnings, the by-design `any` policy); `vitest run` **81 files / 1,147 passed**; `next build` OK.
- **Go:** `go vet ./...` clean; `go test ./... -count=1` **ok** (140 s); four agent flavors built and staged by the launcher.
- **Documentation contract:** **24/24**.
- **Live SQLite:** migration `20261127001000_audit_checkpoints` applied, **30/30** migrations; one-time keyring provisioned (`acp-6f703254fba9`); startup chain check **136,855 rows, 0 mismatches, 0 link breaks**.
- **Live checkpoints:** 88 signed checkpoints sealed 136,923 events with 5 in the unsealed tail; `GET /audit/checkpoints/verify` -> `checkpointValid:true`, `sealedPrefixContentVerified:false`, `SEALED_PREFIX_CONTENT_NOT_VERIFIED`, 0 failures. `GET /audit/verify` -> `chainValid:true`, `verifiedEvents:136930`, `withinBudget:true`. Console `/audit` rendered 136,943 events with a window `CHAIN VALID`, and **Verify full chain** reported 136,944 events with no UI errors.
- **Defect caught live and fixed before commit:** the first seal reset event ordinals after an empty 24-hour window (`afterSeq` came from `lastSeq`, which is null for empty checkpoints), so checkpoint 31 disagreed with the verifier. `planCheckpointWindows` now derives the ordinal from the cumulative `totalEvents`; a planner regression test pins it, and the live re-seal passes. The 86 checkpoints written by the pre-fix build in the dev database were deleted and re-sealed (derived state only; the audit chain itself was never touched).
- **Commit:** `6810a78` (local only, not pushed).

### Final automated and live verification (F-07, 2026-11-27)

- **Backend:** `npx vitest run --fileParallelism false` (lane `test-f07-final-20261127.db`) -> **399 files, 3,480 passed, 5 skipped, 0 failed**; `agent/dist` unchanged by the suite; provisioned database unwritten by the suite.
- **Backend typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Frontend:** `tsc --noEmit` clean; `eslint . --quiet` clean; `vitest run` **81 files / 1,147 passed**; `next build` OK.
- **Documentation contract:** **24/24**.
- **Live SQLite:** migration `20261127002000_ticket_links` applied. The launcher's migration/seed/chain preflight passed (chain intact).
- **Live tickets:** an unconfigured Jira create answered **200 `INTEGRATION_NOT_CONFIGURED`, `delivered:false`**, and a follow-up list showed **0 links** (no fabricated ticket). A real finding was then linked to a synthetic provider key: `GET /integrations/ticketing/tickets` returned it and `GET /integrations/ticketing/test` reported it as `lastTicket`. A signed inbound delivery closed it; a replay returned `duplicate:true`; a wrong signature answered **401**. The synthetic link was deleted afterwards (**0 links, 0 events**).
- **Outbound boundaries:** comment and close are proven in `ticketing-routes.test.ts` against the pinned public transport, including the Jira close refusal (`409 CLOSE_TRANSITION_NOT_CONFIGURED`) before any provider call when `JIRA_CLOSE_TRANSITION_ID` is absent.
- **Console:** `/integrations` rendered with no page or console errors.
- **Commit:** `d9267a8` (local only, not pushed). A concurrent posture-truth change from another session is present in the working tree and was deliberately not staged or modified.

### Final automated and live verification (F-16, 2026-11-28)

- **Backend:** `npx vitest run --fileParallelism false` (lane `test-f16-final-20261128.db`) -> **404 files, 3,505 passed, 5 skipped, 0 failed**; `agent/dist` unchanged by the suite; provisioned database unwritten by the suite.
- **Backend typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Frontend:** `tsc --noEmit` clean; `eslint . --quiet` clean; `vitest run` **81 files / 1,147 passed**; `next build` OK.
- **Documentation contract:** **24/24**.
- **Live SQLite:** migration `20261128001000_report_schedules` applied (launcher migration/seed/chain preflight passed).
- **Live report delivery:** with the `smtp` integration pointed at a loopback SMTP sink, `GET /reports/schedule` reported `smtpConfigured:true`; `PUT` created an enabled daily schedule (07:00 UTC, period `7d`, two recipients) with `nextRunAt=2026-11-29T07:00:00.000Z`; `POST /schedule/test` returned `delivered:true`; `POST /schedule/run` returned `delivered:true, recorded:true` for the 7d window, and the row showed `lastStatus=delivered` with a fresh `lastRunAt`. The test schedule was deleted afterwards (**0 rows**).
- **Delivery boundaries:** the real socket exchange proves the SMTP handshake and the DATA acceptance; content, dot-stuffing, AUTH failure, invalid recipients and TLS derivation are pinned in `smtp.test.ts`. No external relay was contacted (no production credentials), which is stated rather than implied.
- **Console:** `/reports` rendered its KPIs and period selector with no page errors after re-login.
- **Commit:** `6ed68c1` (local only, not pushed).

### Final automated and live verification (F-18 stage 1, 2026-11-28)

- **Backend:** `npx vitest run --fileParallelism false` (lane `test-f18-final2-20261128.db`) -> **404 files, 3,505 passed, 5 skipped, 0 failed**; `agent/dist` unchanged by the suite.
- **Targeted:** `src/modules/integration` **149/149** and `write-durability` + integration **187/187** (the guard discovers the extracted `ticketingRouter` by its explicit mount path).
- **Typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Documentation contract:** **24/24**.
- **Shape:** `integration/routes.ts` **1,180 -> 920 lines**; the extracted module is 282 lines. URLs (`/api/v1/integrations/ticketing/...`), the pre-auth webhook exact path in `main.ts`, and every transaction boundary are unchanged.
- **Commit:** `64ad712` (local only, not pushed).

### Final automated and live verification (F-18 stage 2, 2026-11-28)

- **Backend:** `npx vitest run --fileParallelism false` (lane `test-f18-s2-final-20261128.db`) -> **404 files, 3,505 passed, 5 skipped, 0 failed**; `agent/dist` unchanged by the suite.
- **Targeted:** `src/modules/report` + `src/lib/be061.test.ts` -> **148/148** (summary, cap, period contract, matrix, totals, validation units, scheduler).
- **Typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Documentation contract:** **24/24**.
- **Shape:** `report/routes.ts` **1,745 -> 1,165 lines**; `report/summary.ts` is 589. The scheduler imports `summary.js` directly; `matrix.test.ts` points at the new module. Tenant predicate, report caps, period contract and metrics are unchanged.
- **Commit:** `adc9764` (local only, not pushed).

### Final automated verification (F-18 stage 3, 2026-11-28)

- **Backend:** `npx vitest run --fileParallelism false` (lane `test-f18-s3-final2-20261128.db`) -> **404 files, 3,505 passed, 5 skipped, 0 failed**; `agent/dist` unchanged by the suite.
- **Targeted:** `src/modules/remediation` + `worker/auto-dispatch` + `worker/task-timeouts` + `worker/retry-resign-nonce` -> **434/434**.
- **Typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Documentation contract:** **24/24**.
- **Shape:** `remediation/routes.ts` **5,983 -> 5,872 lines**; `remediation/command.ts` is 120. `routes.ts` re-exports the same public surface, so `worker/task-timeouts.ts` and the tests are unchanged.
- **Flake note:** the first full gate run hit the two known ingest timing tests (`ingest-concurrency`, `ingest-queue`) under load; both passed on the immediate rerun, and they are unrelated to this extraction.
- **Commit:** `c1e2ec8` (local only, not pushed).

### Final automated verification (F-18 stage 4, 2026-11-28)

- **Backend:** `npx vitest run --fileParallelism false` (lane `test-f18-s4-final2-20261128.db`) -> **404 files, 3,505 passed, 5 skipped, 0 failed**; `agent/dist` unchanged by the suite.
- **Targeted:** `src/modules/remediation` + `worker/auto-dispatch` -> **427/427**.
- **Typecheck:** `npx tsc -p tsconfig.check.json --noEmit` -> clean.
- **Documentation contract:** **24/24**.
- **Shape:** `remediation/routes.ts` **5,872 -> 5,780 lines**; `remediation/candidate.ts` is 116. The six-hour TTL, authenticated-fact check, inventory-refresh retirement and verdict arithmetic are unchanged; `routes.ts` re-exports the same surface.
- **Flake note:** one run hit the two known ingest timing tests, and another hit an `EBUSY` on the P0 foundation temp database; the P0 suite passed alone after clearing the locked temp dirs and the immediate full rerun was green. Both are environmental and unrelated to this extraction.
- **Commit:** `f648f33` (local only, not pushed).
