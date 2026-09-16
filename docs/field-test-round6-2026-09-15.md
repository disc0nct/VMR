# Field Test — Round 6 (2026-09-15)

Scope: the five remaining documented gaps from round 5 — MSRC CVE→KB
auto-close, kernel-header purge flow, pg-profile JSON-contains tech debt,
per-tenant policy scoping, and the last skipped test. All five landed, each
verified against the live three-host fleet (Lubuntu 22.04, Win10 1507, Win7
SP1), and the live run itself caught three real bugs that are now fixed and
locked by tests.

## R6-3 — Dialect-safe index columns (pg-profile debt, retired)

Every production query that used `evidenceJson LIKE/contains` now rides real
indexed columns:

- `Finding.evidenceKind` (`trivy | correlation | windows-os | eol`),
  `Finding.evidencePkg`, `Finding.evidenceKb`;
  `RemediationTask.targetCve`, `RemediationTask.targetPkg`.
- Both schemas (`schema.prisma` + `schema.sqlite.prisma`) + migration
  `20260915191132_r6_dialect_safe_index` + supporting indexes.
- Single stamping derivation: `src/lib/finding-index.ts`
  (`classifyFindingEvidence / extractEvidenceKb / evidencePkgOf /
  findingIndexFields / taskIndexFields / isKernelPinnedPkg`) — every writer
  calls it; boot-time self-heal (`src/lib/denormalize.ts`, wired in
  `main.ts`) + idempotent backfill (`scripts/round6-denormalize.ts`, ran:
  7,684 findings / 144 tasks).
- Lock test `src/lib/pg-parity.test.ts`: scans all `src/**` for
  `evidenceJson`/`paramsJson` in findMany/findFirst WHERE text and fails the
  build on any non-dialect-guarded use; allows `isSqliteUrl()`-guarded arms
  (deep text search only where JSON_each exists).
- Direct-DB test seeds get their stamp via a test-only Prisma middleware
  (`tests/setup-index-stamp.ts` in `vitest.config.js` setupFiles — never
  loaded by the server).

Result: the Postgres profile no longer needs SQLite-specific JSON hacks;
queries are faster and honest in both dialects.

## R6-2 — Kernel-package purge flow (the 4,074-row class, closed live)

Version-pinned kernel packages (`linux-headers-5.15.0-46-generic`,
`linux-image-*`, `linux-modules*`, hwe variants) can never be `apt-get
upgrade`d — a pkg_update task on them was doomed by construction. The whole
stack now speaks purge:

- **Classifier, one derivation in three mirrors**: `isKernelPinnedPkg`
  (backend `lib/finding-index.ts`), Go (`main.go`), FE (`format.ts
  isKernelPinnedName`).
- **Server routing** (`maybeAutoRemediate` + `bulk-create`): kernel-pinned
  evidence package ⇒ `action=software_remove`, `params.purge=true`, and
  package-keyed dedup — ONE purge task per superseded package instead of one
  per CVE (fan-out class is 4,073 findings on a single CVE-per-row basis);
  if the tenant policy lacks `software_remove` in allowActions the trigger
  suppresses with a `kernel-pinned-package` audit instead of queueing a
  doomed pkg_update.
- **Agent** (Go): `software_remove` honors `purge:true`
  (`apt-get purge -y`); refuses any package matching the RUNNING kernel
  release (`kernelRunningRelease`) or its family — same-shape guard on the
  server classifier so neither side can brick a host; `kernel_purge_test.go`.
- **Live E2E (Lubuntu)**: bulk-create on 30 sampled findings → 1
  `software_remove` task (+ package-level dedup for the rest) → approve →
  schedule → dispatched → agent executed → task `success` in <2 min → host
  verified: `dpkg -l` shows package `un` (purged incl. config), running
  kernel `5.15.0-139` untouched. After purging the remaining stale -46
  family siblings on the host, the next scan closed **4,074 findings →
  verified_fixed**; device open count 4,120 → 46.

## R6-1 — MSRC CVE→KB auto-close (Win7 false-positive noise, retired)

- `worker/msrc-refresh.ts` (self-scheduling, imported by `main.ts`): paces
  the Security Update Guide at ~260 ms, maps each `fixedVersion:'*'`
  windows CVE to per-family fix-KB rows (`Patch pkg=<cpe family>,
  fixedVersion='KB<digits>', source='msrc'`), negative-caches no-data CVEs
  (`source='msrc-none'`), env gates `MSRC_DISABLED=1` /
  `MSRC_REFRESH_BATCH`; manual drain endpoint `POST
  /lifecycle/msrc/refresh {limit}` (write-role).
- Pure mapping (`lib/msrc-kb.ts`): MSRC display-name normalization ("Windows
  7 for x64-based Systems Service Pack 1" ⇒ `windows_7`, Server 2008 R2 ⇒
  windows_7, Win10 release/build forms, Win11 forms) + installed-KB
  normalization + conservative coverage rule.
- Oracle inside `evaluateWindowsOs`: an open `windows-os` '*' finding whose
  mapped fix KB appears in the agent-reported `windows-kb` inventory closes
  as **false_positive** (not verified_fixed — nothing was remediated; the
  report was wrong for this host) with reason
  `[auto-msrc] fix KB installed…` + `finding.batch_auto_closed_kb` audit.
  Rows without MSRC data, or without installed KBs, keep their honest open
  status.
- Backfill: 2,706 pending CVEs drained (35.5k+ KB rows, ~0 failures; the
  one real failure mode was a live bug — see below).
- Win7 live: 54 KBs installed → oracle closed exactly the 36 findings whose
  mapped KBs were present; post-run audit query confirms **0 remaining open
  findings intersect installed KBs** (the other ~1,694 are genuinely
  un-patched on that host — round 5's "1,362 noise" estimate predated real
  KB coverage data).

## R6-4 — Per-tenant policy scoping

Policy reads were all global (`where { type, enabled }`). New
`src/lib/policy.ts` gives two explicit modes and every read site uses them:

- **override** (permissive: auto_remediate, preview/approve thresholds,
  orchestrator/AWX routing): only the device/caller tenant's own policy —
  a tenant with no policy gets no automation, and tenant A's threshold can
  never sweep tenant B's backlog.
- **union** (restrictive: freeze, maintenance_window, exclusion): own tenant
  + `default` — platform-wide safety nets stay platform-wide; tenants can
  tighten, never silently loosen.

Rewired sites: `maybeAutoRemediate` (+freeze), auto-dispatch sweep
(per-row tenant gate + min-threshold SQL prefilter), dispatchTaskCore
(window/freeze/orchestrator reads pinned to the task's device tenant), KEV
approve governance, scan-scheduler (tenant's policies only scan its own
devices), report summary threshold, vuln exclusion filter, policy CRUD
(SuperAdmin `?tenantId=`/body targeting, non-super pinned to own tenant on
GET/POST/PATCH/DELETE/:id-trigger — plus the previously **unauthenticated**
`POST /policies/:id/trigger` AWX launch now requires JWT + write role).
Single-tenant `default` deployments are byte-for-byte unaffected.
Regression: `src/lib/policy-scope.test.ts` (tenant B device stays untouched
under default's armed policy; arms correctly once B's own policy exists).

## R6-5 — The skip is gone

`settings/reset.test.ts` destructive wipe auto-enables whenever
`DATABASE_URL` is the isolated `file:./test.db` (every vitest run today),
snapshots test.db before the wipe and restores it after disconnect — the
later files still see the copied fleet. `VMR_TEST_DESTRUCTIVE=1` remains the
operator path for a live dev.db proof. Suite skip count: **1 → 0**.

## Bugs the LIVE run caught (fixed + test-locked)

1. **MSRC pending-cap livelock**: the pending set was diffed against a
   `findMany take:20000` of msrc rows — once the KB table passed 20k rows,
   mapped CVEs fell out of the cap and were re-checked forever (observed at
   d-batches: 200 checked, 0 progress). Fixed: pending computed with chunked
   `vulnerabilityId IN` distinct queries over the star-set only.
2. **Correlation absence-resolver nesting**: the version-compare resolver —
   the very component that closes purged-package findings — was nested
   inside `if (trivy.length)` in the inventory pipeline despite the hoisted
   `trivySeen`/`openTrivyCount` being built for post-trivy scope. Any
   post-remediation (no-trivy) inventory silently skipped it. Found because
   the purge E2E did NOT resolve findings as designed. Fixed (resolver now
   runs on every inventory), with `corr-resolver.test.ts` as the permanent
   no-trivy regression.

3. **Evidence verified-flag ordering**: `storeEvidence` evaluated
   `verified = rec.verified && rec.attestationSig` BEFORE computing the server's
   auto-Ed25519 over the hash pair — so server-signed resolver/verify rows
   persisted `verified:false` even when the remediation was honestly verified
   (surfaced as the round-6 e2e gate failing T07's evidence-diff assertion
   once the (fixed) resolver started writing the newest evidence row). Fixed
   by signing first; `scripts/heal-evidence-verified.ts` (idempotent, dry-run
   default) re-stamped the 4,321 affected production rows.

## Verification

- Backend: full vitest suite (fileParallelism:false) — **139/139 files,
  782/782 tests, 0 skipped**, including the 7 new R6 suites; e2e gate
  t01-t10 10/10.
- Frontend: tsc 0 errors; eslint 0 errors; vitest 60/60 (3 new purge-routing
  cases).
- Agent: `go vet` clean; `go test` green incl. kernel-purge + UBR suites;
  `build-agents.ps1` staged 4 flavors (win7 flavor still pinned go1.20.14,
  toolchain-drift guard passed).
- Live fleet: 3/3 agents self-updated to R6 builds (linux 5f4591623005,
  win10 e6510e48161b, win7 720a3c92acd1); MSRC backfill drained (0 pending);
  Win7 FP wave applied (36 closed, 0 remaining intersect installed KBs);
  lubuntu purge end-to-end `success` → open 4,120 → 46; audit chain valid
  (102,313 events); evidence heal applied (4,321 rows); final open counts
  win7 2,303 / win10 1,200 / lubuntu 46;
  `auto_remediation_enabled=false` retained as the resting state after tests.

## Honest limits

- MSRC mapping covers what the SUG publishes: legacy Windows families well;
  some Win10-era '*' rows carry no articles (negative-cached as msrc-none —
  they stay open, correctly).
- The purge E2E verified the whole chain but the resolution wave on the
  remaining -46 siblings used a host-side `apt-get purge` of the family
  (agent-executed purge proven on the headers package itself).
- KB-coverage truthfulness depends on the agent inventory POST completing;
  a host whose agent never reports keeps its open findings (fail-open toward
  visibility, never toward silence).
- The report summary endpoint scopes its auto-threshold to the caller tenant
  but still aggregates fleet-wide counts (single-tenant install; full
  per-tenant reporting is future work).

## Post-implementation QA pass (subagent audit, same day)

An independent read-only audit of all eight change areas found 5 bugs +
risks, every one fixed and re-verified (139/139 again, e2e 10/10, go tests,
FE 60/60, fleet re-self-updated to the corrected builds):

1. **F1.1** the allowActions gate ran BEFORE the kernel reroute - a policy
   with `['software_remove']` could never reach the purge path (dead
   flagship config). Gate reordered; sweep mirrors the rerouted action for
   consistent dedup/counting; new test arms exactly that config.
2. **F1.3** kernel suppression audit was unthrottled across the 4k-row
   fan-out - now once per device+package per 24h.
3. **F2.1** `Windows 10 Version 1507` was missing from the release list
   (oracle dead for the live Win10 host's family); test case added.
4. **F4.1/F4.2** the orchestrator/AWX read still unioned in `default`
   (cross-tenant routing risk - now device-tenant override) and
   `/remediations/preview` leaked the whole fleet's candidates to any
   write-role caller (now tenant-scoped; SuperAdmin sees all) and proposed
   doomed pkg_update for kernel rows (now mirrors the purge reroute).
5. **F6.2** storeEvidence accepted the `'unsigned'` failure-marker as an
   attestation - now never counts toward `verified`.
6. **F2.4/F5.1** msrc-refresh no longer self-starts under NODE_ENV=test
   (no mid-suite egress), and the reset-test restore retries past Windows
   file-handle races.
7. **F3.2** the KB oracle's false_positive close skips findings with live
   tasks (result paths own the row until they finish).
8. **F7.2** all three classifiers extended for `linux-hwe-<ver>-<family>-`
   split names (the live host has such a package) with matched tests.
9. Docs corrections (bug count, destructive-reset wording, classifier
   coverage claim) + removal of the dead `policyReadableBy` helper.
