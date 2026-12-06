# Live end-to-end campaign (Kali + Ubuntu VMs) — 2026-11-19

## Scope and environment

A full end-to-end test campaign against two Linux VMs — Kali
`192.168.1.5` and Ubuntu `192.168.1.7` — covering enrollment, inventory,
scans, triage, manual and automatic remediation, posture, lifecycle,
reports/export and the audit chain (109,734 events, `chainValid: true` at
campaign end), plus a live browser sweep of all 12 console pages.

- Device ids: Kali `cmwnve0gq008lr60jsuia1jih`, Ubuntu
  `cmwnwqcvw010z12o6c17kgosv`. Login `admin@vmr.local`.
- Database truth at campaign end: 1,511 findings (781 open, 729
  verified_fixed, 1 false_positive), 2 devices.
- Every new regression test was proven against a revert of its fix (files
  backed up first, restored byte-exactly) — a test that stays green with
  the fix removed is reported as evidence by the runner, so none of the
  tests below were accepted on a green run alone.
- Fixes landed in commit `eda9944` (2026-11-26) and were carried through
  the F-18 router split (`e20a546`, 2026-11-29) unchanged in behavior;
  locations below are current HEAD paths.
- Re-verified on HEAD `c5e4606` on 2026-12-06 (see Verification).

## Findings ledger

The per-row Status column is authoritative.

| ID | Severity | Status | Finding |
|---|---|---|---|
| E2E-01 | Critical | Fixed | A cloned VM image carries the source host's result key; registration collided on the cross-device unique fingerprint and the route answered 503 `DB_UNAVAILABLE`, so the clone enrolled but could never report a successful result. |
| E2E-02 | Critical | Fixed | `run_scan` returned early on both the success and push-failure paths, so `reportCommandResult` was never reached: the task stayed `dispatched`, the lease was re-issued every heartbeat (108 `attempt_lease_held` rows on one click) and the sweeper eventually failed a scan that had worked. |
| E2E-03 | High | Fixed | A timed-out task's retry was re-signed with `persistence: 'delivery'` and no `recordAttempt: false`, inserting a phantom live `commandNonce` row (300 s TTL). Every dispatch of the retry answered `COMMAND_ATTEMPT_ACTIVE` for five minutes and the retry was swept to failed without ever being delivered. |
| E2E-04 | High | Fixed | The staged trivy binary could lose its executable bit; `ensureTrivyFromServer`'s fast path never repaired the mode, so scans on that host failed until manual intervention. |
| E2E-05 | Medium | Fixed | Queue replay called `noteDeviceStatus`, so replaying queued payloads could mark a healthy device offline / wipe identity on stale status codes. |
| E2E-06 | Medium | Fixed (relabel) | Severity bands (Findings filter, OPEN CRITICAL tiles, OS×severity matrix) derive from `riskScore` (>=90/70/40), which blends CVSS with KEV/EPSS/criticality. A CVSS 9.1 finding scored 49 and read as Medium; the fleet reported 0 critical. Operator decision 2026-12-06: keep the risk bands, relabel every user-facing surface honestly — see `docs/decisions/2026-12-06-risk-bands-are-not-severity.md`. |
| E2E-07 | High | Fixed | Ingest queued auto-remediation the moment a finding was created, before the same request's resolution passes ran — a host that was already patched got a `pkg_update` task for a finding the same POST then marked `verified_fixed`. |
| E2E-08 | High | Fixed | Manual verify compared the installed version against the Vulnerability row's single `fixedVersion` instead of the finding's own evidence (`evidenceJson.fixed` / `fixedVersion`), so a genuinely patched host could be reported as not fixed against an unrelated upstream version. |
| E2E-09 | Medium | Fixed | The Lifecycle page's default scope excluded `extended_support`, hiding a host 537 days past standard support behind a `?state=` deep link while the empty state claimed every host was inside its vendor window. |
| E2E-10 | High | Fixed | `remediation.validationRate` divided a finding count (729 verified_fixed) by a task count (6) and printed 12150% under a "Post validation %" label. |
| E2E-11 | High | Fixed | Verifying a finding-less task (`precheck`, `run_scan`, …) fell through to a `verified: false` verdict, flipping a command that exited 0 to `failed` with "no recognized error pattern". |
| E2E-12 | Medium | Fixed | The console reported every fallback-resolve 404 as "Track C backend is required", including resolver answers of `PACKAGE_NOT_MIRRORED` with a precise reason — sending operators hunting a deployment problem that did not exist. |
| E2E-13 | Medium | Fixed | Enrollment failure had no backoff: a 429/5xx/transport failure retried immediately and hot-looped against a struggling server. |
| E2E-14 | Medium | Fixed | `run_scan` could race the heartbeat's periodic inventory/trivy work; concurrent trivy executions on one host were unserialised. |
| E2E-15 | High | Fixed | In development, `resolveServerUrl` returned the configured origin before looking at the request, and `run-windows.ps1` pins `VMR_PUBLIC_URL=http://localhost:3001` when unset — every downloaded installer baked `localhost` into the agent config, so a remote host pointed at itself and could never enroll. |

### E2E-01 — result-key collision is a refusal the agent can act on

- **Fix:** `backend/src/lib/command-store.ts` maps the Prisma `P2002` on the
  cross-device unique `fingerprint` to a typed 409 `RESULT_KEY_ALREADY_BOUND`
  (naming the holding device); `backend/src/modules/agent/routes.ts` returns
  that 409 instead of 503. Agent side:
  `registerResultKeyWithRotation()` in `agent/supervisor/main.go` generates
  and persists a fresh key on that one code and retries once. Revoking or
  stealing the other device's row was rejected: a revoked row still occupies
  the unique index, and stealing would let one host sign results for another.
- **Tests:** `backend/src/lib/result-key-collision.test.ts`,
  `agent/supervisor/result_key_rotation_test.go` (the latter's pool-latch
  hazard was later fixed as LVM-005 in the 2026-11-24 campaign).

### E2E-02 — `run_scan` reports its outcome

- **Fix:** the handler is extracted to `handleRunScan()` (collector behind
  the `scanInventory` seam) and returns `(stdout, exitCode)`; `execute`
  falls through to `reportCommandResult` like every other action. A failed
  push still reports (exit 1, payload queued for replay) instead of going
  silent. The stale-identity `os.Exit(1)` stays in the handler.
- **Tests:** `agent/supervisor/run_scan_result_test.go` drives a signed
  envelope through `heartbeat`/`execute` and reads the result POST off the
  wire for both the pushed and push-failed cases, with the inventory POST
  count as positive control.

### E2E-03 — swept retries are dispatchable immediately

- **Fix:** `backend/src/worker/task-timeouts.ts` passes `recordAttempt:
  false` on the retry re-sign; the placeholder stamp on a `scheduled` row no
  longer creates a live reservation. The real wire envelope is still minted
  at dispatch by the task-attempt path.
- **Tests:** `backend/src/worker/retry-resign-nonce.test.ts` sweeps a real
  overdue task, asserts the retry exists and was re-signed (positive
  control), then proves `beginCommandAttempt` on it succeeds.

### E2E-04 — staged trivy binary is repaired executable

- **Fix:** `ensureExecutable()` in `agent/supervisor/main.go`, applied on
  both the already-staged fast path and after download.
- **Tests:** `agent/supervisor/trivy_exec_test.go`.

### E2E-05 — queue replay does not touch device status

- **Fix:** `queueReplayVerdict()` isolates replay outcomes from
  `noteDeviceStatus`; `drainQueue` no longer calls it.
- **Tests:** `agent/supervisor/queue_replay_test.go`.

### E2E-06 — severity bands are risk bands; labels corrected

- **Decision (operator, 2026-12-06):** keep the riskScore bands; relabel
  honestly. Full record:
  `docs/decisions/2026-12-06-risk-bands-are-not-severity.md`. Rejected:
  re-deriving bands from CVSS (changes counts, matrix and saved
  `?severity=` links at once, discards KEV/EPSS/criticality) and a
  dual CVSS surface as the fix (legitimate later, not a correction).
- **Fix:** display-only rename — Findings and device-page filters now read
  "Risk band" with options "Risk ≥90 / 70–89 / 40–69 / <40"; Reports tiles
  read "Open/Fixed highest-risk" and the matrix "Findings by OS and risk
  band"; dashboard widget "RISK MIX" with risk-range axis labels (band
  `name` values retained for the `?severity=` click-through) and the
  dashboard table column headed "Risk band". API values, thresholds and
  counts unchanged.
- **Tests:** updated label assertions in `filter-state.test.ts` (drives the
  filter through its visible label; proven red against the old label; header
  scoped line now "1 highest-risk"),
  `findings-query.test.tsx`, `period-contract.test.tsx`,
  `already-fixed-pages.test.tsx`, `widgets.test.tsx`. Evidence for the complaint itself: CVSS 9.1 →
  `riskScore=49` (Medium); live distribution crit=0, high=2, med=902,
  low=607 on a fleet with CVSS-critical findings. One derivation existed
  throughout (`normalizeSeverityBand`, report summary) — this was a
  labeling defect, not a consistency bug.

### E2E-07 — auto-remediation deferred until resolution, open-status guard

- **Fix:** ingest collects auto-remediation contexts
  (`state.deferredAutoRemediate`, flushed in `ingest.ts` after both
  resolution passes); all three former call sites push instead of calling.
  `maybeAutoRemediate` (`backend/src/modules/inventory/auto-remediate.ts`)
  re-reads the finding and returns silently unless its status is in
  `FINDING_AUTOMATION_MUTABLE` — also covering the backlog sweep racing a
  worker that just closed the row.
- **Tests:** `backend/src/modules/inventory/auto-remediate-open-status.test.ts`
  (negative cases for `verified_fixed` and `false_positive`, plus the
  open-finding positive control that must create the task).

### E2E-08 — verify prefers the finding's own fixed version

- **Fix:** `backend/src/modules/remediation/agent-verify-routes.ts` parses
  `evidenceJson` before deriving the target
  (`candidateTargetVersionFor`): params target, then
  `evidenceJson.fixed` / `evidenceJson.fixedVersion`, then the
  Vulnerability row.
- **Tests:** positive control in
  `backend/src/modules/remediation/verify-no-finding.test.ts` (evidence
  fixed `2.0` installed vs Vulnerability `fixedVersion` `9.9.9`).

### E2E-09 — Lifecycle default scope includes `extended_support`

- **Fix:** `DEFAULT_EOL_SCOPE` / `inDefaultEolScope()` in
  `frontend/lib/lifecycle-summary.ts`; `frontend/app/eol/page.tsx` uses the
  predicate and the empty-state copy no longer claims unsupported hosts are
  "inside their vendor support window".
- **Tests:** `frontend/lib/lifecycle-summary.test.ts`.

### E2E-10 — post-validation rate is task over task

- **Fix:** `backend/src/modules/report/summary.ts` recomputes
  `validationRate` as verified tasks ÷ terminal-success tasks; findings
  coverage (findings ÷ findings) is published separately as
  `validationRateRaw`. The old wire mapping published the findings-over-
  tasks quotient under the `validationRate` name.
- **Tests:** `backend/src/modules/report/validation-rate-units.test.ts`
  (3 closed findings, 2 tasks → 50, not 150).

### E2E-11 — verifying a finding-less task is refused, never a verdict

- **Fix:** `backend/src/modules/remediation/agent-verify-routes.ts` refuses
  before any write with 409 `NO_FINDING` for finding-less actions other
  than `self_update` / `offline_pkg_install` (which read device truth), and
  the old `no-finding` fallthrough now throws instead of returning
  `verified: false`. Console half: `canVerifyTask()` in
  `frontend/lib/remediation-verify.ts` (rendered via
  `frontend/components/remediations/task-actions.tsx` / `task-table.tsx`);
  the server list is authoritative and the UI mirror is documented as such
  in both files.
- **Tests:** `backend/src/modules/remediation/verify-no-finding.test.ts`
  (409 **and** the row still `success` with no verification written),
  `frontend/lib/remediation-verify.test.ts`.

### E2E-12 — a resolver 404 is not a missing backend

- **Fix:** `fallbackResolveError()` in `frontend/lib/fallback-resolve.ts`
  distinguishes `404 + PACKAGE_NOT_MIRRORED` (surfaces the resolver's
  reason) from an unknown-endpoint 404.
- **Tests:** `frontend/lib/fallback-resolve.test.ts`.

### E2E-13 — enrollment backs off on transient failures

- **Fix:** `enrollRetryDelay()` in `agent/supervisor/main.go` (30–60 s
  jittered for 429/5xx/transport, 0 for other 4xx); the caller sleeps
  before exiting.
- **Tests:** `agent/supervisor/enroll_backoff_test.go`.

### E2E-14 — scans are serialised per host

- **Fix:** `scanMu` / `withScanLock()`; `runTrivy` is a serialised wrapper
  over `runTrivyLocked`.
- **Tests:** `agent/supervisor/scan_mutex_test.go`.

### E2E-15 — a loopback configured origin does not win in development

- **Fix:** `isLoopbackOrigin()` in `backend/src/lib/net.ts`;
  `resolveServerUrl` order is now explicit `?serverUrl=` → non-loopback
  configured → non-loopback Host → LAN primary → configured loopback only
  when the host has no other address. Production behavior is unchanged
  (configured-origin-only, fail-closed).
- **Tests:** `backend/src/lib/server-url-loopback.test.ts` (loopback loses
  to a LAN Host; non-loopback configured and explicit query still win).

## Verification (re-run on HEAD `c5e4606`, 2026-12-06)

- Backend: `tsc -p tsconfig.check.json --noEmit` = 0. The six regression
  files above: 16 passed. Targeted suites for every touched module
  (report, remediation, inventory, agent, worker timeouts/dispatch,
  lib net/result/command-store consumers): 121 files / 775 tests passed
  (pre-split tree, 2026-11-26 run recorded during the campaign).
  Full backend suite on HEAD (`npx vitest run --fileParallelism false`,
  stack stopped, 2026-12-06): 460 files — 4171 passed, 11 failed,
  8 skipped. The 11 are pre-existing on HEAD and unrelated to this
  campaign (this session changed no backend code): 7 deterministic —
  `src/modules/ai/routes.test.ts` (4: `/ai/models` answers 401 where the
  test expects the 429 rate-limit bucket), `src/modules/ai/usage.test.ts`
  (1: token-cap preflight resolves instead of rejecting one token over),
  `src/lib/finding-risk-v2.test.ts` (2: exposure score 51 vs expected 52);
  and 4 load flakes under the full run that pass standalone
  (`tests/p0-provider-foundation.test.ts` 3, `src/lib/be060.test.ts` 1 —
  both green in isolation on the same day). Every touched-module suite
  above is green.
- Frontend: `tsc --noEmit` = 0; the three new lib suites 7 passed; full
  `vitest run` 109 files / 1533 tests passed (run again after the E2E-06
  relabel: same 109 / 1533); eslint on the touched files
  0 errors (warnings are the repo's accepted `any` baseline). Two
  pre-existing repo-wide eslint errors in `frontend/lib/findings-actions.ts`
  (from later F-06 work, unrelated to these findings) were left as a
  targeted `react-hooks/refs` suppression — the ref identity is that
  effect's documented refresh signal and its tests pass unchanged.
  `next build` via `scripts/rebuild.ps1` = OK.
- Agent: `go vet ./...` = 0; `go test ./... -count=1` = ok (113.5 s),
  including `run_scan_result_test.go` and `result_key_rotation_test.go`.
- Live (Playwright against the rebuilt stack, 2026-12-06):
  - `/eol` default table lists the `extended_support` fixture host
    (Ubuntu 18.04, 1284 days past EOL) without any `?state=` filter.
  - `/reports` POST VALIDATION tile reads 0% (bounded); API
    `validationRate=0`, `validationRateRaw=33` — no four-digit percentage.
  - `POST /remediations/:id/verify` on a finding-less `precheck` success
    answers 409 `NO_FINDING` and the row remains `success`; the queue row
    offers no Verify button, while a finding-linked success row does.
  - Fixture tasks used for the last check were deleted afterwards
    (task count back to the pre-check 8).
  - E2E-06 relabel (2026-12-06, after the operator decision): Findings
    filter labeled "RISK BAND" with no Severity label and a
    "highest-risk" header count; Reports tiles "OPEN HIGHEST-RISK" /
    "FIXED HIGHEST-RISK" and matrix title "Findings by OS and risk band";
    dashboard "RISK MIX" widget. Old strings ("Open critical",
    "SEVERITY MIX") absent.
- Documentation contract: `node --test scripts/documentation-contract.test.mjs`
  = 24 pass / 0 fail on HEAD with the new ledger and decision record present.
- E2E-06 relabel re-verified after the decision: frontend `tsc` = 0, the
  six affected suites (filter-state, period-contract, export-scope,
  already-fixed-pages, widgets, findings-query) 155 tests passed, eslint
  on touched files 0 errors; revert-proof — restoring the old "Severity"
  label turned filter-state red (6 failed), restored byte-exactly (hash
  verified) and green again (24 passed).
- All 15 findings are now Fixed; E2E-06 by the operator-decided relabel
  above.
