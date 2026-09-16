# Round 4 — Production-Readiness Sweep (2026-09-15)

Mission (operator brief): re-test the platform against the findings it already holds; make every
functionality work correctly; close gaps; prove auto-verify + auto-remediation; reduce false
positives/negatives; guarantee a package name on every finding. Executed as a complex task:
parallel read-only investigators -> serialized TDD fixes -> live fleet verification -> full suites.

## Ground truth found first (investigation subagents + DB audit)
- The model is `Finding` (unique `deviceId+vulnerabilityId`); "package" is NOT a column - the UI
  derives it from `evidenceJson` with ad-hoc chains. **3,518 / 7,684 findings (46%) rendered a blank
  Package cell**: 3,512 windows-os catalog rows (identity in `evidence.os.*`), 5 trivy rows with a
  literal `pkg:""` (agent read only `PkgName`), 1 EOL detector (by design package-less).
- Auto-remediation was broken at BOTH ends: the trigger existed only for alias-correlation *new*
  findings (trivy-path never auto-created), and tasks parked in `scheduled` were **never dispatched**
  (agent polls `dispatched` only; no scheduler existed) - "automatic patching" stopped at queue
  insertion. `scan_freq` policies were stored theater; `scan_frequency_hours`/`default_scan_group`
  settings unconsumed; the Settings "KEV requires two approvals" switch was decorative;
  `Finding.status` had three diverging vocabularies; `false_positive`/`risk_accepted` did not exist
  (dismissed was the only operator exit); rollback left `verified_fixed` findings looking fixed;
  the device remediate fallback could pass `"openssl"` as a package name when identity was unknown.
- `software_remove`/verify readers could resurrect a dismissed FP (reopen set) - verified NOT a bug
  (reopen only from `verified_fixed|failed`) - kept as-is with a regression test.

## Fixes (all TDD: failing test first, live-verified after)
| Area | Change | Files |
|---|---|---|
| Package identity | Canonical `deriveFindingPackage` (BE+FE mirror): software>pkg>package>OS label>EOL label>priorEvidence>target; `??`-vs-`""` blank-cell bug eliminated | lib/finding-package.ts(+.test), frontend/lib/finding-package.ts(+.test) |
| | windows-os + EOL evidence now carry `pkg` at write time | lib/lifecycle-sync.ts |
| | **Backfill stamped all 3,518 blank rows (0 unfixable); live audit: 0/7,684 blanks** | scripts/backfill-finding-package.ts |
| | Agent trivy parser: `pkg = PkgName||PkgID||PkgPath` (pure fn + go test); same-name-different-CVE secondaries kept as `alsoPkgs`; reopen MERGES prior identity (no clobber) | agent main.go(+test), inventory routes trivy block(+4 red-green tests) |
| Auto-remediation | `scheduled` -> `dispatched` by new worker through the real gate stack (window/blackout/freeze/blast/mutex/precheck) (GAP1) | worker/auto-dispatch.ts(+4 tests) |
| | Trigger extracted (`maybeAutoRemediate`) and now fires for TRIVY findings + reopen + a RETROACTIVE backlog sweep (toggle enable patches existing open findings) (GAP2/GAP4) | inventory routes, sweep in auto-dispatch(+tests) |
| | pip/npm evidence routes to pip_update/npm_update (apt cannot fix a pip package); multi-fix targets reduced to first fixed; doomed auto-tasks (manager/KB gate) FAIL honestly once instead of queue-piling; rescan-on-success independent of the verify toggle (GAP5) | trigger + worker + result route |
| Verification | Inconclusive parks as `verify_failed` (not `failed`) with finding -> `failed`; failed executions reset `in_progress` findings -> `failed` (no zombies); auto/manual verify never overwrites operator-closed rows; retry accepts verify_failed (GAP6) | lib/auto-verify.ts, remediation routes(+2 tests) |
| FP/FN hygiene | `false_positive` (Analyst+) + `risk_accepted` (Operator+, justification required): hidden by default, exempt from reopen/resolvers/SLA/report math, triage modal + tabs in UI; KEV two-approvals switch made REAL (platform setting > policy config); scan_freq + scan_frequency_hours + default_scan_group all honored (GAP7/GAP8) | vuln routes, statuses.ts, triage UI, approve core, scan-scheduler.ts(+3 tests), settings(+FE) |
| Workflow | `POST /remediations/bulk-create` (multi-select -> per-ecosystem tasks, honest skips) + toolbar Remediate button (GAP3); single-device console fixed (`|| "openssl"` fallback removed) | remediation routes(+test), findings page |
| Status machine | findings carry `remediation_approved`/`in_progress` end-to-end incl. rollback -> finding reopened + inverse task in_progress; rollback-no-more-zombies | remediation routes(+flow tests) |

## Live fleet verification (3 VMs, prod binaries `0.2.0+69ab5b436406`/`1d0f06e3f254`/`8a80d844fbdd`)
- Armed auto-remediation (requireApproval=false, threshold 41, allowActions pkg_update+pip_update):
  **100+ `remediation.auto_created` events within ~3 min** from the backlog sweep; the auto-dispatch
  worker delivered real commands (audit: `auto_dispatched`->`dispatched`->`succeeded`), rescans ran,
  honest outcomes landed: **28 SUCCEEDED / 14 FAILED / 8 VERIFY-FAILED / 5 findings auto-flipped to
  `verified_fixed` via scanner-absence** - the versioned `linux-headers-*-46-generic` rows correctly
  refused to "verify" against an impossible target (exactly the FN this used to hide).
- Pip chain proven on-host: `pip_update sqlparse==0.6.0` executed via agent -> honest `exit 1` (the
  host's mirror index tops out at 0.5.5) -> task failed -> **finding auto-reset from in_progress to
  `failed`** (zombie-finding fix live). Demo scope then pruned (114 rejected) and config restored to
  safe defaults (auto-rem OFF, breaker reset, demo policy deleted).
- FP persistence: urllib3 backport finding marked `false_positive` with reason -> **survived a full
  live trivy scan cycle still false_positive** (hidden-by-default, explicit-tab visible).
- UI sweep (browser, logged in): Package column populated on every row incl. all 2,339 Win7
  `Windows 7 (7601)` rows; In-Progress/False-Positive tabs live; bulk toolbar Remediate honestly
  refused an OS-level selection (`created:0, skipped:1` + audited); Settings shows the now-real KEV
  switch + scan scheduler controls; kanban VERIFY FAILED column populated.
- Audit hash chain valid (101.9k+ events) through every phase; all demo artifacts purged.

## Verification status
- Backend: 129 files / ~720 tests green (2 legacy expectations updated to the NEW intended
  lifecycle, 3 borderline 5s timeouts raised to 20s with reason); `tsc --noEmit` clean.
- Frontend: tsc clean, eslint 0 errors (pre-existing `auditor's` JSX entity fixed), vitest 56/56.
- Agent: go vet + full go test green (new parser test), 4 flavors rebuilt + staged, fleet
  self-updated LIVE.

## Remaining honest gaps (documented, not stubbed)
- Wusa-success on 22H2+ fixture (unchanged, needs external Vagrant box).
- Trivy's own kernel-headers remediation semantics: platform now surfaces the impossible target
  honestly instead of auto-healing it (auto-remove superseded headers = future enhancement).
- Multi-fix catalogs reduced to first fix (e.g. django "5.2.16, 6.0.7") - matches FE behavior;
  branch-aware selection would need distro/python metadata.

## Independent QA pass + remediation wave (same day)
A from-scratch review subagent (full suites re-run as its evidence: BE 129 files, FE 56/56, go
vet+test) found 5 HIGH / several MEDIUM residual issues in the sweep's first day; ALL fixed
TDD (new `worker/qa-hardening.test.ts` 6/6 + the 47-test affected-set green):
1. **bulk-create tenant leak** (TN2 class): cross-tenant findingIds would have queued tasks on
   foreign hosts -> `currentTenantId` guard, honest skip reason.
2. **Rejected-task resurrection**: the 24h verify-loop guard let the backlog sweep re-queue an
   operator-rejected finding daily -> REJECTED is now a PERMANENT suppression for the sweep
   (a human "no" stands; scan-driven trigger retries keep the 24h semantics).
3. **Target-stamped identity swept as package**: `pkg_update 'poetry.lock'` doomed tasks from the
   rotation window -> sweep + preview now apply the raw-package rule (pkg !== target) + the same
   SAFE/INVALID pkg contract as manual create (defense-in-depth vs the agent's safeShellToken).
4. **Sweep starvation**: fixed-risk blockers at the top could starve lower candidates forever ->
   rotating window (offset advances 25/tick, wraps) - every row is eventually visited.
5. **Double-dispatch race**: re-scheduling an already-dispatched task (manual click racing the
   worker) re-pushed commands and re-snapshotted rollbackJson mid-flight -> core now refuses
   dispatched/executing with 409 (single-shot dispatch).
6. Preview lists no longer promise OS/EOL-targeted auto tasks; recent-attempt list includes
   verify_failed. Trivy-path trigger got vendor routing parity (pip/npm evidence -> right
   manager) + `firstFixed` moved to the shared lib (single derivation).
7. `verify_failed` tasks are now deletable (was an operator dead-end); needs-attention digest
   precedence bug fixed (verify_inconclusive/MANAGER_MISSING no longer mislabeled "retries
   exhausted"); wait-audits de-spammed across alternating block codes; `risk_accepted` visible
   via its own tab; dashboard/widget param builders use the canonical derivation; FINDING_SETTLED
   made semantically correct (rolled_back is a TASK status; findings reopen on rollback instead);
   report/SLA consume the shared constant; CSV export gained a quoted `package` column (the PDF
   table stays as-is - no blank Package, but no package column at all, documented); backfill
   hardened against null-parsing evidence; Scan status comment completed.
8. Accept-as-is (documented): auto workers act fleet-wide by design (tasks carry each finding's
   own tenantId; dispatch targets only that device's agent) - per-tenant policy scoping is a
   multi-tenant deployment concern, not a leak.
