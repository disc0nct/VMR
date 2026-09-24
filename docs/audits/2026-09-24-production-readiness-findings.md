# VMR Production-Readiness Findings

## Campaign Metadata

- **Campaign:** VMR Production-Readiness Audit
- **Campaign date:** 2026-09-24
- **Scope:** frontend and UI/UX, backend/API/ORM, workers, agent protocol, operations/configuration, and cross-stack runtime verification
- **Approved design:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`
- **Implementation plan:** `docs/superpowers/plans/2026-09-24-production-readiness-audit.md`
- **Ledger initialized:** 2026-09-24T20:55:54.623Z
- **Pre-ledger snapshot commit:** `d5d7bdcf4d8610775c823b50cddb88cc8b753757` on `campaign/production-readiness`
- **Task 2 backend baseline recorded:** 2026-09-24T21:29:27.3178435Z (current backend execution evidence; full-suite gate ended 2026-09-24T21:25:09.6259217Z)
- **Evidence contract:** Every candidate records severity, exact file and line, affected flow, reproduction or static proof, root cause, blast radius, recommended fix, and regression-test strategy before it can be confirmed.
- **Canonical finding statuses:** `open`, `triaged`, `remediation_approved`, `in_progress`, `verified_fixed`, legacy alias `verified`, `failed`, `dismissed`, `false_positive`, and `risk_accepted`, as defined by `backend/src/lib/statuses.ts`.
- **ID allocation:** IDs are assigned sequentially within the owning subsystem prefix. The first available ID for each prefix is shown below; IDs are never reused after a finding is rejected or merged.

| Prefix | Subsystem | First available ID |
| --- | --- | --- |
| `FE` | Frontend | `FE-001` |
| `BE` | Backend/API/ORM | `BE-001` |
| `WK` | Workers | `WK-001` |
| `AG` | Agent | `AG-001` |
| `OP` | Operations | `OP-001` |

This document is the canonical cross-lane ledger. Audit-lane reports supply evidence; this ledger owns confirmation, stable IDs, deduplication, severity, and remediation-queue membership.

## Severity Summary

The severity vocabulary is taken verbatim from the approved campaign design.

| Severity | Definition | Confirmed | Open | Fixed | Rejected |
| --- | --- | ---: | ---: | ---: | ---: |
| P0 | Security breach, data loss/corruption, unsafe external action, or platform-wide outage. | 0 | 0 | 0 | 0 |
| P1 | Incorrect state or remediation, silent failure, race, persistent inconsistency, or user-blocking runtime fault. | 0 | 0 | 0 | 0 |
| P2 | Significant UI/UX inconsistency, performance bottleneck, observability gap, or operational fragility. | 2 | 2 | 0 | 0 |
| P3 | Maintainability, documentation, or cosmetic polish. | 0 | 0 | 0 | 0 |

The counts describe the ledger after the Task 2 backend baseline. They are not a claim that later lanes will find no defects.

## Confirmed Findings

| ID | Severity | Subsystem | Status | File | Flow | Root Cause | Fix Commit | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

| `BE-001` | P2 | Backend/API/ORM | open | `backend/src/modules/audit/chain.test.ts:25-41,57-59` | Authenticated Auditor `GET /api/v1/audit/verify` full-chain recomputation and its two default-timeout tests | Full-chain work is exercised by tests without a per-test budget even though the same file documents an 83k+ event chain; the hydrated 106k-event run timed out at the 5-second default | not-applicable-before-fix | [BE-001 evidence block](#be-001-evidence-block) |
| `BE-002` | P2 | Backend/API/ORM | open | `backend/tests/global-setup-isolated-db.mjs:19-49`; `backend/tests/msu-fetch.integration.test.ts:40-44,66-73` | Fresh-worktree/CI backend test bootstrap and MSU integration fixture loading | Tests depend on ignored `dev.db` and signed `agent/dist/msu` assets that a clean checkout does not contain and CI does not provision | not-applicable-before-fix | [BE-002 evidence block](#be-002-evidence-block) |

Both rows are evidence-backed Task 2 baseline concerns. `BE-001` is not a claim that the current full-suite gate failed; the current run passed, but the prior timeout observation and near-threshold timings remain reproducible risk. `BE-002` is a test-hermeticity/operational-fragility finding, not a production-data finding.

### Evidence-block contract

A confirmed-findings row is incomplete without one matching evidence block. The table is the index; the block is the authoritative proof record. Every block must include every field below before the finding can enter a remediation queue.

| Required field | Required content |
| --- | --- |
| Exact file and line | The production path and precise line or range that establishes the defect. |
| Affected user or operational flow | The reachable user journey, API flow, worker path, agent exchange, or operational procedure affected. |
| Reproduction or static proof | A reproducible request, timer, browser sequence, test, or direct static proof tied to the reachable path. |
| Blast radius | The affected tenants, roles, devices, records, platforms, or operational states, including the safe boundary of impact. |
| Root cause | The causal code, configuration, contract, or process condition that produces the behavior. |
| Recommended fix | The smallest root-cause fix and the files or interfaces it changes. |
| Regression test strategy | The focused failing test or the concrete reason a test is impossible, plus the command that proves the fix. |

For every confirmed ID, append a block in this form:

```markdown
#### `<ID>` evidence block
- Exact file and line: `<path>:<line-or-range>`
- Affected user or operational flow: `<flow>`
- Reproduction or static proof: `<steps-or-proof>`
- Blast radius: `<scope>`
- Root cause: `<cause>`
- Recommended fix: `<fix>`
- Regression test strategy: `<test-and-command-or-explicit-exception>`
- Fix commit: `<sha-or-not-applicable-before-fix>`
- Verification: `<targeted-and-full-gate-evidence>`
```

The `Verification` cell in the confirmed-findings table must link to the matching block. A row without that link is not a confirmed finding.

#### `BE-001` evidence block

- Exact file and line: `backend/src/modules/audit/chain.test.ts:25-41,57-59`
- Affected user or operational flow: An Auditor or any authenticated caller of `GET /api/v1/audit/verify` waits for a full audit-chain recomputation; the two tests at lines 25 and 36 also exercise that endpoint.
- Reproduction or static proof: Static proof shows that the two endpoint tests have no per-test timeout, while the file comments at lines 57-59 explicitly describe an 83k+ event full recompute and grant 180 seconds only to the separate tamper test at line 59. In the current command `npx vitest run --fileParallelism false` (start `2026-09-24T21:20:26.7848000Z`, exit `0`, 282.841 s wall), the two default-timeout tests took 3,403 ms and 3,245 ms. A prior hydrated controller observation on the 106k-event copied chain reported 1,184 passed, 2 failed, and 2 skipped, with these two tests timing out at 5 seconds; that historical run's timestamp and duration were not supplied, so they are not invented here.
- Blast radius: Large audit histories make the verification endpoint and its regression tests latency-sensitive; the affected safe boundary is read-only audit verification and test reliability, not a demonstrated hash-integrity mutation or data loss.
- Root cause: Full-chain recomputation is proportional to the event count, while the endpoint tests inherit Vitest's 5-second default and the production-sized fixture has no bounded performance budget.
- Recommended fix: Measure and reduce or bound the full-chain verification cost where possible, and give any intentional large-chain test an explicit stable budget; do not mask a production latency regression by changing only the test timeout.
- Regression test strategy: Run `npx vitest run src/modules/audit/chain.test.ts --fileParallelism false` repeatedly against a deterministic large copied chain, record the two endpoint timings, then run `npx vitest run --fileParallelism false`; the fix must keep the endpoint within its agreed budget without weakening tamper detection.
- Fix commit: `not-applicable-before-fix`
- Verification: Current full-suite evidence is recorded in `docs/audits/2026-09-24-baseline.md`; exit `0` with 1,186 passed, 2 skipped, and 0 failed. The current pass does not close the timeout-sensitivity finding.

#### `BE-002` evidence block

- Exact file and line: `backend/tests/global-setup-isolated-db.mjs:19-49`; `backend/tests/msu-fetch.integration.test.ts:40-44,66-73,103-105`; ignore rules `.gitignore:17-18,45`
- Affected user or operational flow: A fresh Windows worktree or CI job running `npx vitest run --fileParallelism false` must obtain the seeded SQLite baseline and genuine signed MSU bytes before backend tests can execute reliably.
- Reproduction or static proof: At `2026-09-24T21:29:27.2238523Z`, `git check-ignore -v backend/prisma/dev.db backend/prisma/test.db agent/dist/msu/windows10.0-kb5066587-x64-ssu.msu agent/dist/msu-catalog.json` exited `0` and identified all four paths as ignored. The same capture reported `backend/prisma/dev.db EXISTS=True`, the MSU file and catalog `EXISTS=True`, and the optional posture mirror `EXISTS=False`. The global setup only copies `dev.db` when it exists and otherwise creates a schema-only database, while the MSU test directly stats and reads the ignored genuine file. The prior unhydrated controller run reported 16 fixture-dependent failures; its timestamp and duration were not supplied.
- Blast radius: Clean worktrees and CI can fail before meaningful assertions or substitute an empty database for realistic seeded state; the issue affects test/review reproducibility, not the live database or production remediation state.
- Root cause: Required database and signed fixture assets are operator-staged ignored files rather than versioned inputs or an explicit CI/bootstrap provisioning contract.
- Recommended fix: Add deterministic, hash-checked fixture provisioning to the test bootstrap or CI, or make the tests self-seed and generate the required fixture; document the source and lifecycle of every required asset.
- Regression test strategy: From a clean checkout with the ignored paths absent, run `npx vitest run --fileParallelism false`; add a CI assertion that fixture provisioning occurs before the suite and that no test depends on a workstation-only copy.
- Fix commit: `not-applicable-before-fix`
- Verification: The ignore/static proof is the 94 ms command recorded in `docs/audits/2026-09-24-baseline.md`; the hydrated current suite passed with exit `0`, but that pass was conditional on locally copied ignored assets and does not close the hermeticity finding.

## Rejected Candidates

| Candidate | Source lane | Reason for rejection | Evidence reference |
| --- | --- | --- | --- |

No candidates have been rejected at ledger initialization. Unsupported speculation and candidates that depend on an impossible production state are recorded here rather than counted as findings.

## Cross-Lane Duplicates

| Primary ID | Duplicate report | Merge rationale | Evidence reference |
| --- | --- | --- | --- |

No cross-lane duplicates have been identified at ledger initialization. Reports sharing a root cause will be merged under one stable ID while preserving all affected flows in the primary row.

## Remediation Queues

| Queue | Finding IDs | Count | Promotion rule |
| --- | --- | ---: | --- |
| P0 | None | 0 | Highest-severity queue; begin before any lower-severity remediation. |
| P1 | None | 0 | Resolve after P0 is clear. |
| P2 | `BE-001`, `BE-002` | 2 | Resolve after P1 is clear. |
| P3 | None | 0 | Resolve after P2 is clear. |

Queues are populated by the canonical triage task after lane evidence is verified. A queue is never populated from an unverified candidate.

## Verification Log

Verification entries are appended when the documentation checks and subsequent campaign gates are executed. The first two rows retain the Task 1 documentation-check evidence; the Task 2 rows record the current repository, backend, schema-parity, and fixture-proof commands. The post-commit confirmation is appended to the task report. The forbidden-marker command is stored in the baseline cross-reference rather than copied literally here: this file is the command's scan target, so embedding the command in this table would make the command match its own evidence record.

| Timestamp | Check | Exact command | Exit code | Test/file count | Duration | Result |
| --- | --- | --- | ---: | --- | --- | --- |
| 2026-09-24T21:13:45.411Z | Documentation whitespace | `git diff --check` | 0 | 0 output lines | 64 ms | Pass; no errors; Git emitted only line-ending normalization warnings. |
| 2026-09-24T21:13:45.517Z | Forbidden-marker scan | [Exact command and rationale in the baseline cross-reference](2026-09-24-baseline.md#exact-forbidden-marker-scan-command) | 0 | 0 matching lines | 2 ms | Pass; no matches; the executable command is kept outside this scan target to avoid self-matching. |
| 2026-09-24T21:19:30.9587087Z | Repository HEAD | `git rev-parse HEAD` | 0 | N/A | 60 ms | `c92284cd3176e8182325f96b071d9c0cfae2aacd` |
| 2026-09-24T21:19:34.9119375Z | Repository status | `git status --short` | 0 | 0 output lines | 68 ms | Clean working tree before Task 2 documentation edits |
| 2026-09-24T21:19:38.0369175Z | Node.js version | `node --version` | 0 | N/A | 41 ms | `v24.20.0` |
| 2026-09-24T21:19:40.8291123Z | npm version | `npm --version` | 0 | N/A | 468 ms | `11.19.0` |
| 2026-09-24T21:19:45.1859518Z | Go version | `go version` | 0 | N/A | 50 ms | `go version go1.27.0 windows/amd64` |
| 2026-09-24T21:19:51.6559238Z | SQLite Prisma generation | `npx prisma generate --schema=prisma/schema.sqlite.prisma` | 0 | N/A (generator) | 2,542 ms | Prisma Client v5.22.0 generated in 172 ms |
| 2026-09-24T21:19:58.2663079Z | Schema parity | `npx vitest run src/lib/pg-parity.test.ts --fileParallelism false` | 0 | 1 file; 3 tests passed | 2,032 ms | Pass; Vitest duration 748 ms |
| 2026-09-24T21:20:08.1176113Z | Backend typecheck | `npx tsc -p tsconfig.check.json --noEmit` | 0 | N/A (compiler) | 10,038 ms | Pass; no diagnostics |
| 2026-09-24T21:20:26.7848000Z | Complete backend suite | `npx vitest run --fileParallelism false` | 0 | 186 files; 1,186 passed; 2 skipped; 1,188 total | 282,841 ms | Pass; 0 failed; Vitest duration 280.75 s |
| 2026-09-24T21:25:21.4595485Z | Backend production build | `npx tsc -p tsconfig.json` | 0 | N/A (compiler) | 8,845 ms | Pass; no diagnostics |
| 2026-09-24T21:29:27.2238523Z | Ignored-asset proof | `git check-ignore -v backend/prisma/dev.db backend/prisma/test.db agent/dist/msu/windows10.0-kb5066587-x64-ssu.msu agent/dist/msu-catalog.json` | 0 | N/A | 94 ms | All requested paths are ignored; see `BE-002` |
| 2026-09-24T21:34:41.6497665Z | Task 2 documentation whitespace | `git diff --check` | 0 | 0 output lines | 75 ms | Pass; only line-ending normalization warnings |
| 2026-09-24T21:34:46.6874363Z | Task 2 forbidden-marker scan | [Exact command and rationale in the baseline cross-reference](2026-09-24-baseline.md#exact-forbidden-marker-scan-command) | 0 | 0 matching lines | 13 ms | Pass; no matches |
