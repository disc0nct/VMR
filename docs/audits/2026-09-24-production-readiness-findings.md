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
- **Task 3 frontend baseline recorded:** 2026-09-24T22:06:26.6473516Z (current frontend execution evidence; all four required frontend gates passed)
- **Task 4 agent/runtime baseline recorded:** 2026-09-24T22:16:44.0358595Z (current agent, build, backend-health, frontend-availability, and Lubuntu heartbeat read evidence; all required checks passed)
- **Evidence contract:** Every candidate records severity, exact file and line, affected flow, reproduction or static proof, root cause, blast radius, recommended fix, and regression-test strategy before it can be confirmed.
- **Canonical finding statuses:** `open`, `triaged`, `remediation_approved`, `in_progress`, `verified_fixed`, legacy alias `verified`, `failed`, `dismissed`, `false_positive`, and `risk_accepted`, as defined by `backend/src/lib/statuses.ts`.
- **ID allocation:** IDs are assigned sequentially within the owning subsystem prefix. The active first available ID for each prefix is shown below; historical availability statements are labeled as superseded when a later lane reserves a range; IDs are never reused after a finding is rejected or merged.

| Prefix | Subsystem | First available ID |
| --- | --- | --- |
| `FE` | Frontend | `FE-025` |
| `BE` | Backend/API/ORM | `BE-031` |
| `WK` | Workers | `WK-028` |
| `AG` | Agent | `AG-031` |
| `OP` | Operations | `OP-001` |

The Task 6 backend audit lane reserves `BE-003` through `BE-030` for its 28 lane-local candidates pending Task 11 triage. No `BE-###` candidate row is promoted by this integration; the active first available backend ID is `BE-031`. The tracked evidence is in [`2026-09-24-backend.md`](2026-09-24-backend.md), and baseline `BE-001`/`BE-002` remain cross-referenced without duplication.

The Task 7 worker audit lane reserves `WK-001` through `WK-027` for its 27 lane-local candidates pending Task 11 triage. No `WK-###` candidate row is promoted by this integration; the active first available worker ID is `WK-028`. The tracked evidence is in [`2026-09-24-workers.md`](2026-09-24-workers.md), and backend, operations, and agent findings remain cross-referenced without duplication.

The Task 8 agent audit lane reserves `AG-001` through `AG-030` for its 30 lane-local candidates pending Task 11 triage. No `AG-###` candidate row is promoted by this integration; the active first available agent ID is `AG-031`. The tracked evidence is in [`2026-09-24-agent.md`](2026-09-24-agent.md), and backend, worker, operations, and frontend overlaps are cross-referenced without duplicating IDs.

This document is the canonical cross-lane ledger. Audit-lane reports supply evidence; this ledger owns confirmation, stable IDs, deduplication, severity, and remediation-queue membership.

## Severity Summary

The severity vocabulary is taken verbatim from the approved campaign design.

| Severity | Definition | Confirmed | Open | Fixed | Rejected |
| --- | --- | ---: | ---: | ---: | ---: |
| P0 | Security breach, data loss/corruption, unsafe external action, or platform-wide outage. | 0 | 0 | 0 | 0 |
| P1 | Incorrect state or remediation, silent failure, race, persistent inconsistency, or user-blocking runtime fault. | 0 | 0 | 0 | 0 |
| P2 | Significant UI/UX inconsistency, performance bottleneck, observability gap, or operational fragility. | 2 | 2 | 0 | 0 |
| P3 | Maintainability, documentation, or cosmetic polish. | 0 | 0 | 0 | 0 |

The counts describe the ledger after the Task 2 backend, Task 3 frontend, and Task 4 agent/runtime baselines. Task 3 added no confirmed FE finding, and Task 4 added no confirmed AG or OP finding; the counts are not a claim that later lanes will find no defects.

## Confirmed Findings

| ID | Severity | Subsystem | Status | File | Flow | Root Cause | Fix Commit | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

| `BE-001` | P2 | Backend/API/ORM | open | `backend/src/modules/audit/chain.test.ts:25-41,57-59`; `backend/src/modules/audit/routes.ts:305-325` | Authenticated Auditor `GET /api/v1/audit/verify` full-chain recomputation and its two default-timeout tests | The production endpoint loads and verifies the entire audit chain at `routes.ts:305-325`; the two tests exercise that path without a per-test budget even though the same test file documents an 83k+ event chain, and the hydrated 106k-event run timed out at the 5-second default | not-applicable-before-fix | [BE-001 evidence block](#be-001-evidence-block) |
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

- Exact file and line: `backend/src/modules/audit/chain.test.ts:25-41,57-59`; production implementation `backend/src/modules/audit/routes.ts:305-325`
- Affected user or operational flow: An Auditor or any authenticated caller of `GET /api/v1/audit/verify` waits for a full audit-chain recomputation; the two tests at lines 25 and 36 also exercise that endpoint.
- Checkout provenance: `C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness`, branch `campaign/production-readiness`; backend commands were run from that worktree's `backend/` directory.
- Reproduction or static proof: The production implementation at `backend/src/modules/audit/routes.ts:305-325` loads all audit rows and calls `verifyChainDetailed`; the test file comments at lines 57-59 document an 83k+ event full recompute and grant 180 seconds only to the separate tamper test, while the two endpoint tests have no per-test timeout. Exact post-hydration controller run: start `2026-09-24 21:43:58`, duration `513.43 s`, command `npx vitest run --fileParallelism false`, exit `1`, summary `1 failed file; 2 failed tests; 1184 passed; 2 skipped`; the two failures were the 5-second timeouts for `GET /verify returns intact chain shape { chainValid, events, checkedAt }` and `GET /verify exposes valid alias mirroring chainValid (field-UI compat)`. Exact current run: start `2026-09-24T21:20:26.7848000Z`, exit `0`, 282.841 s wall, summary `186 files; 1186 passed; 2 skipped; 0 failed`, with those tests taking 3,403 ms and 3,245 ms. The current pass proves intermittency, not absence of the defect.
- Blast radius: Large audit histories make the verification endpoint and its regression tests latency-sensitive; the affected safe boundary is read-only audit verification and test reliability, not a demonstrated hash-integrity mutation or data loss.
- Root cause: Full-chain recomputation is proportional to the event count, while the endpoint tests inherit Vitest's 5-second default and the production-sized fixture has no bounded performance budget.
- Recommended fix: Measure and reduce or bound the full-chain verification cost where possible, and give any intentional large-chain test an explicit stable budget; do not mask a production latency regression by changing only the test timeout.
- Regression test strategy: Run `npx vitest run src/modules/audit/chain.test.ts --fileParallelism false` repeatedly against a deterministic large copied chain, record the two endpoint timings, then run `npx vitest run --fileParallelism false`; the fix must keep the endpoint within its agreed budget without weakening tamper detection.
- Fix commit: `not-applicable-before-fix`
- Verification: Current full-suite evidence is recorded in `docs/audits/2026-09-24-baseline.md`; exit `0` with 1,186 passed, 2 skipped, and 0 failed. The current pass does not close the timeout-sensitivity finding.

#### `BE-002` evidence block

- Exact file and line: `backend/tests/global-setup-isolated-db.mjs:19-49`; `backend/tests/msu-fetch.integration.test.ts:40-44,66-73,103-105`; ignore rules `.gitignore:17-18,45`
- Affected user or operational flow: A fresh Windows worktree or CI job running `npx vitest run --fileParallelism false` must obtain the seeded SQLite baseline and genuine signed MSU bytes before backend tests can execute reliably.
- Checkout provenance: `C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness`, branch `campaign/production-readiness`; backend commands were run from that worktree's `backend/` directory.
- Reproduction or static proof: The exact pre-hydration controller run started `2026-09-24 21:29:15`, lasted `466.50 s`, used `npx vitest run --fileParallelism false`, exited `1`, and summarized `10 failed files; 16 failed tests; 1139 passed; 33 skipped; 2 errors`. The failures were caused by missing ignored `backend/prisma/dev.db` and signed `agent/dist/msu` dependencies: the global setup falls back to a schema-only DB at `backend/tests/global-setup-isolated-db.mjs:41-49`, while the MSU test directly stats/reads the ignored genuine fixture at `backend/tests/msu-fetch.integration.test.ts:40-44,70-73,103-105`. The approved hydration command recorded at `2026-09-24T20:43:44.983Z` was exactly:

  ```powershell
  Copy-Item -LiteralPath 'C:\Users\disc0nect\Documents\VMR\backend\prisma\dev.db' -Destination 'C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness\backend\prisma\dev.db' -Force; New-Item -ItemType Directory -Path 'C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness\agent\dist\msu' -Force | Out-Null; Copy-Item -LiteralPath 'C:\Users\disc0nect\Documents\VMR\agent\dist\msu-catalog.json' -Destination 'C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness\agent\dist\msu-catalog.json' -Force; Copy-Item -LiteralPath 'C:\Users\disc0nect\Documents\VMR\agent\dist\msu-urls.json' -Destination 'C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness\agent\dist\msu-urls.json' -Force; Copy-Item -LiteralPath 'C:\Users\disc0nect\Documents\VMR\agent\dist\msu\windows10.0-kb4577586-x64.msu' -Destination 'C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness\agent\dist\msu\windows10.0-kb4577586-x64.msu' -Force; Copy-Item -LiteralPath 'C:\Users\disc0nect\Documents\VMR\agent\dist\msu\windows10.0-kb5066587-x64-ssu.msu' -Destination 'C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness\agent\dist\msu\windows10.0-kb5066587-x64-ssu.msu' -Force; Write-Output 'hydrated'
  ```

  A read-only .NET SHA256 verification using `FileShare.ReadWrite` ran at `2026-09-24T21:45:36.6978562Z` for 462 ms with exit `0`. The immutable pairs matched: `msu-catalog.json` `06DCDFA54266A415705F00198CD01B2B0258DC4E35ED0AC7B83EC4A897F19E2E`, `msu-urls.json` `CA3D163BAB055381827226140568F3BEF7EAAC187CEBD76878E0B63E9E442356`, `windows10.0-kb4577586-x64.msu` `31FCC225BE3388DA4A71DD7DE31CF9A7B3AF39607A3DC79DBF5CD08D25610F84`, and `windows10.0-kb5066587-x64-ssu.msu` `4584DB0EB51A61243341D88243235646E8A664B26BBD3D4FB7F2724AFD105F0E` (same source and worktree hashes). The live ignored DB pair was 118,898,688 bytes on both sides, but the read-time hashes were source `3FE7FCA413EAF017256B2E2686C8FD2B918623ADA7F68250733737BDB0B45CCD` and worktree `AEFC74C3988BE0EF1A842573BA71FF8DDB2B13FADEED27EE0DDE9E2534AB24FB`; the source was being read live and is not claimed byte-identical at verification time. The read-only primary check `git -C C:\Users\disc0nect\Documents\VMR status --short --untracked-files=all` returned `PRIMARY_STATUS=<clean>`. Because these assets are ignored, Git cannot provide retrospective before/after proof for their contents; the evidence is limited to the recorded one-way command, current hashes/status, and static inspection showing no primary-targeted write.
- Blast radius: Clean worktrees and CI can fail before meaningful assertions or substitute an empty database for realistic seeded state; the issue affects test/review reproducibility, not the live database or production remediation state.
- Root cause: Required database and signed fixture assets are operator-staged ignored files rather than versioned inputs or an explicit CI/bootstrap provisioning contract.
- Recommended fix: Add deterministic, hash-checked fixture provisioning to the test bootstrap or CI, or make the tests self-seed and generate the required fixture; document the source and lifecycle of every required asset.
- Regression test strategy: From a clean checkout with the ignored paths absent, run `npx vitest run --fileParallelism false`; add a CI assertion that fixture provisioning occurs before the suite and that no test depends on a workstation-only copy.
- Fix commit: `not-applicable-before-fix`
- Verification: The exact historical summaries, hydration command, current read-only hashes, current primary status, and static one-way command inspection are recorded above. The hydrated current suite passed with exit `0`, but that pass was conditional on locally copied ignored assets. Retrospective before/after proof for the ignored primary assets is unavailable, so no stronger preservation claim is made and the hermeticity finding remains open.

## Task 3 Frontend Baseline

Task 3 ran the four required frontend gates from `frontend/` in the approved order. The checkout was `C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness` on branch `campaign/production-readiness`. No frontend failure reproduced, so no `FE` finding was assigned. At that historical Task 3 point, `FE-001` was the first available frontend ID; this availability statement is **historical/superseded** by the Task 5 reservation of `FE-001` through `FE-024`, and the active allocator is now `FE-025`.

| Gate | Exact command | Exit code | Warning/error totals | Test/file count | Wall duration | UTC start timestamp | Result |
| --- | --- | ---: | --- | --- | ---: | --- | --- |
| Typecheck | `npx tsc --noEmit` | 0 | 0 warnings; 0 errors | N/A (compiler) | 3,603.545 ms | 2026-09-24T22:04:06.3300160Z | Pass; no diagnostics |
| ESLint | `npx eslint .` | 0 | 510 warnings; 0 errors; 3 fixable | N/A | 48,994.001 ms | 2026-09-24T22:04:13.2754034Z | Pass; no error-level diagnostics |
| Unit suite | `npx vitest run` | 0 | 1 tooling warning; 0 errors | 21 files; 141 passed; 0 failed; 141 total | 10,431.526 ms | 2026-09-24T22:05:26.6104948Z | Pass; Vitest reported 9.02 s |
| Production build | `npx next build` | 0 | 0 warnings; 0 errors | 17 app routes; 16 static; 1 dynamic; Proxy dynamic | 44,848.431 ms | 2026-09-24T22:05:41.7989206Z | Pass; compile, TypeScript, page-data collection, static generation, and route classification succeeded |

ESLint's exact summary was `510 problems (0 errors, 510 warnings)` followed by `0 errors and 3 warnings potentially fixable with the --fix option.` The warning breakdown was 490 `@typescript-eslint/no-explicit-any`, 7 `react-hooks/exhaustive-deps`, 9 `@typescript-eslint/no-unused-vars`, 3 unused eslint-disable directives, and 1 `@next/next/no-page-custom-font` advisory. The configured `any` rule is warn-by-design. The remaining advisories did not demonstrate a concrete correctness or accessibility failure in this baseline and are not confirmed defects.

The unit-suite warning was the Vite `configLoader: 'native'` compatibility notice for ESM syntax in the CommonJS-loaded `vitest.config.ts`; it did not prevent the suite from passing. The exact Vitest totals were `21 passed` test files and `141 passed` tests, with zero failed tests.

The build route output was:

```text
Route (app)
○ /
○ /_not-found
○ /audit
○ /devices
ƒ /devices/[id]
○ /eol
○ /findings
○ /icon.png
○ /integrations
○ /login
○ /policies
○ /posture
○ /remediations
○ /reports
○ /scans
○ /settings
○ /users

ƒ Proxy (Middleware)

○ (Static)   prerendered as static content
ƒ (Dynamic)  server-rendered on demand
```

The build reported `Compiled successfully in 12.5s`, `Finished TypeScript in 7.5s`, and static-page generation `17/17` in `1072ms` using 15 workers. The only tracked changes for Task 3 are the two requested audit documents; generated `.next` output is ignored.

## Task 4 Agent and Live-Runtime Baseline

Task 4 ran the four required agent gates from `agent/supervisor/` and then performed only safe reads against the already-running services. The checkout was `C:\Users\disc0nect\Documents\VMR\.worktrees\production-readiness` on branch `campaign/production-readiness`. No service was started, stopped, rebuilt, or mutated. No browser-level check is claimed.

| Gate or read | Exact command | Exit code | Test/file/count | Start timestamp | End timestamp | Duration | Result |
| --- | --- | ---: | --- | --- | --- | ---: | --- |
| Go vet | `go vet ./...` | 0 | Static check; one module package | 2026-09-24T22:14:43.8871738Z | 2026-09-24T22:14:51.4644461Z | 7,574.383 ms | Pass; no diagnostics |
| Go tests | `go test ./... -count=1` | 0 | 1 package; `ok vmr-agent`; non-verbose runner emitted no per-test count | 2026-09-24T22:14:54.4197246Z | 2026-09-24T22:15:22.2629683Z | 27,839.959 ms | Pass; no failures |
| Windows agent build | `go build -trimpath -o ..\dist\vmr-agent-windows-amd64.exe .` | 0 | One Windows amd64 binary; 12,596,224 bytes | 2026-09-24T22:15:29.8006485Z | 2026-09-24T22:15:32.2077194Z | 2,403.792 ms | Pass; output remains under ignored `agent/dist/` |
| Linux agent build | `$env:GOOS='linux'`<br>`$env:GOARCH='amd64'`<br>`$env:CGO_ENABLED='0'`<br>`go build -trimpath -o ..\dist\vmr-agent-linux-amd64 .`<br>`Remove-Item Env:GOOS`<br>`Remove-Item Env:GOARCH`<br>`Remove-Item Env:CGO_ENABLED` | 0 | One Linux amd64 binary; 11,830,308 bytes | 2026-09-24T22:15:38.1695642Z | 2026-09-24T22:15:42.7736332Z | 4,601.339 ms | Pass; environment variables removed |
| Backend health | `Invoke-RestMethod -Uri http://localhost:3001/health -TimeoutSec 5 \| ConvertTo-Json -Depth 8` | 0 | One health response | 2026-09-24T22:15:47.7542600Z | 2026-09-24T22:15:47.9248022Z | 168.111 ms | Pass; `status` was `ok` |
| Frontend availability | `$frontend = Invoke-WebRequest -UseBasicParsing -Uri http://localhost:3000 -TimeoutSec 5`<br>`$frontend.StatusCode` | 0 | One HTTP response | 2026-09-24T22:15:51.9562518Z | 2026-09-24T22:15:52.0881341Z | 128.377 ms | Pass; HTTP status `200` |
| Lubuntu heartbeat | Token-file-backed read-only `GET /api/v1/devices/cmu46j3fm03akvfd4ojs8ny64` | 0 | One device read | 2026-09-24T22:16:43.6493703Z | 2026-09-24T22:16:44.0358595Z | 383.994 ms | Pass; device was online |

The exact Go test output was:

```text
ok  	vmr-agent	26.054s
```

The exact backend health output was:

```json
{
    "status":  "ok",
    "version":  "0.1.0",
    "mode":  "on-prem",
    "cache":  "memory",
    "denormalize":  {
                        "findingsSeen":  3770,
                        "findingsUpdated":  0,
                        "tasksSeen":  101,
                        "tasksUpdated":  0,
                        "failed":  0,
                        "at":  "2026-09-24T19:15:09.595Z"
                    }
}
```

The frontend check returned only the status code, `200`. It did not inspect rendered application behavior.

For the heartbeat read, the existing primary token file `C:\Users\disc0nect\Documents\VMR\.vmr-token` was read into memory and used as a Bearer credential. The token value was never printed or written to either audit document. The exact request shape, with the credential intentionally represented as a variable rather than a value, was:

```powershell
$tokenPath = 'C:\Users\disc0nect\Documents\VMR\.vmr-token'
$token = [System.IO.File]::ReadAllText($tokenPath).Trim()
$headers = @{ Authorization = "Bearer $token" }
$response = Invoke-RestMethod -Uri 'http://localhost:3001/api/v1/devices/cmu46j3fm03akvfd4ojs8ny64' -Headers $headers -TimeoutSec 5
$device = $response.device
[pscustomobject]@{
    id = $device.id
    hostname = $device.hostname
    lastHeartbeat = $device.lastHeartbeat
    heartbeatAgeSeconds = $device.heartbeatAgeSeconds
    online = $device.online
} | ConvertTo-Json -Compress
```

Observed heartbeat evidence:

```json
{"id":"cmu46j3fm03akvfd4ojs8ny64","hostname":"user-virtualbox","lastHeartbeat":"2026-09-24T22:16:28.404Z","heartbeatAgeSeconds":15,"online":true}
```

No remediation was created or dispatched, and no device or other live record was mutated. All Task 4 gates passed, so no `AG` or `OP` finding was assigned; `AG-001` and `OP-001` remain the first available IDs for those subsystems.

## Rejected Candidates

| Candidate | Source lane | Reason for rejection | Evidence reference |
| --- | --- | --- | --- |

No candidates have been rejected through the Task 3 frontend or Task 4 agent/runtime baselines. Unsupported speculation and candidates that depend on an impossible production state are recorded here rather than counted as findings.

## Cross-Lane Duplicates

| Primary ID | Duplicate report | Merge rationale | Evidence reference |
| --- | --- | --- | --- |

No cross-lane duplicates have been identified through the Task 3 frontend or Task 4 agent/runtime baselines. Reports sharing a root cause will be merged under one stable ID while preserving all affected flows in the primary row.

## Remediation Queues

| Queue | Finding IDs | Count | Promotion rule |
| --- | --- | ---: | --- |
| P0 | None | 0 | Highest-severity queue; begin before any lower-severity remediation. |
| P1 | None | 0 | Resolve after P0 is clear. |
| P2 | `BE-001`, `BE-002` | 2 | Resolve after P1 is clear. |
| P3 | None | 0 | Resolve after P2 is clear. |

Queues are populated by the canonical triage task after lane evidence is verified. A queue is never populated from an unverified candidate.

## Verification Log

Verification entries are appended when the documentation checks and subsequent campaign gates are executed. The first two rows retain the Task 1 documentation-check evidence; the Task 2 rows record the current repository, backend, schema-parity, historical execution, and fixture-hydration proof commands; the Task 4 rows record agent, build, safe live-health, frontend-availability, and device-heartbeat reads. The post-commit confirmation is appended to the task report. The forbidden-marker command is stored in the baseline cross-reference rather than copied literally here: this file is the command's scan target, so embedding the command in this table would make the command match its own evidence record.

| Timestamp | Check | Exact command | Exit code | Test/file count | Duration | Result |
| --- | --- | --- | ---: | --- | --- | --- |
| 2026-09-25T03:24:34.6961058Z | Task 8 agent audit integration — structural/count/bracket-aware citation/table/non-promotion checks | [Exact command and captured output in 2026-09-24-agent.md](2026-09-24-agent.md#11-final-integration-verification) | 0 | 30 candidates; 12 rejected; 24 matrix rows; 34 cited files; 272 range occurrences; 247 unique path/range pairs; 0 citation failures; 0 canonical AG rows | N/A | PASS; sequential IDs, eight evidence fields per candidate, consistent matrix columns, all cited ranges in bounds, bracket-path probe passed; reservation `AG-001`–`AG-030`; allocator `AG-031`; no candidate promotion. |
| 2026-09-25T03:35:10.3488550Z | Task 8 agent audit review correction — final structural/count/bracket-aware citation/table/non-promotion checks | [Exact command and captured output in 2026-09-24-agent.md](2026-09-24-agent.md#11-final-integration-verification) | 0 | 30 candidates; 12 rejected; 24 matrix rows; 38 cited files; 287 range occurrences; 259 unique path/range pairs; 0 citation failures; 0 canonical AG rows | N/A | PASS; supersedes the prior Task 8 row while preserving it as history; final severities P0: 6, P1: 22, P2: 2, P3: 0; AG-C006 is narrowed to CA-only request mode plus revocation fail-open, AG-C010 is P1, and the AG-001–AG-030 reservation / AG-031 allocator remains unchanged. |
| 2026-09-25T03:40:37.9607364Z | Task 8 agent audit citation-accounting correction — final structural/count/bracket-aware citation/table/non-promotion checks | [Exact command and captured output in 2026-09-24-agent.md](2026-09-24-agent.md#11-final-integration-verification) | 0 | 30 candidates; 12 rejected; 24 matrix rows; CITATION_OCCURRENCES=287; RANGE_OCCURRENCES=423; UNIQUE_PATH_RANGE_PAIRS=259; CITED_FILES=38; 0 citation failures; 0 canonical AG rows | N/A | PASS; supersedes both prior Task 8 verification rows, which remain historical; citation-reference matches and individual path/range segments are now reported separately; severity, matrix, and AG-001–AG-030 reservation / AG-031 allocator remain unchanged. |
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
| 2026-09-24 21:29:15 | Historical pre-hydration full suite | `npx vitest run --fileParallelism false` | 1 | 10 failed files; 16 failed tests; 1139 passed; 33 skipped; 2 errors | 466.50 s | Missing ignored DB/fixture dependencies; see `BE-002` |
| 2026-09-24 21:43:58 | Historical post-hydration full suite | `npx vitest run --fileParallelism false` | 1 | 1 failed file; 2 failed tests; 1184 passed; 2 skipped | 513.43 s | Two 5-second `src/modules/audit/chain.test.ts` timeouts; see `BE-001` |
| 2026-09-24T21:45:36.6978562Z | Hydration source/destination hash proof | Read-only .NET SHA256 with `FileShare.ReadWrite` plus `git -C C:\Users\disc0nect\Documents\VMR status --short --untracked-files=all` | 0 | 5 asset pairs; current primary status clean | 462 ms | Current hashes/status and static one-way command provenance are recorded; Git cannot provide retrospective before/after proof for ignored primary assets; see `BE-002` |
| 2026-09-24T22:04:06.3300160Z | Frontend typecheck | `npx tsc --noEmit` | 0 | N/A (compiler) | 3,603.545 ms | Pass; 0 warnings and 0 errors; no diagnostics |
| 2026-09-24T22:04:13.2754034Z | Frontend ESLint | `npx eslint .` | 0 | N/A | 48,994.001 ms | Pass; 510 warnings and 0 errors; 3 warnings potentially fixable; see Task 3 Frontend Baseline |
| 2026-09-24T22:05:26.6104948Z | Frontend unit suite | `npx vitest run` | 0 | 21 files; 141 passed; 0 failed; 141 total | 10,431.526 ms | Pass; 1 tooling warning and 0 errors; Vitest reported 9.02 s |
| 2026-09-24T22:05:41.7989206Z | Frontend production build | `npx next build` | 0 | 17 app routes; 16 static; 1 dynamic; Proxy dynamic | 44,848.431 ms | Pass; 0 warnings and 0 errors; route output and build phases recorded above |
| 2026-09-24T22:09:45.5720833Z | Task 3 documentation whitespace | `git diff --check` | 0 | 0 errors; 2 line-ending normalization warnings | 169.151 ms | Pass; no whitespace errors; only expected LF-to-CRLF warnings |
| 2026-09-24T22:09:51.4361966Z | Task 3 forbidden-marker scan | [Exact command and rationale in the baseline cross-reference](2026-09-24-baseline.md#exact-forbidden-marker-scan-command) | 0 | 0 matching lines | 57.999 ms | Pass; no matches |
| 2026-09-24T22:14:43.8871738Z | Go vet | `go vet ./...` | 0 | N/A (static check) | 7,574.383 ms | Pass; no diagnostics |
| 2026-09-24T22:14:54.4197246Z | Go tests | `go test ./... -count=1` | 0 | 1 package; `ok vmr-agent`; per-test count not emitted | 27,839.959 ms | Pass; no failures |
| 2026-09-24T22:15:29.8006485Z | Windows agent build | `go build -trimpath -o ..\dist\vmr-agent-windows-amd64.exe .` | 0 | One binary; 12,596,224 bytes | 2,403.792 ms | Pass; ignored output under `agent/dist/` |
| 2026-09-24T22:15:38.1695642Z | Linux agent build | `$env:GOOS='linux'`; `$env:GOARCH='amd64'`; `$env:CGO_ENABLED='0'`; `go build -trimpath -o ..\dist\vmr-agent-linux-amd64 .`; remove the three environment variables | 0 | One binary; 11,830,308 bytes | 4,601.339 ms | Pass; environment cleaned |
| 2026-09-24T22:15:47.7542600Z | Backend health | `Invoke-RestMethod -Uri http://localhost:3001/health -TimeoutSec 5 \| ConvertTo-Json -Depth 8` | 0 | One response | 168.111 ms | Pass; `status` was `ok`; exact output recorded in Task 4 section |
| 2026-09-24T22:15:51.9562518Z | Frontend availability | `$frontend = Invoke-WebRequest -UseBasicParsing -Uri http://localhost:3000 -TimeoutSec 5`; `$frontend.StatusCode` | 0 | One HTTP response | 128.377 ms | Pass; status `200` |
| 2026-09-24T22:16:43.6493703Z | Lubuntu heartbeat | Read existing primary token into a Bearer header and `GET /api/v1/devices/cmu46j3fm03akvfd4ojs8ny64`; select only id, hostname, lastHeartbeat, heartbeatAgeSeconds, online | 0 | One device; hostname `user-virtualbox`; age 15 seconds; online `true` | 383.994 ms | Pass; read-only; no live mutation |
| 2026-09-24T22:20:41.7760291Z | Task 4 documentation whitespace | `git diff --check` | 0 | 0 errors; 2 line-ending normalization warnings | 186.883 ms | Pass; no whitespace errors; only expected LF-to-CRLF warnings |
| 2026-09-24T22:20:47.6033834Z | Task 4 forbidden-marker scan | [Exact command and rationale in the baseline cross-reference](2026-09-24-baseline.md#exact-forbidden-marker-scan-command) | 0 | 0 matching lines | 67.774 ms | Pass; no matches |
| 2026-09-24T23:02:30.3345771Z | Task 9 review correction and validation | [2026-09-24-operations.md](2026-09-24-operations.md) | `& { $root=(Get-Location).Path; $ops=[IO.File]::ReadAllText((Join-Path $root 'docs/audits/2026-09-24-operations.md')); $ledger=[IO.File]::ReadAllText((Join-Path $root 'docs/audits/2026-09-24-production-readiness-findings.md')); $candidateSection=[regex]::Match($ops,'(?s)## 3\. Operations candidate findings.*?(?=## 4\.)').Value; $candidates=[regex]::Matches($candidateSection,'(?m)^### OP-C\d{3}\b').Count; $rejected=[regex]::Match($ops,'(?s)## 5\. Rejected candidates \(12\).*?(?=## 6\.)').Value; $rejectedRows=[regex]::Matches($rejected,'(?m)^\x7c (?!Candidate\b)(?!---)').Count; $confirmed=[regex]::Match($ledger,'(?s)## Confirmed Findings.*?(?=## Rejected Candidates)').Value; $opRows=[regex]::Matches($confirmed,'(?m)^\x7c \x60OP-').Count; if($candidates -ne 21 -or $rejectedRows -ne 12 -or $opRows -ne 0){throw ('structure failed: candidates='+$candidates+' rejected='+$rejectedRows+' opRows='+$opRows)}; $alt=[char]124;$rx=[regex]('(?<![A-Za-z0-9_])((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:ts'+$alt+'tsx'+$alt+'js'+$alt+'json'+$alt+'prisma'+$alt+'sql'+$alt+'toml'+$alt+'md'+$alt+'ps1'+$alt+'bat'+$alt+'sh'+$alt+'yml'+$alt+'yaml'+$alt+'go'+$alt+'gitignore)'+$alt+'\.gitignore):[0-9][0-9,\-]*'); $aliases=@{'seed.ts'='backend/src/seed.ts';'routes.ts'='backend/src/modules/audit/routes.ts'}; $refs=New-Object 'System.Collections.Generic.HashSet[string]'; foreach($m in [regex]::Matches($ops,$rx)){[void]$refs.Add($m.Value)}; foreach($m in [regex]::Matches($ledger,$rx)){[void]$refs.Add($m.Value)}; foreach($ref in $refs){$parts=$ref -split ':',2; $file=$parts[0]; if($aliases.ContainsKey($file)){$file=$aliases[$file]}; $path=Join-Path $root ($file -replace '/','\'); if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw ('missing citation '+$ref)}; $count=([IO.File]::ReadAllLines($path)).Count; foreach($range in ($parts[1] -split ',')){$ends=$range -split '-'; $start=[int]$ends[0]; $end=if($ends.Count -gt 1){[int]$ends[1]}else{$start}; if($start -lt 1 -or $end -lt $start -or $end -gt $count){throw ('bad range '+$ref+' lines='+$count)}}}; Write-Output ('CANDIDATES='+$candidates+' REJECTED='+$rejectedRows+' OP_ROWS='+$opRows+' CITATIONS='+$refs.Count) }` | 0 | 21 candidates; 12 rejected candidates; 0 canonical OP rows; 152 citations | N/A | Pass; review corrections applied. Conditional NATS is documented accurately; OP-C006 now preserves full-suite/T01-T10 and E2E production-build coverage; OP-C018 uses migrate-before-start ordering. Canonical operations IDs `OP-001`–`OP-021` are reserved for Task 11 triage; `OP-C001`–`OP-C021` remain candidates only. |
| 2026-09-24T23:15:07.657Z | Task 5 frontend audit integration — SUPERSEDED/INACCURATE INITIAL CLAIM | [2026-09-24-frontend.md](2026-09-24-frontend.md) | 0 | 24 candidates; 15 browser routes; 15 route-matrix rows; 11 interaction contracts; 10 rejected candidates; 6 unpromoted questions; 32 cited files/66 verified line ranges (initial claim); 0 canonical FE rows | N/A | Retained for history; the initial 32/66 citation claim was inaccurate because the validator did not handle bracketed `[id]` path segments. Superseded by the corrected Task 5 row at `2026-09-24T23:37:37.585Z`; no canonical FE rows were promoted. |
| 2026-09-24T23:37:37.585Z | Task 5 fix round 1 re-review — corrected bracket-aware citation validation ([2026-09-24-frontend.md](2026-09-24-frontend.md)) | `& { $root=(Get-Location).Path; $doc=[IO.File]::ReadAllText((Join-Path $root 'docs/audits/2026-09-24-frontend.md')); $alt=[char]124; $rx=[regex]('(?<![\w./\-\[])((?:[A-Za-z0-9_.\-]+'+$alt+'\[[^\]\r\n]+\])/)*[A-Za-z0-9_.\-]+(?:\[[^\]\r\n]+\])?\.(?:ts'+$alt+'tsx'+$alt+'js'+$alt+'json'+$alt+'prisma'+$alt+'md'+$alt+'ps1'+$alt+'bat'+$alt+'sh'+$alt+'yml'+$alt+'yaml'+$alt+'go'+$alt+'sql'+$alt+'toml'+$alt+'gitignore):([0-9][0-9,\-]*)'); $files=New-Object 'System.Collections.Generic.HashSet[string]'; $pairs=New-Object 'System.Collections.Generic.HashSet[string]'; $occurrences=0; $resolved=0; $inBounds=0; $failures=0; foreach($match in $rx.Matches($doc)){ $ref=$match.Value; $parts=$ref -split ':',2; $file=$parts[0]; [void]$files.Add($file); $path=Join-Path $root ($file -replace '/','\'); if(-not(Test-Path -LiteralPath $path -PathType Leaf)){ $failures++; continue }; $count=([IO.File]::ReadAllLines($path)).Count; foreach($range in ($parts[1] -split ',')){ $range=$range.Trim(); if(-not $range){continue}; $occurrences++; [void]$pairs.Add($file+':'+$range); $resolved++; $ends=$range -split '-'; $start=[int]$ends[0]; $end=if($ends.Count -gt 1){[int]$ends[1]}else{$start}; if($start -ge 1 -and $end -ge $start -and $end -le $count){$inBounds++}else{$failures++} } }; Write-Output ('CITED_FILES='+$files.Count+' RANGE_OCCURRENCES='+$occurrences+' UNIQUE_PATH_RANGE_PAIRS='+$pairs.Count+' RESOLVED_RANGES='+$resolved+' IN_BOUNDS_RANGES='+$inBounds+' CITATION_FAILURES='+$failures); if($failures -ne 0){throw 'citation validation failed'} }` | 0 | 24 candidates; 15 browser routes; 15 route-matrix rows; 11 interaction contracts; 10 rejected candidates; 6 unpromoted questions; 33 cited files; 74 range occurrences; 72 unique path/range pairs; 0 canonical FE rows | N/A | `CITED_FILES=33 RANGE_OCCURRENCES=74 UNIQUE_PATH_RANGE_PAIRS=72 RESOLVED_RANGES=74 IN_BOUNDS_RANGES=74 CITATION_FAILURES=0`; pass; corrected command uses `$alt` for both regex alternations; active first available FE ID is `FE-025`; canonical `FE-001`–`FE-024` remain reserved only for Task 11 triage and `FE-C001`–`FE-C024` remain candidates only. |
| 2026-09-24T23:47:51.6264793Z | Task 6 backend audit integration — structural/count/citation/non-promotion checks | [Exact command and captured output in 2026-09-24-backend.md](2026-09-24-backend.md#12-final-verification-record) | 0 | 25 candidates; 12 rejected; 144 module declarations; 2 health routes; 38 cited files; 260 range occurrences; 0 new canonical BE rows; existing BE-001/BE-002 retained | N/A | PASS; bracket-aware citations all resolved/in bounds; BE-003–BE-027 reserved only; active allocator BE-028; no candidate promotion before Task 11. |
| 2026-09-25T00:13:54.2447744Z | Task 6 backend audit review correction — structural/count/citation/non-promotion/table checks | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-review-final-check.py` | 0 | 26 candidates; 12 rejected; 146 route rows; 67 write rows; 39 cited files; 514 range occurrences; 0 new canonical BE rows | 311.2001 ms | PASS; bracket-aware citations 514/514 in bounds; write classes all five required categories represented; allocator BE-029; reservation BE-003–BE-028; no candidate promotion. This corrected row supersedes the earlier 25-candidate verification row, which is preserved above as history. |
| 2026-09-25T00:19:18.6393525Z | Task 6 backend audit final post-alias-map validation | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-review-final-check.py` | 0 | 26 candidates; 12 rejected; 146 route rows; 67 write rows; 39 cited files; 526 range occurrences; 0 new canonical BE rows | 305.36 ms | PASS; final bracket-aware citation result is 526/526 in bounds; supersedes the prior 514-range correction row while preserving it as history; allocator BE-029; reservation BE-003–BE-028; no candidate promotion. |
| 2026-09-25T00:42:48.7175470Z | Task 6 backend semantic route re-audit and targeted GET/write contract search | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-review-final-check.py` + `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-semantic-search.py` | 0 | 26 candidates; 12 rejected; 146 route rows; 146 semantic spot-check rows; 67 writes; 39 cited files; 695 range occurrences; 0 GET forbidden-term hits; 0 GET creation-status hits; 0 new canonical BE rows | 456.7282 ms | PASS; exact auth-root, Intel status, global vulnerability catalog, users list-only, preview owners, C026 /me read-auth remediation, and preliminary-probe label checks passed; allocator BE-029; reservation BE-003–BE-028; no candidate promotion. This row supersedes the prior 526-range row while preserving it as history. |
| 2026-09-25T00:48:35.8481848Z | Task 6 backend final semantic-contract validation | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-review-final-check.py` + `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-semantic-search.py` | 0 | 26 candidates; 12 rejected; 146 route rows; 146 semantic spot-check rows; 67 writes; 39 cited files; 695 range occurrences; 0 GET forbidden-term hits; 0 GET creation-status hits; 0 new canonical BE rows | 444.3671 ms | PASS; all route, table, citation, semantic, and non-promotion checks passed; final result supersedes the 00:42 row while preserving it as history; allocator BE-029; reservation BE-003–BE-028. |
| 2026-09-25T00:50:00Z | Task 6 round-2 semantic-audit scope correction | Source-to-row checklist required for all 146 declarations; prior targeted search is historical only | 0 | 26 candidates; 12 rejected; 146 route rows; 67 writes; prior semantic PASS claim is not a complete audit | N/A | INCOMPLETE — re-open every handler/middleware location, record discrepancies, then run an independent second pass; no semantic pass is claimed until both passes are complete. |
| 2026-09-25T01:09:41.5042988Z | Task 6 round-2 complete source-to-row audit and independent second pass | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-round2-final-check.py` | 0 | 26 candidates; 12 rejected; 146 route rows; 146 spot-check rows; 67 writes; 39 cited files; 709 range occurrences; 14 first-pass discrepancies fixed; 0 second-pass contradictions; 0 GET mutation/creation-status hits; 0 new canonical BE rows | 353.8903 ms | PASS; complete 144-source-declaration + 2-health checklist, independent second pass, structural/table/citation checks, allocator BE-029, reservation BE-003–BE-028, and no candidate promotion. This row supersedes the earlier incomplete/pass semantic rows while preserving them as history. |
| 2026-09-25T01:11:22.8014923Z | Task 6 round-2 final source-to-row audit result | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-round2-final-check.py` | 0 | 26 candidates; 12 rejected; 146 route rows; 146 checklist rows; 67 writes; 39 cited files; 709 range occurrences; 14 first-pass discrepancies fixed; 0 second-pass contradictions; 0 GET mutation/creation-status hits; 0 new canonical BE rows | 358.8214 ms | PASS; complete checklist and independent second pass, structural/table/citation checks, allocator BE-029, reservation BE-003–BE-028, and no candidate promotion. This row supersedes the 01:09 row and all earlier semantic rows while preserving them as history. |
| 2026-09-25T01:44:19.6191049Z | Task 6 round-4 manual source-to-row audit and independent second pass | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6-round4-structural-check.py` | 0 | 26 candidates; 12 rejected; 144 module declarations; 2 health declarations; 146 route rows; 146 spot-check rows; 67 writes; 41 cited files; 729 range occurrences; 14 prior discrepancies rechecked; 8 additional discrepancies fixed; 0 manual second-pass contradictions; 0 new canonical BE rows | 361.553 ms | PASS; the source comparison is recorded in the round-4 manual checklist, the independent manual result is `MANUAL_SECOND_PASS=PASS SOURCE_DECLARATIONS=144 HEALTH_DECLARATIONS=2 APPENDIX_ROWS=146 CONTRADICTIONS=0 BLOCKER_ASSERTIONS=0 FAILURES=0`, and the separate structural/count/citation check is not semantic proof. Allocator BE-029, reservation BE-003–BE-028, and no candidate promotion remain unchanged. |
| 2026-09-25T02:23:54.7990502Z | Task 6 backend round-5 fresh source-to-row and write-failover correction — structural/count/bracket-aware citation/table/non-promotion checks | `python C:\Users\disc0nect\AppData\Local\Temp\opencode\task6_round5_check.py` | 0 | 28 candidates; 12 rejected; 144 module declarations; 2 health declarations; 146 route rows; 146 spot-check rows; 67 write rows; 6 persistence classes; 41/4/21 cited files; 726/16/286 range occurrences; 0 citation failures; 0 new canonical BE rows | 538.0004 ms | PASS; fresh 146-row source checklist, TypeScript AST route-call spans, 10 corrected discrepancies, independent second pass with 0 contradictions, allocator `BE-031`, reservation `BE-003`–`BE-030`, and zero candidate promotions. This row supersedes the round-4 verification result while preserving all prior rows as history. |
| 2026-09-25T02:59:00.3218347Z | Task 7 worker audit integration — structural/count/bracket-aware citation/table/non-promotion checks | `python C:\Users\disc0nect\AppData\Local\Temp\task7-worker-check.py` | 0 | 27 candidates; 12 rejected; 13 import rows; 13 lifecycle rows; 13 retry/terminal/external/shutdown/test rows; 16 race rows; 5 required tables; 29 cited files; 180 range occurrences; 144 unique path/range pairs; 0 citation failures; 0 canonical WK rows | N/A | PASS; sequential IDs, eight evidence fields per candidate, consistent table columns, all cited ranges in bounds, and bracket-path probe passed; reservation `WK-001`–`WK-027`; active allocator `WK-028`; no candidate promotion. |
| 2026-09-25T03:11:33.5012301Z | Task 7 worker audit review correction — import graph, race references, C010/C012/C021 scope, structural/table/bracket-aware citation checks | `python C:\Users\disc0nect\AppData\Local\Temp\task7-worker-check.py` | 0 | 27 candidates; 12 rejected; 13 import rows; 13 lifecycle rows; 13 retry/terminal/external/shutdown/test rows; 16 race rows; 5 required tables; 29 cited files; 201 range occurrences; 151 unique path/range pairs; 0 citation failures; 0 canonical WK rows | N/A | PASS; lifecycle-feed is an indirect graph member rather than evaluation position 13; race references use WK-C027/WK-C026; C010 is narrowed to temporary duplicate/possible delivery; C012 uses resolver-return/GC/later-create; C021 is timer/multi-replica only; bracket path, table columns, and review assertions passed; reservation `WK-001`–`WK-027`; allocator `WK-028`; no candidate promotion. |
| 2026-09-25T04:30:06.2709059Z | Task 10 cross-stack runtime verification — isolated E2E, configured Playwright, safe API reads, one scan, browser route matrix, and runtime logs | [2026-09-24-runtime.md](2026-09-24-runtime.md) | 0 | E2E exit 1 before final summary; Playwright exit 1 for missing browser revision; 31 safe API reads; 1 scan requested; 45 route captures plus 3 clean login captures; 0 page errors; 12 rate-limit responses; 1 runtime candidate reserved | N/A | PARTIAL evidence capture; services restored healthy; fixture absence observed but script cleanup was not reached; scan remained running in the observation window; no canonical finding promoted. |

### Task 10 runtime-lane reservation

- `RT-C001` is reserved for the lane-local runtime candidate documenting the non-DB-ready E2E path and skipped cleanup tail. It is recorded in [`2026-09-24-runtime.md`](2026-09-24-runtime.md#confirmed-runtime-lane-candidate).
- The next unassigned runtime-lane identifier is `RT-C002`. No `RT-###` row is present in the canonical Confirmed Findings table; Task 11 owns promotion, deduplication, and canonical allocation.
