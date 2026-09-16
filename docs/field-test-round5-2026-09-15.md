# Round 5 - Hostile Data Reconciliation (2026-09-15)

Brief: re-test the platform against its OWN accumulated findings/data, explain every verification
failure precisely, and close every bug/gap/logic-flaw found. Method: three parallel read-only
investigators (ground-truth host reconciliation, DB invariant + version-comparison oracle audit,
live API surface sweep) -> TDD remediation wave -> definitive suites -> live fleet re-verification
-> closing QA pass (which itself caught and fixed one new bug in the remediation code).

## Ground-truth reconciliation verdict (46 stratified samples + population extrapolation)
Dangerous classes EMPTY: 0 wrongly-closed, 0 FP-persisted, 0 stale-open. Scanner/trivy/kernel
verdicts match dpkg/registry/hotfix reality. The problems were (a) OVER-flagging classes explained
below, (b) resolution machinery that structurally could not run, (c) math drift.

## Defects found -> explained -> fixed (all with regression tests)

### Version engine (P0 - the truth-maker of every correlation/verify decision)
- **V1** `compareVersions` vs REAL dpkg: 16 oracle pairs disagreed (tokenizer merged digit/letter
  runs `11x`<`2x`, case-folded `1.0A`>`1.0a`, `1.2.3` vs `1.2.3-0` ...). Root cause: a naive
  split-and-lowercase tokenizer, never dpkg's verrevcmp. Fixed: faithful rewrite; every pair now
  agrees with `dpkg --compare-versions` executed on the Ubuntu host (two of MY test expectations
  were wrong and the oracle caught them - epoch 1: beats version, 11>2 numerically).
- **V2** multi-fix `fixedVersion` ("1.26.19, 2.2.2") string-compared whole -> live FP at the fix
  line + latent FN. Fixed: same-major branch selection with min-fix fallback (django 4.2.30 vs
  "5.2.16, 6.0.7" = vulnerable; urllib3 1.26.19 vs "1.26.19, 2.2.2" = clean - both real cases).
- **V3** pip/npm semantics (PEP440 `1!epoch`, `1.0b1<1.0`, dev/post bands; npm `-pre`, `+build`,
  `^`/`v` junk) and catalog operator-prefixed fixedVersions (`>0.7.0`) - dialect now chosen from
  the software row's vendor through discovery, verify and auto-verify.

### Windows servicing (P0)
- **U1** identity hard-pinned revision `.0` and the agent never collected UBR => 1,174 Win10
  windows-os findings could NEVER resolve (serviced hosts flagged forever). Fixed: agent reads
  `HKLM\...\CurrentVersion\UBR` (Win7 has none - degrades gracefully) and reports `build.ubr`;
  backend identity keeps the revision (`10.0.10240.17394`) with `revisionKnown:false` marker for
  legacy evidence. LIVE-CONFIRMED post-deploy: Win10 osBuild `10240.17394`, Win7 `7601.24560`.
- **U2** Win11 25H2 build 26200 unmapped (future silent zero-coverage) + scan-scheduler cron dow
  lists/ranges (`1,3,5`, `1-5`, `7`) silently truncated to first value. Both fixed with tests.

### Risk/SLA integrity (P1)
- **R1** FOUR writers, three formula variants -> 1,764 stored rows drifted ±1 (flips 40/70/90 SLA
  buckets), ingestor stripped EOL uplift and rewrote operator-closed rows, lifecycle paths dropped
  EPSS. Fixed: `lib/finding-risk.ts` canonical `findingRiskFor` wired into ALL writers (discovery x2,
  KEV-flip, trivy x2, reopen, ingestor, lifecycle-sync, epss-refresh); reconcile script corrected
  **2,273 live rows** and deleted the leaked test-fixture `CVE-2024-9999` (test constants renamed to
  valid-format `CVE-2099-*` so they can never masquerade as real CVE ids again).
- **R2** 1,895 vulnerabilities had `epss` set but `epssUpdatedAt NULL` - the refresh predicate
  (SQLite: `NULL < date` is UNKNOWN) could never re-score them => frozen exploit probability fed 96
  findings' risk forever. Predicate fixed + scores now recompute affected findings on change.

### Automation coherence (P1)
- **E1** overnight machine sleep exposed it: findings promoted `in_progress` whose tasks had died -
  verify-fail and timeout-park paths never demoted, nothing reconciled at boot. All three fixed;
  LIVE-VERIFIED after restart: in_progress 3 -> 0, findings `failed` (reopenable), audit recorded.
- **E2** "already newest version" doomed apt loop: 9 verify_failed tasks because suppression keyed on
  CVE, not package. Now pkg-keyed everywhere (trigger, sweep, preview).
- **E3** choco dispatched `minimist`/`dot`/`tmp` (Node.js lockfile modules, not host packages) ->
  auto-patch now requires the package to exist in device inventory; audited `not-a-host-package`.
- **S1** trivy reported CVEs in TRIVY ITSELF (rootfs scanned /usr/local/bin/trivy) -> agent now
  drops scanner-binary targets (osqueryd/apotrope included); those CVEs are owned by the mirror's
  auto-update channel, not host patching.
- **S2** backlog sweep could resurrect operator-REJECTED tasks every 24h -> reject is now permanent
  for the sweep (scan-driven trigger retries keep 24h semantics); wait-audits single-shot.

### Operator workflow (P1/P2)
- **B1** the platform's biggest honest-noise class (Ubuntu backports: urllib3/requests; 13 live FP
  findings) had no package-level answer: a proven FP is re-flagged per new CVE. Fixed: triage
  response returns same-device/same-derived-package open `siblings`; bulk endpoint accepts
  false_positive/risk_accepted; UI offers "Apply to all N". LIVE: 6 urllib3 siblings surfaced, 7
  closed in two actions, **8/8 urllib3 FPs persisted through a full fresh scan** (zero reopen).
  (The live run also caught a bug in my OWN sibling query - an unfiltered `take:200` window behind
  250 noise rows on a 4k-finding device - fixed with SQL-side package filtering + regression test.)
- **A1** `?q=%` matched everything (SQLite LIKE metachars leak through Prisma `contains`). Search is
  now literal-by-contract with a `searchNotice` in the envelope; explicit operator-closed status
  selections imply includeDismissed (the FP tab can no longer contradict itself).
- **A2** preview `sweepActive:true` lied while auto-rem was off; preview candidate rules now mirror
  the REAL trigger (no OS/lockfile/verify_failed drift).
- **A3** error-envelope consistency: body-parse errors -> `code:VALIDATION` (no stack leak), JSON
  404 catch-all on /api/v1 (was Express HTML), legacy `{status,error}` throws map to proper codes
  (403 FORBIDDEN / 404 NOT_FOUND / 409 CONFLICT), triage route errors coded too.

## Explanations for the remaining "verifications that fail" (by design, not defects)
1. **Win7 ~1,362 CVE-2013..2019 false-positives** among 2,338 windows-os rows: NVD encodes EOL
   families as whole-product `*` ranges with no version data, and these catalog rows carry NULL
   publishedAt, so no automated discriminator exists. Installed-rollup cross-check (Get-HotFix:
   monthly rollups through Jul-2020) is the missing oracle; MSRC CVE->KB mapping is the tracked
   fix. Interim: B1 sibling-inheritance lets an analyst close the class in one action.
2. **4,074 linux-headers rows (one bootable old kernel)**: genuinely vulnerable (dpkg-verified),
   but apt cannot "upgrade" a version-NAMED package to another package's version -> execution fails
   honestly (exit 100/101), auto-verify parks `verify_failed`, findings reopen only if still
   vulnerable. Correct behavior; the ergonomic fix (purge superseded header packages / meta-package
   flow) is tracked as an enhancement, not silently stubbed.
3. **sqlparse 0.5.5 -> 0.6.0 target unresolvable on this host**: the catalog fix exists upstream but
   the host's frozen PyPI mirror tops out at 0.5.5 - task fails honestly; with pkg-keyed suppression
   (E2) it will not loop.
4. **django "5.2.16, 6.0.7" from py3.8**: first-fix branch selection keeps the target installable
   where possible; where the host Python cannot run the branch, execution fails honestly (not a
   fake success) and parks - which is exactly what an operator should see.
5. **10.0.10240.0 legacy evidence**: old-agent rows keep `revisionKnown:false`; they self-heal on
   the next windows-os resolve cycle once the host reports UBR (both Windows hosts already do).

## Final gates (fresh output this session)
- Backend: `tsc` clean; **131/131 test files, 757 passed / 1 pre-existing skip** definitive run;
  dpkg-oracle version suite 29/29; qa-hardening 8/8; round-4 suites all still green.
- Frontend: tsc clean; eslint 0 errors; 56/56; browser-verified: FP/Risk-Accepted/In-Progress tabs,
  zero blank Package cells across all statuses (0/7,684 including dismissed), sibling flow, real
  scheduler/KEV controls.
- Agent: go vet + full test suite (new UBR/self-scan tests); 4 flavors rebuilt; fleet LIVE on
  0.2.0+34ef1046200a (linux), +ef5c15adc23e (win10), +7dfeebf0a87e (win7) - heartbeating with UBR.
- Data: risk drift corrected 2,273 rows; package blanks 0; scanner-absence closes grew verified_fixed
  5->17; FP class durable through rescan; audit chain valid (102,229 events) through every wave.
- Ops state left SAFE: auto-remediation OFF (seed default), breaker reset, demo artifacts terminal,
  urllib3 FP package-closed, fleet online.

## Closing QA pass + the Win7 incident (this section added same day, after the first three waves)
A final static review of the remediation delta found (all fixed + regression-tested; final full
suite 131/131 files, 763 tests):
1. **Win7 bricked-by-self-update (CRITICAL, cross-feature regression):** round-5's UBR change made
   agents report osBuild `7601.24560` - the server's flavor router tested `osBuild === '7601'`
   (string equality), so Win7 fell through to the MODERN binary, which the Go-1.25 toolchain cannot
   run on Win7. Audit trail shows three bad pushes (14:59/15:06/15:53) before the reboot made it
   fatal. The installer's service had ALSO never registered on this host (no persistence), so
   nothing restarted. Fixed in depth: `agentBinaryFile()` is now a pure, exported, build-FAMILY
   router (>=10240 modern / <10240 legacy incl. Win8.1 / name-heuristic fallback) with 12 unit
   locks; host restored (correct 7dfeebf0a87e binary + `-svc install` service AUTO_START + onstart
   boot-task fallback); live-verified heartbeat 19s with osBuild 7601.24560 and zero wrong pushes
   since. Lesson (recorded): string-equality gates on fields another feature changes need numeric
   family semantics.
2. "Apply to siblings" sent `dismissed` to a bulk endpoint whose key is `dismiss` (400) - FE maps
   it, BE now also aliases `dismissed` (defense-in-depth, tested).
3. `toErrorBody` dropped the MESSAGE of `Object.assign(new Error(msg),{status})` throws (pki CSR
   400s, audit-queue 429 became "Internal error") - restored with status->code mapping (tested).
4. My `%`-search sentinel used `\u0000` - SQLite text bindings TRUNCATE at NUL, turning the needle
   into `''` and matching EVERYTHING (live total 7676 instead of 0!). Replaced with a NUL-free
   impossible token; `_` (legal in `importlib_metadata`-style package names) no longer over-blocks
   - only `%` forces the empty-with-notice path. Live-verified q=% -> total 0 + notice.
5. FE remediate-param builders used the DISPLAY derivation whose target fallback could pass
   `pkg=poetry.lock` to manual create - new `derivePackageForAction` (real packages only; tested);
   patch-clean hint re-includes dismissed/false_positive rows; sweep/inventory software lookups are
   case-tolerant (sqlite BINARY); auto-verify `evidence.compare` now uses the vendor dialect;
   TaskStatus union includes verify_failed; epoch strings no longer skew branch picking.
6. **Mojibake purged from sources:** 79 double-encoded runs in remediation/routes.ts (user-facing
   409/423 texts + persisted audit dismissedReason strings), 2 in schema.sqlite.prisma, 1 in the
   reports page - repaired byte-accurately, full-tree scan clean (only the intentional
   encoding.test.ts fixtures remain). Two NEW corruptions caused mid-session by PowerShell
   Get-Content/Set-Content on UTF-8 sources were caught and repaired the same way; the
   edit-tool-only rule is re-affirmed in AGENTS.md.
7. Documented accepted-as-is: NUL/`%`/LIKE semantics are sqlite-driver realities (pg profile uses
   Json containment - flagged as pre-round-5 tech debt); per-tenant worker policy scoping (single-
   tenant model unaffected).

Final live state after this section: fleet 3/3 (lubuntu 4s, win10 13s, win7 19s), chain valid
102,235+, auto-rem OFF, backend+frontend rebuilt, qa-hardening 12/12, full suite 131/131 files.
