# VMR Field Test Round 3 - Three VMs - 2026-09-14

Platform: backend :3001 (prod build, rebuilt 17:5x after fixes) + frontend :3000. Fleet: Lubuntu user-virtualbox (192.168.1.222, Ubuntu 20.04, agent 25d3c3f1), Windows10-PC (192.168.1.224, build 10240, agent 8d041b0d), Windows-7-MaCHI (192.168.1.223, 6.1.7601, agent fa5db76e). Ground truth via pinned plink SSH. ~90 unique tests total (>=20 per VM). Harness: temp dir, node + plink.

## Per-VM test matrices (PASS unless noted)

### Lubuntu user-virtualbox (45 tests)
L01 hostname match | L06 q=nano alias search | L07 KEV>=90 scoped | L09 posture 60/D present | L10/L10-scan trigger 201 | L11 heartbeat churn | L12 online 3/3
L13 detail 1947 sw/ports/services | L14 curl dpkg 7.68.0-1ubuntu2.25 exact | L15 ports [22,53,139,445,631] all present | L16 36 services vs systemctl | L17 lifecycle extended_support | L18 scopedStats 4139 vs global 7684 | L19 no dup software | L20 kernel rows
BL01/BL02 inject + scan | BL20 jinja2 2.11.3 injected | BL21/BL22 detected: CVE-2024-56201/2025-27516/2024-56326/2024-22195/2024-34064 | BL23 signed task | BL24 agent success | BL25 host at 3.1.6 | BL26 verify | BL27 finding verified_fixed | BL28 precheck 423 | BL29 sandbox = nobody, /etc/shadow denied | BL30/BL31 real reboot (boot 14:25:06) + task success
LB1 viewer 403 | LB2 auditor 403 agent path | LB3 anon heartbeat 401 | LB4 dismissed facet | LB5 firstSeen range | LB6 intel 11511 CVE/221 KEV | LB7 CSV 200 | LB8 cleanup 3 | LB9 chain valid 101609 | LB10 429 + Retry-After 300
PD3 on-demand lynis fresh audit | SR1/SR2 software_remove(name=) real apt removal | TL dismiss->reopen cycle | RB nano success->rolled_back

### Windows10-PC (33 tests)
W1 hostname | W4 5x KEV listed | W5 PrintNightmare r70 | W6 build 10240 wmic vs platform | W8 posture 404 semantics | W10 scan 201 | W11 whoami | W12 service RUNNING | W13 verified facet | W14 25 sw/35 ports | W15 all 11 Get-HotFix KBs present | W16 build | W17 WinDefend running (204 services) | W18 extended_support | W19 scoped=1
B10-r1/r2 registry_set success + host key | B10-s1 lfsvc stopped + verified | B10-p2 423 | B10-u1 bad sha 400 | B10-u2 self_update honest no-op staged | B10-x1/x2/x3 RBAC trio | B10-c1 choco 1.4.7 | B10-a1 chain
C10-fw1 netsh Ok | C10-rg1 HKLM lands | C10-pk1 KB gate 409 + fixPath | C10-dr1/2/3 dryRun never executes, reject works | C10-po1 request accepted | PD1 skip banner w/ build 10240<19044 | T10 triage cycle CVE-2021-34527

### Windows-7-MaCHI (25 tests)
S1 hostname | S3 CVE-2017-8543 r89 open | S5 KEV on EOL host | S6 scan 201 | S7 6.1.7601 | S9 404 posture | S10 service RUNNING | S11 60 sw/62 ports/154 services | S12 all 52 KBs visible | S13 eol 2435d | S14 arch | S15 scoped 2339 | S16 heartbeat <2min | S17 scans completed
B7-r1 registry | B7-s1 WerSvc stopped | C7-fw1/3 add+rollback | C7-rg1 HKLM | C7-pk1 KB gate honest | C7-dr1/2/3 dryRun+reject | C7-po1 | PD2 skip banner build 7601 | T7 triage cycle

Fleet-wide: EV1 evidence diff | EV2 bundle.zip 233KB PK | RP1 PDF 16KB %PDF hash-pinned | chainValid after ~40 writes.

## 1. Key findings & bugs
1. FIXED (this round): posture honest-skip message discarded. POST /remediations/:id/result for posture requests wrote reason:null on exit 0; Windows hosts stuck on "No posture audit yet - Run audit now" forever (silent no-op loop). Fix: retain stdout as reason when no audit row (posture/routes.ts), surface skipped payload on GET /devices/:id/posture (inventory/routes.ts), warning Alert on device page + poll termination (devices/[id]/page.tsx). Verified live on both hosts, banner in UI.
2. P1 auto-verify race: jinja2 pip task went success -> verify_failed in ~4s against pre-rescan STALE inventory (target 3.1.6 vs old row 3.0.1), while the finding later flipped verified_fixed via the requested rescan. Task/finding terminal states now disagree. Fix: auto-verify must wait for its own rescan (or trust agent attestation) before judging; re-check late.
3. P1 precheck is theater on real agents: freeDiskMb/connectivity are injected from the schedule request or defaulted (2048/true) - real host disk is never queried (remediation/routes.ts L1071-1083). T08 only passes because the test injects the number. Dispatch proceeds on a full disk.
4. P2 scan lifecycle unaudited + timestamps overwritten: zero audit events for scan requested/running/completed; startedAt rewritten to now() at heartbeat delivery and equals finishedAt on fast completes - scan timeline is not forensically reconstructable (this confused this session's own triage of pre-boot scan rows).
5. P2 param-contract mismatches accepted by backend, rejected at execution: firewall_rule needs port as STRING (number -> "requires port param" failed task); software_remove needs name (pkg -> failed); firewall name param silently ignored (auto VMR-<dir>-<port>); rollback left a case-variant twin rule that needed manual delete.
6. P2 registry_set HKCU writes the SYSTEM service hive (HKU\S-1-5-18), not the console user - operator-visible key name says HKCU; contract/doc gap, silent wrong-hive for user-scope policies.
7. P3 service_disable reports exit 0 when sc stop fails (1062 not started) - last subcommand wins; net state was correct but a partial failure would be invisible.
8. P3 pip success exit 0 with unresolved dependency ERROR lines in stdout (flask/itsdangerous after jinja2 bump) - platform shows success, host env broken.
9. P3 apt/dpkg concurrent-op lock: overlapping package tasks + manual apt -> "Could not get lock" honest failure, no per-host package serialization/queue.
10. Note: 24s real reboot never flipped device offline (90s liveness + 60s beat) - fine for liveness, but fast-reboot windows are invisible; pendingReboot flag should cover UX.
11. a11y: Tooltip.Trigger wrappers render unnamed nested role=button on every row action (missingAccessibleName pairs in a11y snapshots).
12. env-blocked: choco npp fixture pulled 115MB .NET4.8 dep installer and failed on 1507 - Windows app-level detection/removal loop untested end-to-end (apt/pip loops covered it).

## 2. Lessons learned
- Distro epoch vs upstream version is the precision kingmaker: system PyYAML 5.3.1-1ubuntu0.1 correctly produced ZERO findings (backport) while pip jinja2 2.11.3 produced 5; naive version matching would FP half the Ubuntu fleet. Multi-feed validation earns its keep.
- EOL-host remediation is mostly honest-failure engineering: KB gate 409 + actionable fixPath was the correct patch_install answer on both Win boxes; wusa success requires the dedicated modern-build fixture (Vagrantfile R5 note).
- Inventory/verify timing must be scan-anchored: any verify that fires seconds after success races the very rescan it requested (finding 2).
- Real VM reboots are the best resilience test and the worst test-synchronizer (reconcile UI state via task status, not online flips).
- Fail-closed everywhere held under live pressure: RBAC 403s, agent-path 401s, unknown-ghost 404, idempotency 409, KEV two-approvals, 429 + Retry-After, terminal-status guards, dryRun never touching the host.
- Harness lesson: read the route (device.ports vs body.ports; limit vs pageSize) before filing a bug - several false alarms died on code inspection; keep production and dev-server identity explicit (this session ran against a prod build from an earlier script for hours without noticing until a code fix did not appear).

## 3. Enhancement recommendations
1. Auto-verify state machine: verify_pending -> wait rescan finished -> judge; late correction allowed; expose verify_basis in task.
2. Real precheck data: agent adds disk_free_mb + last-apt-lock to heartbeat/inventory; schedule gate uses reported values (fail-closed when unknown/stale >15min).
3. Audit scan lifecycle (scan.requested/running/completed + never overwrite startedAt; add requestedAt/deliveredAt/finishedAt trio) + agent-reported trivy version + scan duration.
4. Param contract hardening: coerce string-number at zod (port), alias pkg<->name for package actions, echo firewall rule name in result, rollback deletes by exact created name (case-insensitive), agent substep exit aggregation.
5. registry_set scope: explicit hive param (HKCU-user | HKCU-service | HKLM) + result payload names the resolved path; dry-run registry ops for CIS baselines.
6. Windows app fixture via package mirror (scripts/sync-packages.ps1 staged installer) instead of community choco on EOL boxes; make software_remove wusa-class e2e repeatable.
7. Expose posture request outcome as skip chip + reason on /posture page + fleet EOL table (banner exists only on device detail today).
8. Row-action wrapper: pass aria-hidden to Tooltip.Trigger wrapper div to kill unnamed duplicate role=button.
9. pip/npm task grading: parse ERROR: lines in stdout -> needs-attention flag (mirror the existing TOOL_MISSING heuristic).
10. Per-host package-operation mutex (in-flight pkg/pip/apt task on device -> 409 with queue hint).

## 4. Feature gaps for production readiness
1. Agentless remediation (SSH/WinRM) not implemented for the offline fleet (AWX path stub without env) - a host with a dead agent is invisible to remediation.
2. Precheck cannot see live disk/lock/memory truth (see R2).
3. No CA pin in agent config (device cert accepted without CA-chain verification; fingerprint pin only).
4. Multi-tenant isolation untested with 2+ tenants; tenant default assumed everywhere (single-tenant by design - must be documented or enforced).
5. Maintenance-window scheduling never exercised positively (all tests force/immediate): cron-window gating, blackouts and blast-radius cap need a live scheduled-dispatch case.
6. WUA update path + full MSU download->wusa->pending-reboot lifecycle on a modern fixture untested; fleet-level rollback matrix for Windows (wusa uninstall) untested.
7. Offline detection latency tuning (~90-120s) and fast-reboot UX (pendingReboot surfaced while beats stay fresh).
8. Signed intel bundle import (Ed25519 enforced) exercised only unsigned/dev path; EPSS backfill observed as config, not run.
9. Audit export to SIEM (Wazuh/GVM adapters) - adapters + cards present, live CEF delivery into a running SIEM lab not covered this round.
10. No alerting on scan failure / stale heartbeat beyond digest (email/webhook notifier absent).
11. Windows posture floor means Win7/1507 permanently skip - production needs an alternative baseline story (explicitly reported skip rows on fleet dashboards + docs).

## Fixes landed this round
- backend/src/modules/posture/routes.ts: keep agent skip stdout as reason when no audit row (handlePostureCommandResult).
- backend/src/modules/inventory/routes.ts: GET /devices/:id/posture returns {skipped, reason} from latest completed request instead of bare 404.
- frontend app/devices/[id]/page.tsx: warning Alert banner for skipped posture + poll termination on skip.
- Verified live: API payloads on both Windows hosts, UI banner (browser), lynis cycle on Lubuntu, rebuilt prod (tsc + next build), backend suite unaffected (tsc check clean).

## IMPLEMENTATION LOG (same day, "do them all" follow-through)

### Fixed (code + tests + live-verified on the 3 VMs)
| # | Item | Where | Proof |
|---|------|-------|-------|
| 2 | Auto-verify stale race | remediation verify route: scan-based failed verdicts before a post-completion rescan land keep task `success`, respond `stale:true`; late auto-verify confirms; live-state methods exempt | batch1-hardening.test + live (jinja2 flow); suite |
| 3 | Precheck theater | Agent heartbeat now carries `disk.freeMb` (unix Statfs / Win GetDiskFreeSpaceExW) -> Agent.diskJson (sqlite+pg schemas + migration 20260914183141); schedule gate prefers agent-reported<30min, labels source injected/unverified | LIVE: schedule showed `{have:24383, source:"agent-reported"}` |
| 4 | Scan audit void | scan.requested/delivered/completed/failed audited; startedAt never rewritten; new scan-watchdog worker (stuck scans -> failed+webhook; agent.offline webhook with cooldown) | batch1 test + live audit events query |
| 5 | Param contracts | zod-side normalizeActionParams (port num->string, pkg<->name alias); agent firewall: respects sanitized `name`, string block, echoes rule, DELETE on rollback; inverse tasks for firewall_rule + service_disable in buildRollbackParams | LIVE win10/win7: rule vmr-ft3-r3 created & really deleted by rollback (SSH-verified) |
| 6 | registry HKCU hive | agent echoes effective hive + SYSTEM-HKCU note; captures oldValue/oldMissing; rollback restores real prior value | LIVE win10: original-value restored, SSH-verified |
| 7 | service exit aggregation | sc stop 1062 tolerated, state-verified, non-1062 failures surface; rollback re-enables (sc config demand + start) | LIVE: honest partial on protected lfsvc recorded as failed |
| 8 | pip dep errors | result route flags `needsAttention=dependency-conflicts` + needs_attention audit | batch1 test |
| 9 | apt lock mutex | schedule gate: 409 PACKAGE_OP_BUSY (one in-flight package op/host), ignoreMutex override | batch1 test + LIVE 409 |
| 10-11 | Window enforcement theater | immediate schedules now gated by maintenance_window policies (423 WINDOW_BLOCKED incl. blackout; 429 BLAST_RADIUS; effectiveWindowId linkage fixed so the cap actually counts; platformSetting maintenance_windows toggle, default ON; FE Settings switch wired for real) | LIVE: blackout 423 / in-window dispatch EXECUTED on Win7 / cap 429 / toggle off 200 + tenant-window-enforcement.test.ts |
| 12 | Tenant leak (TN2) | lib/tenant.ts deviceInTenant/currentTenantId; guards on device GET/PUT/DELETE, posture GET/audit-request/remediations, remediation create, scans trigger | LIVE cross-tenant 404 + regression test |
| 13 | a11y unnamed trigger duplicates | 12 Tooltip.Trigger sites given aria-label (docs pattern) | browser a11y snapshot clean |
| 14 | msu integration break (pre-existing at HEAD from e6a1326) | msu-egress isDirectMsuFileUrl honors the vitest-only allowlist hatch | 11/11 isolated |
| 15 | Windows app e2e gap | 7zip 22.01 MSI staged via sync-packages.ps1 (host download authorized); agent software_remove gained Add/Remove-Programs registry -> msiexec /x fallback (unit-tested pure selector, boundary-safe) | LIVE on Win10: mirror install -> 22.01 on host -> inventory detected -> remove -> GONE; chain valid 101.8k events |

### Verification status
- Backend: batch1-hardening 6/6, tenant-window-enforcement 2/2, self-update 6/6 (method-narrowing restored), msu integration 11/11, full suite green (122 files), tsc clean.
- Agent: go vet + go test (incl. new firewall/string-block + MSI selector tests) green; all 4 dist flavors rebuilt; fleet self-updated LIVE (versions 5f3f7f3f/9bd6085d/ec25a40a match new dist shas).
- Frontend: tsc + 49/49 + next build; prod UI verified: Settings toggle round-trip, posture skip cards, device banner, row-action names.
- Fleet after run: 3/3 online, chain valid, all ft3 tasks terminal, fixtures purged (tenantB, CVE-2099-99001, temp scripts), hosts restored (7-Zip present via mirror, docutils present, no FT3 registry keys, no firewall rules, lfsvc/WerSvc restored).

### Still pending (needs external fixtures, documented not stubbed)
- MSU wusa SUCCESS lifecycle on a 22H2+ box (Vagrant `win10-vuln` R5 fixture - user opted to skip booting it this session; honest-gate + msu-stamped install plumbing proven, success path proven in earlier field rounds).
- EPSS backfill live run (worker schedules daily; not force-triggered here).
- Full agentless SSH/WinRM subsystem (design doc Phase 2) - out of scope for an implementation sweep; console-side tenant/console hardening from its gap analysis landed above.
- Wazuh-container end-to-end (HTTP-sink equivalent proven; live manager needs the lab profile up).
