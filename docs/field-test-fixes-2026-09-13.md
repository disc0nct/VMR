# Field-Test Remediation Log — Fixes for All Report Findings — 2026-09-13

Sources: `docs/field-test-2026-09-13-three-vms.md`, `docs/field-test-{linux,win10,win7}-20.md`, `docs/field-test-{linux,win10,win7}-20-round2.md`, `docs/field-test-60-master{,-round2}.md`.
Method: one subagent per VM (Linux=scoped-stats, Win10=choco collector, Win7/routes/misc=routes+UI+docs), merged and quality-passed inline (subagent quality pass was lost to provider rate-limit; the orchestrator completed it).

## Implemented fixes

| # | Finding (source) | Fix | Files |
|---|---|---|---|
| 1 | P1 findings stats global with deviceId filter (R1+R2 all three VMs) | Added additive `scopedStats {total,kevCount,critical,overdue}` over ACTIVE filters to both db+fallback paths; `stats` unchanged for dashboard compat. Edge intersections: kev:false->0, risk lte<90->0, slaDue min-intersect | `backend/src/modules/vuln/routes.ts`, new `scoped-stats.test.ts` |
| 2 | P1 choco shim blindness (Win10 R2: nano+putty installed, 0 rows) | Agent now parses `%ProgramData%\chocolatey\lib\*\*.nuspec` (offline, cap 500, fail-soft, vendor=choco) merged into winPackages dedup | `agent/supervisor/collectors.go`, new `choco_lib_test.go` |
| 3 | P1 `GET /audit/verify` shape mismatch | `valid` alias added alongside `chainValid/events/checkedAt` (both DB + memory paths) | `backend/src/modules/audit/routes.ts` + `chain.test.ts` |
| 4 | P2 `GET /api/v1/integrations` 404 | Root summary `{providers, endpoints[]}` added | `backend/src/modules/integration/routes.ts` + `error-shape.test.ts` |
| 5 | P2 verify-cert `isRevoked(deviceId)` semantic bug | Removed (CRL holds serials/fingerprints, not IDs); fingerprint CRL + stored-match + expiry retained | `backend/src/modules/auth/routes.ts`, new `verify-cert.test.ts` |
| 6 | P2 evidence blank modal on 200+null (R1+R2) | Findings evidence modal now shows explicit "Pending attestation - remediation not yet verified" warning Chip | `frontend/app/findings/page.tsx` |
| 7 | P2 detection-lag / ICMP vs heartbeat confusion (R1+R2) | Device detail + fleet list now show "Inventory stale - last heartbeat Xs ago, rescan" (Alert + warning Chip, thresholds hbAge>120s or lastSeen>5min) using already-returned fields; HeroUI, ASCII-only | `frontend/app/devices/[id]/page.tsx`, `frontend/app/devices/page.tsx` |
| 8 | P1 login/enroll 429 without backoff info (R1) | All 429s (login 5/5m, enroll 10/5m, global 1000/60s ip + 100/60s user) now send `Retry-After`, `X-RateLimit-Limit/Remaining` + body `retryAfterSeconds`; TDD red-green | `backend/src/modules/auth/routes.ts`, `backend/src/middleware/rateLimit.ts`, new `ratelimit-headers.test.ts` |
| 9 | P3 Win7 offline reality / Apotrope floor / choco version discovery / heartbeat-only health | Runbook sections 3.7 (integrations root) + 3.8 (4 field notes) | `docs/runbook.md` |
| 10 | Quality-pass catch: em-dashes in added comments (violates ASCII-source rule) | 5 lines de-Unicode'd (3 Go comments, 1 tsx comment, 1 test comment); UI strings were already ASCII; runbook docs keep existing style | `collectors.go`, `devices/[id]/page.tsx`, `scoped-stats.test.ts` |

## Intentionally NOT changed (with justification)
- Liveness NULL sweep (Win7 R2 P3): `Agent.lastHeartbeat` is `DateTime @default(now())` NOT NULL — Prisma type-check rejects null filter and DB cannot hold NULL. No code change is correct here; legacy NULL rows are impossible.
- Login threshold (5->10 suggested in report): kept 5/5min; the real pain (no backoff info) is solved by headers without weakening the brute-force guard. Redis-shared counters (multi-instance) already landed in the P0 wave.

## Verification evidence (all fresh, this session)
- `npm --prefix backend run lint` -> 0 errors (after all changes incl. headers + comment fixes)
- `npm --prefix backend run build` -> exit 0
- Targeted vitest batch (auth suite, vuln suite incl. scoped-stats, audit chain, integration error-shape, paranoia/realtime-redis/vault isRateLimited consumers) -> `18 files, 76 tests passed`
- `npm --prefix backend run test:e2e` -> `3 files, 22 tests passed` (T01-T10 green)
- `GOOS=linux go build ./...` + `GOOS=windows go build ./...` in agent/supervisor -> both OK; `go test ./...` -> ok
- `npm --prefix frontend run lint` -> 0 errors (388 pre-existing warnings, no new ones)
- ASCII byte-scan of all added diff lines -> clean (UI-visible strings always were)

## Remaining known gaps (feature-sized, from master reports — NOT regressions)
- NATS durable streams unwired (compose reserved) — decision: wire JetStream or remove service
- AWX real-launch path untested (stub verified); SIEM/Jira/SNOW/GLPI adapters stub-URL only in lab
- `posture_auto_audit` README gate not in code; EPSS live-refresh proof; MSU auto-fetch for Win 1174/2338 opens; kernel live-patch for 4095 Lubuntu dpkg/kernel opens; Win7 VLAN quarantine playbook execution
- Choco rows now flow — live proof needs agent redeploy (Win10 fleet agent predates this build)
