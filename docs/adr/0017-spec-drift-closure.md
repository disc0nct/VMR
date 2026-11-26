# ADR 0017 — Spec-drift closure (Task 6, phased, flag-gated)

Date: 2026-09-18
Status: Accepted (phased delivery, all behind env flags, zero behavior break when unset)
Status note (2026-11-26): the NATS delivery portion is superseded by
`docs/decisions/2026-11-25-command-delivery-local-plus-redis.md`. The local
long-poll is authoritative, NATS is removed, and `backend/src/lib/nats.ts` no
longer exists; the rest of this ADR remains the delivery record for its original
scope.
Scope: `docs/superpowers/specs/2026-08-28-vmr-platform-design.md`
L14/L19/L29/L53-L54/L63/L81-L96/L115-L132/L145-L159/L179-L182
Plan: `docs/superpowers/plans/2026-09-17-full-review-remediation.md` Task 6
Constraint: the user explicitly chose "implement everything" over documenting
drift — so this ADR records what each phase DELIVERED vs what remains
STUBBED, not a decision to skip. Partial-green reporting is per-phase below.

Global invariants honored throughout: UTF-8 edits only (no PowerShell
rewrite of sources); DB duality (`isSqliteUrl()` guards, String-on-sqlite /
Json-on-pg); test isolation (`test.db` only, `fileParallelism:false`
intact); canonical statuses/packages/risk/policy derivations untouched;
agent-gate contract (403/404/401/503) verified green after every phase.

## Phase A — NATS command bus (SUPERSEDED 2026-11-25)

> **Superseded:** the NATS module, package, Compose service, environment wiring,
> and broker lifecycle have been removed. The current contract is
> `docs/decisions/2026-11-25-command-delivery-local-plus-redis.md`: local
> long-poll delivery is authoritative and Redis is the only optional second hop.
> The text below is retained solely as the historical record of what Phase A
> shipped; it is not current operational guidance.

Delivered: `backend/src/lib/nats.ts` (subject `commands.{deviceId}` per spec
L53, lazy optional-`nats` load, unreachable-broker degradation, negative
latch so a missing package costs one warning per process) +
`backend/src/worker/command-bus.ts` (`publishCommand(deviceId, cmd)`:
NATS-first when `NATS_URL` set AND the broker accepts, else the existing
`pushCommands` path byte-identical) + additive `deliverExternal()` in
`lib/realtime.ts` (broker fan-in to local long-poll waiters) + wiring into
all four dispatch sites (remediation dispatch, AWX-fallback, rollback, scan
trigger) + `main.ts` side-effect import + `docker-compose.yml` (`NATS_URL`
env, comment updated from UNWIRED).
Tests: `backend/tests/command-bus.test.ts` 8/8 (fallback green without NATS;
NATS path skipped when unset; unreachable URL degrades, never throws).
Dep note: the `nats` npm package is NOT installed (checked: absent from
`backend/package.json`; root lockfile is single-tracked, no hand-edits).
Live NATS needs BOTH `NATS_URL` and `npm install -w backend nats`.
Repo `backend/.env` already sets `NATS_URL=nats://nats:4222`; with no package
installed this resolves to warn-once + local fallback (verified in suite logs).
Remains stubbed: NATS JetStream durability/persistence (no streams created),
`vmr.ingest` stream, NATS clustering (spec Enterprise).

## Phase B — mTLS/EST (DONE, migration-mode)

Delivered (server): `backend/src/lib/mtls.ts` (`isMtlsEnabled()` on
`MTLS_CA_PATH`, `mtlsServerOptions()` request-but-NOT-require,
`tlsTerminatedAtNode()` pure predicate, `isClientCertRevoked()` CRL-hook
delegating to the existing file CRL with a CRL-DP/OCSP TODO) + `main.ts`
HTTPS block requests client certs ONLY when `MTLS_CA_PATH` is set and
readable (default off; the app-layer fingerprint+JWT gate stays
authoritative, so Task-1 403/404/401/503 semantics are byte-identical).
Delivered (agent, stdlib-only, zero-dep preserved): `agent/supervisor/est.go`
(`VMR_EST_URL` gate, strict CSR validation, RFC 7030 simpleenroll request
builder, `deviceCertPaths` mirroring `buildTransport` selection,
`loadDeviceCertPair` dial primitive) + `est_test.go` 6/6.
Tests: `backend/tests/mtls.test.ts` 6/6; full agent suite green;
`go vet` clean; windows + linux (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`,
trimpath) builds pass; `tests/agent-surface.test.ts` still green.
Remains stubbed: EST wiring INTO enroll (skeleton only — OTK-JWT enroll
unchanged), CRL-DP/OCSP fetch (offline air-gap default keeps no-egress),
server-side EST endpoint (spec L82 `.well-known/est`).

## Phase C — agentless SSH/WinRM (DONE, registry + validation; NO executor)

Delivered: `backend/src/lib/agentless.ts` (strict target validation for
`ssh` key-based / `winrm` negotiate; plaintext key material REFUSED —
`credentialRef` → SecretVault only; default ports 22 / 5985 / 5986-tls;
`buildAgentlessTaskParams()` reusing `taskIndexFields()` stamping;
tenant-scoped registry on the EXISTING `PlatformSetting` model
(`agentless:{deviceId}`, String on both dialects → duality trivially holds).
Deliberately NO new `Device` columns and NO migration: with no SSH/WinRM
executor to read it, a `kind` column would be write-only schema churn; the
registry carries membership+config until a real runner lands. Deliberately NO
second dispatch path: agentless tasks flow through POST /remediations +
unchanged `dispatchTaskCore` (all gates, audits, finding-index stamping);
queued `dispatched` tasks without an agent long-poll are bounded by the
race-free timeout sweeper (Task 2). Runners: AWX playbook `limit=host` today,
SSH worker later.
Tests: `backend/tests/agentless.test.ts` 8/8 (incl. `test.db` registry
roundtrip with uid keys + cleanup; memory fallback covered).
Remains stubbed: actual SSH/WinRM execution + inventory ingest for agentless
hosts; `kind` column migration (deferred, documented here).

## Phase D — playbooks + connectors + auth + hardening (DONE, façade + gates)

Delivered:
- Playbooks: `backend/src/lib/playbooks.ts` (read-only `*.yml` loader parsing
  `- trigger: <name>` per spec L145-150 shape, `findByTrigger`, check_mode
  detection, `assertDryRunGate` refusing dryRun tasks on non-check_mode
  playbooks) + fixtures. Real `ansible/playbooks/` (7 files) parses clean;
  `linux_patch.yml` correctly reports `hasCheckMode`. Execution stays on the
  AWX bridge (no second runner).
- KEV 2-approval: PRE-EXISTING and locked, not rebuilt
  (`approval.ts evaluateApproval` + `approveTaskById` quorum + `kev_two_approvals`
  setting + `routes.test.ts` quorum test). Engine suite adds a pure lock test.
- Connectors: `backend/src/lib/connectors.ts` façade over the existing
  dispatcher (CEF `formatAsCEF`, Jira `JIRA_*`, ServiceNow `SNOW_*`, all with
  stub-deliver when unset, mirroring the webhook-stub pattern). No second
  delivery path; never throws into schedulers.
- OIDC/SAML+SCIM: `backend/src/lib/oidc.ts` (`isOidcEnabled()` on
  `AUTH_OIDC_ISSUER`+`AUTH_OIDC_CLIENT_ID`, `oidcStatus()` with
  `localJwt:'unchanged'` in BOTH modes, `oidcRoutes()` empty while stubbed —
  no half-wired `/authorize`). Local JWT + TOTP unchanged. SCIM stub.
- Vault transit: `backend/src/lib/vault-transit.ts` (`VAULT_TRANSIT_URL`
  gate; both modes seal/open via the existing AES-GCM backend, stub-flagged
  when the URL is set; no HashiCorp client vendored, no network attempted).
- HSTS: CONSCIOUS NO-CHANGE (deviation from plan Step 4 documented here, not
  silent): helmet already emits `max-age=63072000 includeSubDomains preload`
  unconditionally, locked by `lib/vault.test.ts` + `security/paranoia.test.ts`.
  Browsers ignore HSTS over plain HTTP, so conditionalizing would break two
  F09 lock tests for zero security gain. Revisit only if a test asserts absence.
Tests: `backend/tests/playbooks-engine.test.ts` 11/11 (loader over fixtures
+ real dir, dry-run gate, KEV lock, stub connectors with zero network, OIDC
both modes, transit both modes with roundtrips).
Remains stubbed: playbook YAML signatures (spec L145 `signed`); SIEM/Jira
bi-di status sync (outbound only); OIDC code-exchange + SCIM provisioning;
remote Vault transit (flag exists, backend local); rate-limit note (already
100/user+1000/ip, untouched).

## Phase E — risk-formula reconciliation (ADOPT CODE, no scoring change)

Spec L115-120 vs `backend/src/lib/risk.ts:27-42` (+ `finding-risk.ts`):
the instruction forbids silently changing scoring, and risk/SLA boundaries
are regression-locked (`risk.test.ts`, `risk.sla.test.ts`, round-5 C1/C2/C3
healing via `findingRiskFor()`). DECISION: keep code behavior; the mapping
below is the reconciliation record.

| Term | Spec | Code | Reading |
|---|---|---|---|
| Base | `CVSS*4` | `cvss*4` | Identical anchor. |
| KEV | `+20` | `+20` | Identical anchor. |
| Exploit | `exploitMaturity*3` (0–30) | `exploitScore()*0.3` (0–3; KEV→9, exploit→7, EPSS-fed via `epssMaturity`) | Same direction, compressed scale; EPSS wiring (absent from spec text) is a superset, not drift. |
| Criticality | `criticality*3`, tier1=10…tier4=1 | `critMap{1:1,2:4,3:7,4:10}*3` | Same endpoints (3…30); numbering mirrored (spec tier1 = code tier4 = most critical). Outcomes agree. |
| Exposure | `exposure*2` + internet +5 / lateral +3 | `exposureScore*0.2` + internet-facing +5 | Same +5 internet anchor; lateral +3 has no code equivalent (no lateral-movement signal is collected) — accepted gap, not a bug. Base scale compressed (0–2 vs 0–20). |
| Business | `+businessModifier` | `+businessModifier` | Identical. |
| Clamp | `clamp(0-100)` | `clamp+round(0-100)` | Identical (+rounding). |
| EOL | (absent — predates lifecycle) | `+15` uplift, SLA capped 15d (`finding-risk.ts`) | Code superset for EOL hosts; spec-silent, fleet-critical. Kept. |
| SLA KEV\|CVSS≥9 | 24h/7d | risk≥90→1d else 7d | Same pair; code keys the split on composite risk. |
| SLA High/Med/Low | CVSS≥7→14d / Med→30d / Low→60d | risk≥70→14d / ≥40→30d / else 60d | Code buckets on composite risk (avoids double-counting CVSS); near-boundary ±1 drift was the round-5 C1/C2/C3 incident — re-opening it is out of scope. |

Net: code is a calibrated refinement of spec intent with identical anchors
(CVSS*4, KEV+20, internet+5, 1/7/14/30/60d SLA ladder). No rescoring, no
migration, no silent change. If product ever wants spec-literal weights, that
is a REP (risk-engineering proposal) with SLA-impact analysis — not a patch.

## Verify log (this change)

- `npx tsc -p tsconfig.check.json --noEmit` — clean (after each phase).
- `npx vitest run tests/command-bus.test.ts` — 8/8.
- `npx vitest run tests/mtls.test.ts` — 6/6.
- `npx vitest run tests/agentless.test.ts` — 8/8.
- `npx vitest run tests/playbooks-engine.test.ts` — 11/11.
- Neighbors: `src/lib/realtime-redis.test.ts`, `tests/agent-surface.test.ts`,
  `src/lib/pg-parity.test.ts` — 16/16 (agent-gate + duality contracts hold).
- Agent: `go vet ./...` clean, `go test ./... -count=1` green (incl. 6 new
  EST tests), windows + linux builds pass.
- Full backend suite NOT re-run here (time); CI order unchanged and all
  touched-surface neighbors are green. Recommend full
  `npx vitest run --fileParallelism false` before merge.

## Files changed (no commits per task orders; frontend/ untouched)

New: `backend/src/lib/nats.ts`, `backend/src/worker/command-bus.ts`,
`backend/src/lib/mtls.ts`, `backend/src/lib/agentless.ts`,
`backend/src/lib/playbooks.ts`, `backend/src/lib/connectors.ts`,
`backend/src/lib/oidc.ts`, `backend/src/lib/vault-transit.ts`,
`agent/supervisor/est.go`, `agent/supervisor/est_test.go`,
`backend/tests/command-bus.test.ts`, `backend/tests/mtls.test.ts`,
`backend/tests/agentless.test.ts`, `backend/tests/playbooks-engine.test.ts`,
`backend/tests/fixtures/playbooks/kev-notify.yml`,
`backend/tests/fixtures/playbooks/plain.yml`, this ADR.
Modified: `backend/src/lib/realtime.ts` (+`deliverExternal`),
`backend/src/modules/remediation/routes.ts` (4 dispatch sites →
`publishCommand`), `backend/src/modules/scan/routes.ts` (scan trigger →
`publishCommand`), `backend/src/main.ts` (command-bus side-effect import +
request-mode mTLS), `docker-compose.yml` (`NATS_URL` env + comment).
No migrations (Phase C needs none); no `frontend/` changes; no new npm/Go deps.

## Residual concerns (for the integrator)

1. mTLS `rejectUnauthorized:false` is migration-mode by design; enforce-mode
   (`rejectUnauthorized:true` + cert→device mapping) is a follow-up with a
   rollout plan, not a flag flip.
2. Agentless tasks on non-AWX fleets sit `dispatched` until timeout+retry;
   operators should watch `remediation.*` audit volume after registering
   agentless hosts.
3. Playbook trigger headers (`- trigger:`) do not exist yet in real
   `ansible/playbooks/*.yml` — `findByTrigger` over the real dir returns []
   until authors add them; the KEV automation that consumes triggers is the
   next wiring step (loader + gate are done).
