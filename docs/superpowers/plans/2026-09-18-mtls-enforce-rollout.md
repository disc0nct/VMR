# mTLS Enforce Rollout Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Take mTLS from today's migration-mode skeleton (shipped in `0083d6d`, default off) to enforced device-cert auth, without bricking the fleet.

**Architecture:** Five sequenced phases behind flags; fingerprint+JWT stays the fallback until the enforce flip, and the flip itself is per-tenant before global. Every phase is independently testable and reversible.

**Tech Stack:** Express 4 + Node TLS (`lib/mtls.ts`), Go stdlib `crypto/tls` only (zero-dep agent holds), EST RFC 7030, file-CRL now / CRL-DP later.

**Spec:** `docs/superpowers/specs/2026-08-28-vmr-platform-design.md` L82/L157 (mTLS agent↔server, EST-over-HTTPS, 1y device cert); current state in `docs/adr/0017-spec-drift-closure.md` Phase B.

## Global Constraints

- Sources UTF-8, no BOM, edit tools only for source rewrites.
- DB duality on any new persisted field (`isSqliteUrl()` guard; both prisma schemas + sqlite migration).
- Test isolation: `fileParallelism: false` intact, tests use `test.db` only.
- Agent stays zero-dep (stdlib only); numeric build-family routing; kernel refusal and Ed25519 verify untouched.
- NEVER flip enforce without dual-trust evidence from the live fleet (Phase 3 gate below).
- Win7 / build-family <10240 hosts keep fingerprint fallback until certs are proven on them (SChannel TLS1.2-only + cipher limits).

---

### Task 1: CA stand-up + migration-mode validation (no behavior change)

**Files:**
- Create: `docs/runbook-mtls-ca.md`
- Modify: none (code already gate-complete: `backend/src/lib/mtls.ts`, `main.ts:424-432`, `agent/supervisor/est.go`)
- Test: `backend/tests/mtls.test.ts` (already 6/6 — extend, don't rewrite)

**Interfaces:**
- Consumes: offline root CA + per-env intermediate (lab vs prod MUST differ).
- Produces: `MTLS_CA_PATH` bundle the server accepts; rollout log proving default-off byte-identical behavior.

- [ ] **Step 1: Stand up lab CA and document exact commands in `docs/runbook-mtls-ca.md`** (openssl root → intermediate → server cert; bundle path; rotation calendar for the 1y device certs).
- [ ] **Step 2: Prove default-off** — Run: `npx vitest run tests/mtls.test.ts tests/agent-surface.test.ts` (from `backend/`) Expected: PASS (403/404/401/503 gate contract unchanged, no CA set).
- [ ] **Step 3: Prove migration-mode** — set `MTLS_CA_PATH` to the lab bundle, rerun the same gate tests plus a live `vmrctl.js status` against the lab backend. Expected: identical behavior, server log shows client-cert request without requirement.
- [ ] **Step 4: Commit** `git commit -m "docs(mtls): lab CA runbook + migration-mode evidence"`

### Task 2: EST wiring (server endpoint + agent enroll flow)

**Files:**
- Create: `backend/src/modules/agent/est.ts`, `backend/tests/est-enroll.test.ts`
- Modify: `agent/supervisor/est.go` (graduate skeleton → real `simpleenroll` against the server), `backend/src/main.ts` (mount EST router, default off unless CA set)
- Test: `backend/tests/est-enroll.test.ts`, `agent/supervisor/est_test.go` (extend the 6 existing)

**Interfaces:**
- Consumes: `MTLS_CA_PATH` bundle (issuer), existing enroll-token flow (EST call happens post-token-auth, never pre-auth).
- Produces: device cert (1y) stored by the agent next to its identity; server records cert fingerprint ↔ device binding.

- [ ] **Step 1: Failing test** — EST enroll with a valid enroll-token returns a device cert; without token → 401; expired token → 401.
- [ ] **Step 2: Run to verify FAIL** — Run: `npx vitest run tests/est-enroll.test.ts` Expected: FAIL (no route).
- [ ] **Step 3: Minimal implementation** — RFC 7030 `/simpleenroll` (PKCS#10 in, PKCS#7/PEM out), strict CSR validation (key sizes, subject = device id), issuance audit event.
- [ ] **Step 4: Agent flow** — `est.go`: generate key → CSR → enroll → persist cert → dial with it; keep fingerprint header as fallback during migration.
- [ ] **Step 5: Verify green** — backend tests + `go test ./... -count=1` + both Go builds. Field-prove on the Lubuntu box first (Round-7 runbook A5).
- [ ] **Step 6: Commit** `git commit -m "feat(mtls): EST simpleenroll + agent cert enroll (migration-mode)"`

### Task 3: Revocation that survives outage (CRL-DP + cache)

**Files:**
- Modify: `backend/src/lib/mtls.ts` (replace default file-CRL checker behind the existing hook), `backend/tests/mtls.test.ts`
- Test: DP fetch, cache hit, stale-cache-on-outage, malformed DP handling.

- [ ] **Step 1: Failing tests** for the four cases above.
- [ ] **Step 2: Implement** — CRL-DP fetch with local cache; on outage serve stale cache with warning audit (do NOT fail-closed 503 on revocation-source outage alone — the device gate stays fail-closed, the revocation *source* degrades loud, not dead). Record this decision; it overrides the current mirror-everything-fail-closed posture for this one source.
- [ ] **Step 3: Verify + commit** `git commit -m "feat(mtls): CRL-DP with stale-cache degradation"`

### Task 4: Dual-trust fleet evidence (the enforce gate)

**Files:**
- Modify: `backend/src/main.ts` (emit `authMethod: cert|fingerprint|jwt` on the device-gate audit event — needs `finding-index`-style care: audit schema append-only, both providers)
- Test: extend gate tests asserting the audit field.

- [ ] **Step 1: Ship the audit field** behind no flag (additive only).
- [ ] **Step 2: Run the fleet 7 days** on migration-mode; collect the mix per device family (modern / legacy <10240 / agentless).
- [ ] **Step 3: Gate rule (ALL must hold):** 100% of modern-family heartbeats present certs for 7 consecutive days; zero cert-auth errors in logs; legacy-family cert success proven separately OR legacy explicitly exempted in the enforce predicate; agentless SSH/WinRM path has its own credential story (out of scope for this flip — stays on its path).
- [ ] **Step 4: Commit evidence** (log excerpts + counts in the commit message, not the logs).

### Task 5: Enforce flip (per-tenant → global) + rollback

**Files:**
- Modify: `backend/src/lib/mtls.ts` (`MTLS_ENFORCE_TENANTS` allowlist → `MTLS_ENFORCE=true` global), `backend/src/main.ts` (reject non-cert device auth when enforced, keep JWT operator path for humans)
- Test: enforce-on tenant rejects fingerprint-only device (401), accepts cert; enforce-off tenant unchanged; human JWT flows unaffected.

- [ ] **Step 1: Failing tests** for the three cases.
- [ ] **Step 2: Implement** — tenant allowlist first, one canary tenant 48h, then global. Legacy-family exemption predicate ships in the same change (fingerprint allowed iff `agentBinaryFile` family <10240 AND tenant not in strict list).
- [ ] **Step 3: Rollback = unset flag + restart** (document exact commands; server restarts accept fingerprint again — no data migration involved, nothing to undo).
- [ ] **Step 4: Verify + commit** `git commit -m "feat(mtls): per-tenant enforce with legacy exemption"`

### Task 6: Renewal automation + fingerprint decommission (30 days post-enforce)

- [ ] Agent renews at 80% lifetime via EST `simplereenroll`; server audit on renew; alert at 90% unrenewed.
- [ ] Only after renewal automation is proven: remove fingerprint fallback for enforced tenants (keep code path for legacy-exempt). Separate commit, separate review.

## Self-Review

- Spec coverage: mTLS L82/L157 → Tasks 1-2,5; EST → Task 2; 1y cert → Tasks 2,6; CRL → Task 3. Human OIDC/SAML is a different track (ADR-0017 Phase D stub), untouched.
- Placeholder scan: every step names files, commands, expected outputs.
- Type consistency: `authMethod` string union shared by gate + tests; `MTLS_CA_PATH` / `MTLS_ENFORCE_TENANTS` / `MTLS_ENFORCE` naming consistent across tasks.
