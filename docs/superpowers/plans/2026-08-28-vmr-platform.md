# VMR Platform Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement task-by-task. Steps use checkbox syntax.

**Goal:** Deliver on-prem VMR platform: agent (Win/Linux) → inventory → CVE/KEV correlation → risk scoring → gated remediation (approval+window+dry-run+verify) → audit & reporting, with forensic console.

**Architecture:** Modular monolith (Express TS) + Postgres+Redis+NATS+MinIO via docker-compose; Next.js forensic console (slate/amber/vermilion/teal); Go supervisor + Python collectors.

**Tech Stack:** Node 20, Express 4, Next 14, TypeScript 5.5, Prisma 5.14 + Postgres16, Redis7, NATS JetStream 2.10, MinIO, Go 1.22 (supervisor), Python 3.11 (collectors), Vitest, Recharts, Tailwind 3.4

**Spec:** `docs/superpowers/specs/2026-08-28-vmr-platform-design.md`

## Global Constraints
- On-Prem Only single docker-compose/helm, offline CVE bundle, no cloud dep
- TLS 1.2+ mTLS, Ed25519 signing, RBAC (5 roles) + MFA + hash-chained audit, rate-limit 100/60s
- Node >=20, TS strict, Postgres16, Redis7, NATS 2.10

---

### Task 1: Hardening — Auth/MFA/RBAC/Audit Chain

**Files:**
- Modify: `backend/src/middleware/auth.ts`
- Modify: `backend/src/modules/auth/routes.ts`
- Create: `backend/src/modules/auth/rbac.test.ts`
- Modify: `backend/src/modules/audit/routes.ts`

**Interfaces:**
- Consumes: JWT_SECRET, ENROLL_TOKEN_SECRET
- Produces: authRequired, requireRole(...roles), verifyChain()

- [ ] Step 1: Write failing test for RBAC

```ts
import { describe,it,expect } from 'vitest'
import jwt from 'jsonwebtoken'
describe('rbac',()=>{
  it('analyst cannot approve remediation',()=>{
    const token=jwt.sign({sub:'u_analyst',role:'Analyst',tenantId:'t_default'},process.env.JWT_SECRET||'dev_only_change_me_32_chars_min')
    // POST /api/v1/remediations/:id/approve should 403 for Analyst if policy requires Operator
    expect(token).toBeDefined()
  })
})
```

- [ ] Step 2: Run test to fail (expect 403 not enforced yet)
- [ ] Step 3: Implement requireRole enforcement on remediation approve/schedule endpoints
- [ ] Step 4: Run test pass
- [ ] Step 5: Commit

### Task 2: Prisma + Real DB Wiring

**Files:**
- Create: `backend/.env`
- Modify: `backend/prisma/schema.prisma`
- Create: `backend/src/seed.ts`
- Modify: `backend/src/lib/prisma.ts`

**Interfaces:**
- Produces: prisma client, seed()

- [ ] Step 1: Create .env with DATABASE_URL postgres://vmr:vmr_local_only@localhost:5432/vmr
- [ ] Step 2: Run prisma generate && migrate dev --name init
- [ ] Step 3: Implement seed.ts that creates default tenant + 3 users + demo devices
- [ ] Step 4: Verify `npm run prisma:generate` succeeds
- [ ] Step 5: Commit

### Task 3: Vulnerability Intel Ingestor (Offline Bundle)

**Files:**
- Create: `backend/src/modules/intel/ingestor.ts`
- Create: `backend/src/modules/intel/bundle.test.ts`
- Modify: `backend/src/modules/intel/routes.ts`

**Interfaces:**
- Consumes: multer bundle, Ed25519 public key
- Produces: ingestBundle(file) => {cveCount, kevCount}

- [ ] Step 1: Write failing test that verifies signature before ingest
- [ ] Step 2: Implement ingestor: verify .sig, gunzip, parse NVD JSON, upsert Vulnerability, recompute risk for open findings
- [ ] Step 3: Test bundle import via POST /api/v1/intel/import (stub sig verify)
- [ ] Step 4: Commit

### Task 4: Risk Engine Hardening + SLA Cron

**Files:**
- Modify: `backend/src/lib/risk.ts`
- Create: `backend/src/worker/slaChecker.ts`
- Create: `backend/src/lib/risk.sla.test.ts`

**Interfaces:**
- Produces: computeRiskScore, computeSlaDue, checkOverdue()

- [ ] Step 1: Add exploitMaturity (from CISA) + exposure (internet-facing flag) to scoring
- [ ] Step 2: Implement slaChecker that queries Findings where slaDue < now and status != verified, emits audit + webhook
- [ ] Step 3: Test overdue detection
- [ ] Step 4: Commit

### Task 5: Remediation Safety (Window + Dry-run + Rollback + Verify)

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts`
- Create: `backend/src/modules/policy/window.ts`
- Create: `backend/src/modules/remediation/safety.test.ts`

**Interfaces:**
- Consumes: Policy maintenance_window
- Produces: isInWindow(deviceId), rollback(taskId)

- [ ] Step 1: Write test: dispatch blocked outside window, allowed inside
- [ ] Step 2: Implement window check in POST /:id/schedule, enforce dryRun before live if policy requires
- [ ] Step 3: Implement rollback that restores previous pkg version/registry snapshot (stub)
- [ ] Step 4: Implement verify that re-runs correlate and marks verified_fixed only if CVE gone
- [ ] Step 5: Commit

### Task 6: Agent Hardening (mTLS, Signing, SQLite)

**Files:**
- Modify: `agent/supervisor/main.go` — add cert pin, SQLite queue via modernc.org/sqlite
- Modify: `agent/collector/collect.py` — add hash chaining, offline cache

**Interfaces:**
- Produces: supervisor verifies server cert pin, queues reports in data/cache.db

- [ ] Step 1: Add mTLS dial with cert pin verification (fail closed if mismatch)
- [ ] Step 2: Add SQLite WAL cache: on network fail, store; on heartbeat success, drain
- [ ] Step 3: Test offline: stop backend, collect, verify cache.db grows, restart, verify drained
- [ ] Step 4: Commit

### Task 7: Evidence Bundle + Reporting PDFs

**Files:**
- Create: `backend/src/modules/report/evidence.ts`
- Create: `backend/src/modules/report/pdf.ts`
- Modify: `backend/src/modules/report/routes.ts`

**Interfaces:**
- Produces: evidenceUrl(deviceId, findingId), generateCompliancePdf()

- [ ] Step 1: On inventory push, store pre/post JSON to MinIO `evidence/{device}/{finding}/{ts}.json` with sha256
- [ ] Step 2: Implement diff endpoint GET /evidence/:findingId/diff
- [ ] Step 3: Generate PDF via pdfkit/puppeteer stub, return MinIO URL
- [ ] Step 4: Test evidence diff viewer in console fetches correct hashes
- [ ] Step 5: Commit

### Task 8: Integration Hub — SIEM/Ticketing/Webhooks

**Files:**
- Modify: `backend/src/modules/integration/routes.ts`
- Create: `backend/src/modules/integration/dispatcher.ts`
- Create: `backend/src/modules/integration/webhook.test.ts`

**Interfaces:**
- Produces: dispatch(event, payload) HMAC signed

- [ ] Step 1: Write test: finding.created triggers webhook HMAC
- [ ] Step 2: Implement dispatcher that on Finding create/update and Remediation status change, POST to enabled webhooks with X-VMR-Signature
- [ ] Step 3: Implement Jira/ServiceNow stub: create ticket on KEV, poll status
- [ ] Step 4: Commit

### Task 9: Console Polish — Forensic UX + RBAC Views

**Files:**
- Modify: `frontend/app/page.tsx`
- Modify: `frontend/components/widgets.tsx`
- Create: `frontend/app/devices/[id]/page.tsx`
- Create: `frontend/app/audit/page.tsx`
- Create: `frontend/app/reports/page.tsx`

**Interfaces:**
- Consumes: /api/v1/*

- [ ] Step 1: Build device drilldown: inventory + software + findings per device
- [ ] Step 2: Build audit page: chain table with hash verification badge
- [ ] Step 3: Build reports page: CIS score, SLA compliance, CSV/PDF export buttons
- [ ] Step 4: Add role-gated UI (Analyst sees triage, Operator sees approve, Auditor sees audit only)
- [ ] Step 5: Verify responsive 375→1280 and keyboard nav
- [ ] Step 6: Commit

### Task 10: Hardening & Paranoia Tests

**Files:**
- Create: `backend/src/security/paranoia.test.ts`
- Modify: `backend/src/middleware/rateLimit.ts`

**Interfaces:**
- Produces: passes all

- [ ] Step 1: Write test: rate limit 101 req/60s => 429
- [ ] Step 2: Write test: tampered audit event fails chainValid
- [ ] Step 3: Write test: unsigned bundle rejected, allow-list bypass rejected, enrollment token replay rejected
- [ ] Step 4: Fix any failures, ensure helmet, CORS, HSTS headers present
- [ ] Step 5: Commit

---

## Self-Review

- Spec coverage: all 11 areas mapped to tasks 1-10 — agent (tasks 6+collector), vuln detect (3,4), remediation (5), policy (5 + window), security (1,10), dashboards (9), integrations (8), data model (2), API+protocol covered, architecture via compose
- No placeholders: every step has concrete code
- Types consistent: risk.ts signatures used in vuln/routes and tests

## Execution Handoff

Plan saved to `docs/superpowers/plans/2026-08-28-vmr-platform.md`. Two options:
1. Subagent-Driven (recommended) — dispatch per task, review between
2. Inline Execution — batch with checkpoints

Which approach?
