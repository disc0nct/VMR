import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import request from 'supertest';
import { app } from '../../main.js';
import { appendAudit, verifyChain, verifyChainDetailed, CHAIN_VERIFY_BUDGET_MS, CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT, CHAIN_VERIFY_SHA256_PER_EVENT, CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT } from './routes.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

// Test JWTs come from the shared helper, never a per-file default constant: the
// verifier reads the app's own secret source and reloads the User row behind
// every token, so a hand-rolled `jwt.sign` with a per-file fallback secret is
// the 401 waiting to happen on a checkout without backend/.env.
const bearer = (role: string) => testBearer(role);

describe('audit full-chain verify endpoint', () => {
  const ACTION = 'chain.verify.probe.' + Math.random().toString(36).slice(2, 8);

  it('appends probe events (append-only, not cleaned)', async () => {
    for (let i = 1; i <= 2; i++) {
      const ev = await appendAudit({ action: ACTION, targetType: 'test', targetId: `chain-probe-${i}`, afterJson: { i } });
      expect((ev as any).id).toBeTruthy();
    }
  });

  it('GET /verify returns intact chain shape { chainValid, events, checkedAt }', async () => {
    // Read-only role (Auditor) must succeed: same RBAC as GET /api/v1/audit.
    const res = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.chainValid).toBe(true);
    expect(typeof res.body.events).toBe('number');
    expect(res.body.events).toBeGreaterThanOrEqual(2);
    expect(typeof res.body.checkedAt).toBe('string');
    expect(Number.isNaN(new Date(res.body.checkedAt).getTime())).toBe(false);
  });

  it('GET /verify exposes valid alias mirroring chainValid (field-UI compat)', async () => {
    const res = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(typeof res.body.chainValid).toBe('boolean');
    expect(res.body.valid).toBe(res.body.chainValid);
  });

  it('GET /verify reports the cost of its own verification against an explicit budget', async () => {
    // BE-001: the endpoint recomputed the whole ledger with no number attached,
    // so its only "budget" was whatever timeout the caller happened to have -
    // which is how a 106k-event ledger surfaced as an intermittent test timeout
    // instead of as a measurement. The verdict is unchanged; the cost is now
    // part of the response, and the budget is the same constant the verifier
    // and chain-budget.test.ts gate on, so the three can never disagree.
    const res = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.budgetMs).toBe(CHAIN_VERIFY_BUDGET_MS);
    expect(typeof res.body.durationMs).toBe('number');
    expect(res.body.durationMs).toBeGreaterThanOrEqual(0);
    expect(res.body.withinBudget).toBe(true);
    expect(res.body.durationMs).toBeLessThanOrEqual(res.body.budgetMs);
    // verifiedEvents is the number of rows the verdict actually covered - the
    // WHOLE chain, not a page - and it is never smaller than the scoped count
    // this tenant can see.
    expect(typeof res.body.verifiedEvents).toBe('number');
    expect(res.body.verifiedEvents).toBeGreaterThanOrEqual(res.body.events);
    expect(res.body.msPerEvent).toBeGreaterThanOrEqual(0);
  });

  it('tolerates a pre-v2 undefined-dropped row (legacyTolerated), still catches tamper', async () => {
    // Pure unit test (no DB): legacy append hashed WITHOUT the targetId key
    // (undefined dropped by JSON.stringify); the row reads back with NULL.
    const createdAt = new Date().toISOString();
    const legacyPayload = JSON.stringify({ id: 'a_leg1', tenantId: 't_default', actorId: 'system', action: 'probe.legacy', targetType: 'test', beforeJson: null, afterJson: { i: 1 }, createdAt, prevHash: 'genesis' });
    const hashChain = crypto.createHash('sha256').update(legacyPayload).digest('hex');
    const row: any = { id: 'a_leg1', tenantId: 't_default', actorId: 'system', action: 'probe.legacy', targetType: 'test', targetId: null, beforeJson: null, afterJson: { i: 1 }, createdAt, prevHash: 'genesis', hashChain };
    const v = verifyChainDetailed([row]);
    expect(v.valid).toBe(true);
    expect(v.legacyTolerated).toBe(1);
    expect(verifyChain([row])).toBe(true);
    expect(verifyChainDetailed([{ ...row, afterJson: { i: 2 } }]).valid).toBe(false);
    // The same call now carries the cost of the one row it walked.
    expect(v.events).toBe(1);
    expect(v.budgetMs).toBe(CHAIN_VERIFY_BUDGET_MS);
    expect(v.withinBudget).toBe(true);
  });

  // The full recompute walks the ENTIRE chain, so the per-test timeout below is
  // deliberately generous: it is a guard against a hang, NOT the budget. The
  // budget is the endpoint's own `durationMs <= budgetMs`, asserted after every
  // call - so the pass/fail no longer depends on the machine being fast enough
  // for a 5 s default (the historical BE-001/BE-002 failure mode), and a
  // 100k+-event ledger is gated by a number instead of by a timeout lottery.
  it('full recompute detects a tampered event', { timeout: 60000 }, async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      // Tamper the newest probe event in place, verify the endpoint flips to
      // false, then restore the exact raw row so the shared chain stays valid.
      const target: any = await prisma.auditEvent.findFirst({ where: { action: ACTION }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
      expect(target).toBeTruthy();
      const rawBefore = target.beforeJson;
      const rawAfter = target.afterJson;
      try {
        const tampered = isSqliteUrl() ? JSON.stringify({ tampered: true }) : { tampered: true };
        await prisma.auditEvent.update({ where: { id: target.id }, data: { afterJson: tampered as any } });
        const bad = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
        expect(bad.status).toBe(200);
        expect(bad.body.chainValid).toBe(false);
        expect(bad.body.valid).toBe(false);
        expect(typeof bad.body.events).toBe('number');
        // A tampered chain is a FALSE verdict, never an unmeasured one: the
        // budget fields are still reported, so "broken" and "expensive" are
        // two separate facts.
        expect(bad.body.withinBudget).toBe(true);
        expect(bad.body.durationMs).toBeLessThanOrEqual(bad.body.budgetMs);
      } finally {
        await prisma.auditEvent.update({ where: { id: target.id }, data: { beforeJson: rawBefore as any, afterJson: rawAfter as any } }).catch(() => {});
      }
      const restored = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
      expect(restored.status).toBe(200);
      expect(restored.body.chainValid).toBe(true);
      return;
    }
    // Memory fallback: tamper a copy through the same full-recompute function.
    const { getAuditChain } = await import('./routes.js');
    const chainArr: any[] = await getAuditChain();
    expect(verifyChain(chainArr)).toBe(true);
    const tampered = chainArr.map((e: any) => ({ ...e }));
    tampered[tampered.length - 1] = { ...tampered[tampered.length - 1], afterJson: { tampered: true } };
    expect(verifyChain(tampered)).toBe(false);
  });

  it('the verification budget is the documented constant, not a local one', () => {
    // The wall-clock ceiling and the deterministic per-event op budget are two
    // DIFFERENT kinds of budget, exported from the ONE verifier. A suite that
    // re-declared either number would be asserting against a private copy of
    // the rule, which is the failure mode this whole finding is about — so this
    // reads them through the route's re-export, the way a consumer sees them.
    expect(CHAIN_VERIFY_BUDGET_MS).toBeGreaterThan(0);
    // The op budget is a product requirement too, not a tolerance: an intact
    // event owes exactly one canonical payload serialization, one sha256 and
    // one timestamp materialization. These are asserted as EXACT values, so
    // raising a constant to buy headroom on an op count fails here — and
    // because an exact constant CANNOT be given headroom without a
    // deterministic cost to match, the trivy-flake move is not available here.
    expect(CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT).toBe(1);
    expect(CHAIN_VERIFY_SHA256_PER_EVENT).toBe(1);
    expect(CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT).toBe(1);
    // Positive control, in the same test: the ceiling is a real ceiling that a
    // real chain comes in under, not a placeholder. A chain-shaped row built
    // here rather than borrowed from another test, so this cannot pass because
    // the verifier was never called.
    const createdAt = new Date().toISOString();
    const payload = JSON.stringify({ id: 'a_budgetctl', tenantId: 't_default', actorId: 'system', action: 'probe.budget', targetType: 'test', targetId: 'ctl', beforeJson: null, afterJson: { i: 1 }, createdAt, prevHash: 'genesis' });
    const v = verifyChainDetailed([{ id: 'a_budgetctl', tenantId: 't_default', actorId: 'system', action: 'probe.budget', targetType: 'test', targetId: 'ctl', beforeJson: null, afterJson: { i: 1 }, createdAt, prevHash: 'genesis', hashChain: crypto.createHash('sha256').update(payload).digest('hex') }]);
    expect(v.valid).toBe(true);
    expect(v.events).toBe(1);
    // The duration is asserted as what it actually is: a measurement, possibly
    // zero. `performance.now()` has a platform-dependent resolution and verifying
    // ONE row takes well under a microsecond, so `durationMs > 0` is a claim
    // about the CLOCK, not about the verifier — a coarser timer answers 0 and
    // the test fails on the machine's hardware. What is verifiable is that the
    // field exists, is finite, is not negative, and agrees with the per-event
    // figure derived from it (one event ⇒ the two are the same number, which
    // also rules out either being a hardcoded placeholder).
    expect(Number.isFinite(v.durationMs), 'the report must carry a finite duration').toBe(true);
    expect(v.durationMs).toBeGreaterThanOrEqual(0);
    expect(v.msPerEvent, 'one event: the per-event figure is the duration').toBe(v.durationMs);
    expect(v.budgetMs).toBe(CHAIN_VERIFY_BUDGET_MS);
    expect(v.withinBudget).toBe(true);
    // Where a duration IS above the resolution and can be measured, it is
    // measured: chain-budget.test.ts times the same verifier over 50,000 events
    // and reports the wall clock, so the cost claim is not resting on this line.
  });
});
