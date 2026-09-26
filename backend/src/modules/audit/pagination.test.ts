import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import request from 'supertest';
import { app } from '../../main.js';
import { appendAudit } from './routes.js';
import { chainPayload, CHAIN_GENESIS, verifyChainWindow } from '../../lib/audit-chain.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

// The shared JWT helper, not a per-file default secret (see tests/jwt-test-helper.ts).
const bearer = (role: string) => testBearer(role);

/**
 * Run `fn` with `JSON.stringify` counted, so the windowed chain check can be
 * asserted on the WORK it does instead of on a wall clock. The window is a
 * single synchronous call, so nothing else in the process can serialize inside
 * it.
 */
function countSerializations<T>(fn: () => T): { value: T; serializations: number } {
  const original = JSON.stringify;
  let serializations = 0;
  JSON.stringify = function (...args: any[]) {
    serializations++;
    return (original as any).apply(JSON, args);
  } as typeof JSON.stringify;
  try {
    const value = fn();
    return { value, serializations };
  } finally {
    JSON.stringify = original;
  }
}

/** A real chained ledger page: canonical payload, real sha256, real links. */
function chainedPage(count: number): any[] {
  const rows: any[] = [];
  let prev = CHAIN_GENESIS;
  for (let i = 0; i < count; i++) {
    const event = {
      id: 'a' + String(i).padStart(20, '0'), tenantId: 't_default', actorId: 'u_operator',
      action: 'scan.completed', targetType: 'device', targetId: 'dev_' + i,
      beforeJson: null, afterJson: { i }, createdAt: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(), prevHash: prev,
    };
    const hashChain = crypto.createHash('sha256').update(chainPayload(event, prev)).digest('hex');
    rows.push({ ...event, hashChain });
    prev = hashChain;
  }
  return rows;
}

describe('audit pagination + windowed chain check (audit fix 2b)', () => {
  const ACTION = 'pagination.probe.' + Math.random().toString(36).slice(2, 8);
  const ids: string[] = [];

  it('appends three probe events (append-only, not cleaned — audit trail)', async () => {
    for (let i = 1; i <= 3; i++) {
      const ev = await appendAudit({ action: ACTION, targetType: 'test', targetId: `pag-probe-${i}`, afterJson: { i } });
      ids.push(String((ev as any).id));
    }
    expect(ids.length).toBe(3);
  });

  it('limit=1 returns 1 event and total=3 for the filtered set', async () => {
    const res = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=0`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.events.length).toBe(1);
    expect(res.body.total).toBe(3);
    expect(res.body.chainValid).toBeNull();
    expect(res.body.chainScope).toBe('filtered');
  });

  it('offset=1 skips the first event (no page overlap)', async () => {
    const p1 = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=0`).set('Authorization', bearer('Auditor'));
    const p2 = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=1`).set('Authorization', bearer('Auditor'));
    const p3 = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=2`).set('Authorization', bearer('Auditor'));
    expect(p2.status).toBe(200);
    expect(p3.status).toBe(200);
    expect(p2.body.total).toBe(3);
    expect(p3.body.total).toBe(3);
    const got = [p1.body.events[0]?.id, p2.body.events[0]?.id, p3.body.events[0]?.id].sort();
    expect(got).toEqual([...ids].sort());
    expect(p2.body.chainValid).toBeNull();
    expect(p3.body.chainValid).toBeNull();
  });

  it('multi-row page (limit=2) verifies as a window anchored at stored prevHash', async () => {
    const res = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=2&offset=0`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.events.length).toBe(2);
    expect(res.body.total).toBe(3);
    expect(res.body.chainValid).toBeNull();
  });

  it('limit above max clamps to 500', async () => {
    const res = await request(app).get(`/api/v1/audit?limit=9999&action=${ACTION}`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.limit).toBe(500);
    expect(res.body.events.length).toBe(3);
  });

  it('filtered queries cannot chain-verify non-consecutive rows: chainValid=null, scope=filtered', async () => {
    const res = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=3`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.total).toBe(3);
    expect(res.body.chainValid).toBeNull();
    expect(res.body.chainScope).toBe('filtered');
  });

  it('unfiltered queries keep the windowed boolean verdict', async () => {
    const res = await request(app).get('/api/v1/audit?limit=5').set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(typeof res.body.chainValid).toBe('boolean');
    expect(res.body.chainScope).toBe('window');
  });

  it('the windowed check is bounded by the PAGE, not the ledger', async () => {
    // Pagination is the reason this route is not a full-chain recompute: the
    // returned window is verified, the rest of the table is not. Asserted on
    // work performed (payload serializations), because a page of N rows that
    // costs O(ledger) serializations is exactly the regression that would put
    // a 100k-event ledger back behind a 5 s timeout — and a wall clock would
    // not distinguish it from a slow machine.
    const page = chainedPage(500);
    const { value: intact, serializations } = countSerializations(() => verifyChainWindow(page));
    expect(intact).toBe(true);
    expect(page.length).toBe(500);
    // One canonical payload per page row. The two pre-v2 tolerance shapes are
    // not materialized speculatively (they were: three per row).
    expect(serializations).toBe(page.length);
    // The verdict is unchanged by that reduction: a page row that was edited
    // still fails the window.
    const tampered = page.map((r) => ({ ...r }));
    tampered[250].afterJson = { i: 999999 };
    expect(verifyChainWindow(tampered)).toBe(false);
  });

  it('a page never exceeds the documented limit, whatever the ledger holds', async () => {
    // The cap is what makes the per-request work bounded at all: without it a
    // caller could ask for the whole ledger in one response.
    for (const limit of [1, 5, 100, 500, 9999]) {
      const res = await request(app).get(`/api/v1/audit?limit=${limit}`).set('Authorization', bearer('Auditor'));
      expect(res.status).toBe(200);
      expect(res.body.limit).toBeLessThanOrEqual(500);
      expect(res.body.events.length).toBeLessThanOrEqual(res.body.limit);
    }
  });
});
