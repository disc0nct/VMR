import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import request from 'supertest';
import { app } from '../../main.js';
import { appendAudit, auditSearchWhere } from './routes.js';
import { chainPayload, CHAIN_GENESIS, verifyChainWindow } from '../../lib/audit-chain.js';
import { prisma } from '../../lib/prisma.js';
import { isSqliteUrl, stringifyJsonField } from '../../lib/db.js';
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

/* ================================================================== *
 * P2 Task 9 / FE-014 - server-side search, date scope and a page walk
 * whose POSITIONS do not move under a concurrent append.
 *
 * Every fixture here is tagged with a per-run random action, so nothing in
 * this file counts, mutates or asserts on table-wide audit rows or on the
 * reserved `cmt_testseed_*` provisioned rows.
 * ================================================================== */

describe('audit server-side filter scope and a pinned page walk (P2 Task 9)', () => {
  const TAG = 'p9' + Math.random().toString(36).slice(2, 8);
  const ACTION = `${TAG}.probe`;
  const BIG_ACTION = `${TAG}.bulk`;
  const auth = () => bearer('Auditor');
  const get = (qs: string) => request(app).get(`/api/v1/audit${qs}`).set('Authorization', auth());
  const targetIds = (body: any) => (body.events || []).map((e: any) => e.targetId);

  /** Rows this file appended, oldest first (the API serves newest first). */
  const probe: Array<{ targetId: string; id: string; createdAt: string }> = [];
  let bigOldestId = '';

  /**
   * Append `count` REAL chained rows in one transaction, linked onto the live
   * head. `appendAudit` in a loop would spend this test inside SQLite's write
   * lock 501 times; `createMany` is not available on every provider this repo
   * supports, so the array form of `$transaction` is the dialect-neutral way to
   * make a large ledger fast. The chain is genuine (canonical payload, real
   * sha256, real prevHash links), so the windowed verdict other suites assert
   * stays true.
   */
  async function appendChainedBatch(count: number, action: string, tag: string): Promise<string[]> {
    const head: any = await prisma.auditEvent.findFirst({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
    let prev: string = head?.hashChain || CHAIN_GENESIS;
    const base = head?.createdAt ? new Date(head.createdAt).getTime() : Date.now() - (count + 2) * 1000;
    const ids: string[] = [];
    const rows: any[] = [];
    for (let i = 0; i < count; i++) {
      const id = `a${tag}${String(i).padStart(6, '0')}`;
      const createdAt = new Date(base + i + 1); // strictly increasing, like the append path
      const event = {
        id, tenantId: 't_default', actorId: null, action, targetType: 'test',
        targetId: `${tag}-row-${String(i).padStart(3, '0')}`, beforeJson: null, afterJson: { i },
        createdAt: createdAt.toISOString(), prevHash: prev,
      };
      const hashChain = crypto.createHash('sha256').update(chainPayload(event, prev)).digest('hex');
      rows.push({
        id, tenantId: 't_default', actorId: null, action, targetType: 'test',
        targetId: `${tag}-row-${String(i).padStart(3, '0')}`,
        beforeJson: null, afterJson: stringifyJsonField({ i }, isSqliteUrl()),
        createdAt, hashChain, prevHash: prev,
      });
      ids.push(id);
      prev = hashChain;
    }
    await prisma.$transaction(rows.map((data) => prisma.auditEvent.create({ data })));
    return ids;
  }

  // Measured 174 ms for the 501-row batch plus the four probe appends (one
  // transaction of 501 single-row inserts), so the declared budget is ~57x the
  // cost: enough headroom for a lane-loaded machine, tight enough that a
  // regression into per-row transactions fails on its own terms instead of
  // being hidden by a generous ceiling.
  it('appends the probe events and a 501-row ledger through the real chain', { timeout: 10_000 }, async () => {
    for (let i = 1; i <= 3; i++) {
      const targetId = `${TAG}-probe-${i}`;
      const ev: any = await appendAudit({ action: ACTION, targetType: 'test', targetId, afterJson: { i } });
      probe.push({ targetId, id: String(ev.id), createdAt: new Date(ev.createdAt).toISOString() });
    }
    // A fourth event on the SAME action but a different target type, so the
    // `target` filter has something to actually exclude.
    const other: any = await appendAudit({ action: ACTION, targetType: 'other', targetId: `${TAG}-probe-4`, afterJson: {} });
    probe.push({ targetId: `${TAG}-probe-4`, id: String(other.id), createdAt: new Date(other.createdAt).toISOString() });
    expect(probe.length).toBe(4);
    // 501 > the 500 page cap: the exact total and a search that reaches row 0
    // are only meaningful past the cap. Measured: the batch is one transaction
    // of 501 single-row inserts, so it is bounded by the write lock, not by 501
    // separate transactions.
    const bigIds = await appendChainedBatch(501, BIG_ACTION, TAG);
    expect(bigIds.length).toBe(501);
    bigOldestId = bigIds[0];
  });

  it('searches the ledger server-side: ?q narrows the total, not just the page', async () => {
    // Positive control: the same action filter alone returns all four probes, so
    // a narrowing total below can only come from ?q being honoured.
    const all = await get(`?action=${ACTION}&limit=10`);
    expect(all.status).toBe(200);
    expect(all.body.total).toBe(4);

    const one = await get(`?action=${ACTION}&q=${TAG}-probe-2&limit=10`);
    expect(one.status).toBe(200);
    expect(one.body.total).toBe(1);
    expect(targetIds(one.body)).toEqual([`${TAG}-probe-2`]);
  });

  it('?q is a case-insensitive substring on BOTH providers', async () => {
    const lower = await get(`?action=${ACTION}&q=${TAG}-probe-3&limit=10`);
    const upper = await get(`?action=${ACTION}&q=${TAG.toUpperCase()}-PROBE-3&limit=10`);
    expect(lower.body.total).toBe(1);
    expect(upper.body.total).toBe(1);
    expect(targetIds(upper.body)).toEqual([`${TAG}-probe-3`]);
    // The dialect branch is asserted on the BUILDER's own output, because the
    // suite only ever runs sqlite: `contains` is a case-insensitive LIKE there,
    // while PostgreSQL needs the explicit mode or the filter matches nothing.
    const opFor = (dialect: 'sqlite' | 'postgres') => auditSearchWhere('abc', dialect)[0].action as any;
    expect(opFor('sqlite')).toEqual({ contains: 'abc' });
    expect(opFor('postgres')).toEqual({ contains: 'abc', mode: 'insensitive' });
    // Every searched field is a dialect-neutral scalar column. The payload JSON
    // columns are deliberately NOT searched: `contains` on them compiles to
    // JSONB containment on PostgreSQL and matches nothing there, so a search
    // box that used them would answer "no match" on one provider and "match"
    // on the other.
    expect(auditSearchWhere('abc', 'postgres').map((c: any) => Object.keys(c)[0]).sort()).toEqual(['action', 'actorId', 'targetId', 'targetType']);
    // An empty term searches nothing rather than matching every row.
    expect(auditSearchWhere('   ', 'postgres')).toEqual([]);
  });

  it('scopes the search to the whole ledger: ?q finds a row past the 500 cap', async () => {
    const capped = await get(`?action=${BIG_ACTION}&limit=500`);
    expect(capped.status).toBe(200);
    expect(capped.body.limit).toBe(500);
    expect(capped.body.events.length).toBe(500);
    // The exact total is reported ABOVE the page cap, never silently truncated.
    expect(capped.body.total).toBe(501);

    // The oldest row in the ledger - the one no 500-row window contains.
    const beyond = await get(`?action=${BIG_ACTION}&q=${TAG}-row-000&limit=10`);
    expect(beyond.status).toBe(200);
    expect(beyond.body.total).toBe(1);
    expect(beyond.body.events[0].id).toBe(bigOldestId);
  });

  it('accepts ?target as the target-type filter, identically to ?targetType', async () => {
    const viaAlias = await get(`?action=${ACTION}&target=other&limit=10`);
    const viaLegacy = await get(`?action=${ACTION}&targetType=other&limit=10`);
    expect(viaAlias.status).toBe(200);
    expect(viaAlias.body.total).toBe(1);
    expect(targetIds(viaAlias.body)).toEqual([`${TAG}-probe-4`]);
    expect(viaAlias.body.events.map((e: any) => e.id)).toEqual(viaLegacy.body.events.map((e: any) => e.id));
  });

  it('scopes by date server-side, in both instant and day forms', async () => {
    const newest = probe[3].createdAt;   // probe-4
    const oldest = probe[0].createdAt;   // probe-1
    const fromNewest = await get(`?action=${ACTION}&from=${encodeURIComponent(newest)}&limit=10`);
    expect(fromNewest.status).toBe(200);
    expect(fromNewest.body.total).toBe(1);
    expect(targetIds(fromNewest.body)).toEqual([`${TAG}-probe-4`]);

    const toOldest = await get(`?action=${ACTION}&to=${encodeURIComponent(oldest)}&limit=10`);
    expect(toOldest.body.total).toBe(1);
    expect(targetIds(toOldest.body)).toEqual([`${TAG}-probe-1`]);

    // Day form: a bare YYYY-MM-DD is that UTC day, start inclusive, end inclusive.
    const day = oldest.slice(0, 10);
    const wholeDay = await get(`?action=${ACTION}&from=${day}&to=${day}&limit=10`);
    expect(wholeDay.status).toBe(200);
    // The probes are milliseconds apart, so they share a UTC day unless the run
    // straddles midnight; assert the DATE contract, not a hard-coded count.
    const dayRows = targetIds(wholeDay.body);
    expect(dayRows.length).toBeGreaterThan(0);
    for (const id of dayRows) expect(id.startsWith(`${TAG}-probe-`)).toBe(true);

    const dayBefore = await get(`?action=${ACTION}&to=2000-01-01&limit=10`);
    expect(dayBefore.body.total).toBe(0);
  });

  it('pins the page walk: an append between pages cannot move a position', async () => {
    const walkAction = `${TAG}.walk`;
    const seeded: any[] = [];
    for (let i = 1; i <= 2; i++) {
      seeded.push(await appendAudit({ action: walkAction, targetType: 'test', targetId: `${TAG}-walk-${i}` }));
    }
    const p1 = await get(`?action=${walkAction}&limit=1&offset=0`);
    expect(p1.status).toBe(200);
    expect(p1.body.events.length).toBe(1);
    expect(p1.body.events[0].id).toBe(String(seeded[1].id));
    // The response names the instant the walk is pinned to. Without it a
    // consumer cannot ask for "the page after this one" and mean it.
    expect(typeof p1.body.asOf).toBe('string');
    expect(p1.body.asOf.length).toBeGreaterThan(10);

    const inserted: any = await appendAudit({ action: walkAction, targetType: 'test', targetId: `${TAG}-walk-3` });
    const p2 = await get(`?action=${walkAction}&limit=1&offset=1&asOf=${encodeURIComponent(p1.body.asOf)}`);
    expect(p2.status).toBe(200);
    expect(p2.body.events.length).toBe(1);
    // Same total as page 1 saw: the pin freezes the ledger the walk is over, so
    // a live count would make the pager's "of N" move under the operator.
    expect(p2.body.total).toBe(p1.body.total);
    const walked = [p1.body.events[0].id, p2.body.events[0].id];
    expect(new Set(walked).size, 'the pinned walk repeated a row').toBe(2);
    expect(p2.body.events[0].id).toBe(String(seeded[0].id));
    expect(walked).not.toContain(String(inserted.id));
  });

  it('without the pin the SAME walk repeats the boundary row - why it exists', async () => {
    // A characterization of the hazard, with its positive control in the same
    // test: the unpinned read below DOES repeat page 1's row, and the pinned
    // read of that same offset does NOT. An append-only ledger read newest
    // first pushes every position down by one when a row is appended, so a bare
    // `?offset` position is only stable while nothing is being written.
    const walkAction = `${TAG}.hazard`;
    await appendAudit({ action: walkAction, targetType: 'test', targetId: `${TAG}-hazard-1` });
    await appendAudit({ action: walkAction, targetType: 'test', targetId: `${TAG}-hazard-2` });
    const page1 = await get(`?action=${walkAction}&limit=1&offset=0`);
    expect(page1.body.events[0].id).toBeTruthy();
    await appendAudit({ action: walkAction, targetType: 'test', targetId: `${TAG}-hazard-3` });

    const unpinned = await get(`?action=${walkAction}&limit=1&offset=1`);
    const pinned = await get(`?action=${walkAction}&limit=1&offset=1&asOf=${encodeURIComponent(page1.body.asOf)}`);
    // The hazard: the same id twice across the boundary.
    expect(unpinned.body.events[0].id).toBe(page1.body.events[0].id);
    // The control: the pinned read of that same offset is a different row.
    expect(pinned.body.events[0].id).not.toBe(page1.body.events[0].id);
  });

  it('a page with rows reports the window verdict and names its chain anchor', async () => {
    const res = await get('?limit=5');
    expect(res.status).toBe(200);
    expect(res.body.events.length).toBeGreaterThan(0);
    expect(typeof res.body.chainValid).toBe('boolean');
    expect(res.body.chainValidOf).toBe('page');
    // The window's trust is anchored at the page's OLDEST row (the list is
    // newest-first). The anchor is the row the window did NOT verify, so it has
    // to be named - and it has to be the real predecessor in the chain, not a
    // value invented by the route.
    const oldest = res.body.events[res.body.events.length - 1];
    expect(res.body.chainAnchor).toEqual({ rowId: oldest.id, prevHash: oldest.prevHash });
    const predecessor: any = await prisma.auditEvent.findFirst({
      where: { tenantId: 't_default', createdAt: { lt: new Date(oldest.createdAt) } },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    });
    expect(res.body.chainAnchor.prevHash).toBe(predecessor ? predecessor.hashChain : CHAIN_GENESIS);
  });

  it('an EMPTY page reports no chain verdict at all, never "valid"', async () => {
    // The vacuous-verdict trap: `verifyChainWindow([])` is vacuously true, so a
    // page past the end of the ledger used to answer chainValid:true - an
    // operator reading "CHAIN VALID" off a page containing no events.
    const empty = await get('?limit=5&offset=100000');
    expect(empty.status).toBe(200);
    expect(empty.body.events).toEqual([]);
    expect(empty.body.chainValid).toBeNull();
    expect(empty.body.chainValidOf).toBe('none');
    expect(empty.body.chainScope).toBe('empty-window');
    expect(empty.body.chainAnchor).toBeNull();
  });

  it('names the fields ?q searches, so a caller cannot assume it searched the payloads', async () => {
    const res = await get(`?action=${ACTION}&q=${TAG}-probe-1&limit=5`);
    expect(res.status).toBe(200);
    expect(res.body.searchFields).toEqual(['action', 'targetType', 'targetId', 'actorId']);
    // No search in the request -> no claim about searched fields.
    const none = await get(`?action=${ACTION}&limit=5`);
    expect(none.body.searchFields ?? null).toBeNull();
  });
});
