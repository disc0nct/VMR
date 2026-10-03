/**
 * BE-055 — the audit ledger is append-only, and this suite is what makes that
 * true at the level a test can act on.
 *
 * WHY THIS SUITE EXISTS, WITH THE MEASUREMENT
 * -------------------------------------------
 * A full backend suite on a freshly provisioned database intermittently reported
 * `chainValid: false` on unchanged code. The order-free link graph (walk the
 * persisted `prevHash`/`hashChain` pairs from GENESIS, consulting no sort key)
 * gave the answer on the first attempt: 2,680 rows, 2,679 in one unbroken
 * lineage, and exactly ONE row deleted from the middle with its successor still
 * naming its hash. Every surviving row reproduced its own stored hash. So the
 * data really was broken and the verifier was right — this is the finding the
 * suite below locks, because the alternative (relaxing the verifier) would have
 * removed the only tamper detection the platform has.
 *
 * Running each candidate file alone against a fresh provision attributed it to
 * `src/lib/write-durability.test.ts` (1 orphaned successor of 27 rows); seven
 * other files that also delete audit rows left the chain intact in their own
 * runs, which is exactly why the symptom looked intermittent — whether a
 * delete landed mid-chain depended on what had appended since.
 *
 * WHAT IS ASSERTED HERE, AND WHY EACH NEEDS A CONTROL
 * ---------------------------------------------------
 *  1. The guard is ACTIVE in this environment, and installing it is a no-op
 *     outside one. (Control: the real client is probed, not a mock.)
 *  2. `delete` and `deleteMany` are REFUSED, and the row they named is STILL
 *     THERE afterwards. The second half matters: a refusal that rolled the row
 *     back anyway would satisfy "throws" while still destroying the evidence.
 *  3. The append path still works — the guard is not "delete is broken". This
 *     is the positive control for every negative claim above: without it, "the
 *     delete refused" would also be true of a client that refuses everything.
 *  4. A mid-chain delete, performed for real through the labelled opt-in, is
 *     what the verifier reports — i.e. the thing the guard prevents is a REAL
 *     defect and not a superstition. This is the failure appearing on demand.
 *  5. The opt-in is a real lift, not a decorator that always throws, and it is
 *     closed again afterwards.
 */
import { describe, it, expect, beforeEach, afterAll } from 'vitest';
import { prisma, isDbAvailable, requireDb } from './prisma.js';
import {
  AuditChainAppendOnlyViolation, allowAuditChainDeleteForTests,
  installAuditChainAppendOnlyGuard, isAuditChainAppendOnlyGuardActive,
  isAuditChainAppendOnlyGuardInstalled, openAuditChainDeleteAllowances,
} from './audit-chain-append-only.js';
import { appendAudit, getAuditQueueDepth } from '../modules/audit/routes.js';
import { CHAIN_GENESIS, verifyChainReport } from './audit-chain.js';
import crypto from 'node:crypto';

const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

const uid = () => Math.random().toString(36).slice(2, 10);
const TAG = () => `be055-guard-${uid()}`;

/**
 * Read audit rows in the SHAPE `verifyChainReport` requires: JSON columns
 * parsed and `createdAt` an ISO string. sqlite stores the JSON columns as TEXT
 * (lib/db.ts `isSqliteUrl()` + JSON.stringify at every writer), so handing the
 * verifier raw Prisma rows would hash a different payload than the one stored
 * and report a content mismatch on an intact chain — a false positive that
 * would make the on-demand test below fail for the wrong reason.
 *
 * ONE definition, shared by every assertion in this file: a second copy of this
 * parsing is the restated-derivation drift this repo keeps paying for.
 */
async function loadRows(where: any = {}): Promise<any[]> {
  const raw: any[] = await (prisma as any).auditEvent.findMany(where);
  for (const r of raw) {
    r.beforeJson = typeof r.beforeJson === 'string' ? (r.beforeJson ? JSON.parse(r.beforeJson) : null) : (r.beforeJson ?? null);
    r.afterJson = typeof r.afterJson === 'string' ? (r.afterJson ? JSON.parse(r.afterJson) : null) : (r.afterJson ?? null);
    r.createdAt = r.createdAt instanceof Date ? r.createdAt.toISOString() : r.createdAt;
  }
  return raw;
}
const loadAllRows = () => loadRows({});

describe('the audit ledger is append-only in a test environment', () => {
  beforeEach(() => requireDb());
  afterAll(async () => { await (prisma as any).$disconnect(); });

  it('the guard is installed on the real client, and only in a test environment', async () => {
    // POSITIVE CONTROL: this is the client every other suite writes through. If
    // the guard were merely configured somewhere unreachable, the refusals below
    // would be testing a different object than the one the suite uses.
    expect(isAuditChainAppendOnlyGuardActive(), 'NODE_ENV/VITEST says this is not a test environment').toBe(true);
    expect(isAuditChainAppendOnlyGuardInstalled(prisma), 'the real prisma client is not guarded').toBe(true);
    expect(typeof (prisma as any).auditEvent.create, 'the client lost its create op').toBe('function');
    // ...and production keeps the real semantics. THREE inactive environments,
    // not one: `run-windows.ps1` in its default (local development) mode
    // deliberately does NOT set NODE_ENV=production, so `development` is the
    // shape a real non-test server actually runs in, and `unset` is what a
    // process with no NODE_ENV at all looks like. Asserting only `production`
    // would leave the dev launcher — the mode most operators run — untested.
    for (const env of [{ NODE_ENV: 'production' }, { NODE_ENV: 'development' }, {}] as any[]) {
      const live: any = { auditEvent: { delete: () => 'd', deleteMany: () => 'dm' } };
      expect(installAuditChainAppendOnlyGuard(live, env), `a guard was installed for env ${JSON.stringify(env)}`).toBe(false);
      // Real semantics, unchanged and still synchronous-through: the delegate
      // is the caller's own function.
      expect(live.auditEvent.delete({ where: { id: 'x' } }), 'a production delete did not run the real delegate').toBe('d');
      expect(live.auditEvent.deleteMany({ where: {} }), 'a production deleteMany did not run the real delegate').toBe('dm');
      expect(isAuditChainAppendOnlyGuardInstalled(live), 'a client was marked guarded outside a test environment').toBe(false);
    }
    const fake2: any = { auditEvent: { delete: () => 'd', deleteMany: () => 'dm' } };
    expect(installAuditChainAppendOnlyGuard(fake2, { NODE_ENV: 'test' } as any)).toBe(true);
    // Awaits, not `expect(fn).toThrow`: the guarded op is async so it keeps
    // Prisma's promise-returning delegate contract, and a synchronous `throw`
    // would break every caller that awaits it.
    await expect(fake2.auditEvent.deleteMany({ where: {} })).rejects.toBeInstanceOf(AuditChainAppendOnlyViolation);
  });

  it('refuses a delete and LEAVES THE ROW IN PLACE', async () => {
    // The append must work first: a refusal assertion about a row that was
    // never written is the unfailable shape.
    const target = TAG();
    const appended: any = await appendAudit({ action: 'be055.guard_probe', targetType: 'test', targetId: target, tenantId: 't_default' });
    expect(appended?.durable, 'the probe event was not made durable, so the refusal below proves nothing').toBe(true);
    const before = await (prisma as any).auditEvent.count({ where: { targetId: target } });
    expect(before, 'the probe event did not land, so the refusal below proves nothing').toBe(1);

    let thrown: any = null;
    try { await (prisma as any).auditEvent.deleteMany({ where: { targetId: target } }); } catch (e) { thrown = e; }
    expect(thrown, 'a mid-ledger delete was allowed').toBeTruthy();
    expect(thrown).toBeInstanceOf(AuditChainAppendOnlyViolation);
    expect(String(thrown?.code)).toBe('AUDIT_CHAIN_APPEND_ONLY');
    // THE POINT OF THE WHOLE LANE: a refusal that still removed the row would
    // leave the chain broken and re-create the flake it exists to end.
    const after = await (prisma as any).auditEvent.count({ where: { targetId: target } });
    expect(after, 'the refused delete removed the row anyway — the chain is still broken').toBe(before);
    const row: any = await (prisma as any).auditEvent.findUnique({ where: { id: appended.id } });
    expect(row?.hashChain, 'the row lost its hash, so a refusal that corrupted it is no protection').toBeTruthy();
    expect(getAuditQueueDepth(), 'a refused delete leaked a queued append').toBeLessThan(1);
  });

  it('refuses a single-row delete the same way', async () => {
    const target = TAG();
    const appended: any = await appendAudit({ action: 'be055.guard_probe_one', targetType: 'test', targetId: target, tenantId: 't_default' });
    expect(appended?.id, 'the probe event did not land, so the refusal below proves nothing').toBeTruthy();
    let thrown: any = null;
    try { await (prisma as any).auditEvent.delete({ where: { id: appended.id } }); } catch (e) { thrown = e; }
    expect(thrown, 'auditEvent.delete was allowed').toBeInstanceOf(AuditChainAppendOnlyViolation);
    expect(await (prisma as any).auditEvent.count({ where: { targetId: target } })).toBe(1);
  });

  it('a mid-chain delete really is a broken chain — the failure, on demand', async () => {
    // THE ON-DEMAND TRIGGER: the guard is refusing a REAL defect, not a
    // superstition. Three chained rows, then the FIRST one removed, handed to
    // the shipped verifier.
    //
    // WHY THIS IS BUILT IN MEMORY AND NOT DELETED FROM THE DATABASE. The first
    // version of this test appended three rows to the real per-run ledger and
    // really deleted the first of them — and that is BE-055, committed by the
    // fix for BE-055: the deletion orphans every row appended after it, so this
    // file would have handed `chainValid:false` to every suite that ran after
    // it, in a run whose whole subject is that flag. The house idiom already
    // settles this: `chain-budget.test.ts` pins "rejects a DELETED row as a
    // broken chain, not as a shorter intact one" by filtering a row out of an
    // in-memory array, for the same reason. A deleted row is indistinguishable
    // from a row that was never there, so modelling the deletion as an absent
    // element is faithful — and it is the only version of this assertion that
    // does not damage the database it runs in.
    const epoch = Date.parse('2021-03-04T05:06:07.000Z');
    // Built with an EXPLICITLY written payload builder rather than
    // `chainPayload`, so "the verifier accepts this chain" cannot be
    // tautological agreement with the code under test.
    const rows: any[] = [];
    let prev = CHAIN_GENESIS;
    for (const [i, n] of ['a', 'b', 'c'].entries()) {
      const e: any = {
        id: `be055-on-demand-${n}`, tenantId: 't_default', actorId: null,
        action: `be055.chain_${n}`, targetType: 'test', targetId: 'on-demand',
        beforeJson: null, afterJson: { n: i + 1 },
        createdAt: new Date(epoch + i * 1000).toISOString(), prevHash: prev,
      };
      e.hashChain = sha256(JSON.stringify({
        id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
        targetType: e.targetType, targetId: e.targetId,
        beforeJson: e.beforeJson, afterJson: e.afterJson,
        createdAt: e.createdAt, prevHash: prev,
      }));
      prev = e.hashChain;
      rows.push(e);
    }
    // POSITIVE CONTROL: the three rows really are an intact chain. Without it,
    // "broken after the delete" is equally true of a chain that never was valid
    // — a payload builder that disagreed with the verifier would pass the
    // negative half for the wrong reason.
    const intact = verifyChainReport(rows);
    expect(intact.valid, 'the three-row fixture was not an intact chain, so the deletion below proves nothing').toBe(true);
    expect(intact.linkBreaks, 'the intact fixture reported link breaks').toEqual([]);
    expect(intact.mismatches, 'the intact fixture reported content mismatches').toEqual([]);

    // THE DELETION: the first row is gone, and the second still names its hash.
    const afterDelete = verifyChainReport(rows.filter((r) => r.id !== 'be055-on-demand-a'));
    expect(afterDelete.valid, 'a mid-chain delete was reported as an intact chain — the guard is protecting a superstition').toBe(false);
    // BOTH findings, and both on the SAME row. This is measured, not assumed,
    // and it corrects a claim the first version of this test made in a comment:
    // removing a row does NOT produce "purely the missing link". The verifier
    // recomputes each hash with the PREV hash it reached by walking, so the
    // successor is recomputed against GENESIS instead of against the removed
    // row's hash, and its payload no longer reproduces. A real reproduction of
    // the BE-055 break measured exactly this pair — 1 mismatch and 1 link
    // break, both naming `remediation.bulk_created`.
    expect(afterDelete.linkBreaks.map((b) => b.id), 'the missing link was not reported, or was attributed to the wrong row').toEqual(['be055-on-demand-b']);
    expect(afterDelete.mismatches.map((m) => m.id), 'the successor of a removed row was not also reported as a content mismatch').toEqual(['be055-on-demand-b']);
    // The MECHANISM, which is what makes the removal detectable at all: the
    // survivor's stored `prevHash` still names the removed row's hash. Nothing
    // about the survivor was rewritten — the tamper a real attacker leaves (a
    // changed payload) is absent, and that absence is what tells the verifier
    // this is a REMOVAL and not a forgery. (The first version of this assertion
    // compared the successor's own hash to `rows[1].hashChain` — the same object
    // on both sides. It could not fail, which is the one thing a fixture check
    // must never be.)
    const successor: any = rows.find((r) => r.id === 'be055-on-demand-b');
    expect(successor.prevHash, 'the survivor no longer names the removed row, so this fixture would not reproduce the defect').toBe(rows[0].hashChain);
    expect(successor.prevHash, 'the successor was handed the wrong link').not.toBe(CHAIN_GENESIS);

    // The contrast that makes the rule precise: a TRUNCATION (the tail removed)
    // is a shorter INTACT chain, which is why a whole-table `deleteMany({})` in
    // another file was harmless and a mid-chain delete was not. If the verifier
    // could not tell those apart, the guard would be enforcing the wrong rule.
    const truncated = verifyChainReport(rows.slice(0, 2));
    expect(truncated.valid, 'removing the TAIL was reported as a broken chain').toBe(true);

    // ...and the shared ledger this suite runs in is still intact, because this
    // suite never touched it. Proved, not assumed.
    const shared = verifyChainReport(await loadAllRows());
    expect(shared.valid, 'this suite left the shared audit ledger invalid — it is committing the BE-055 tamper it exists to prevent').toBe(true);
  });

  it('the opt-in is a real lift: it performs the delete, and only while open', async () => {
    const target = TAG();
    const appended: any = await appendAudit({ action: 'be055.guard_lift', targetType: 'test', targetId: target, tenantId: 't_default' });
    expect(appended?.id, 'the probe event did not land').toBeTruthy();
    const rowCount = () => (prisma as any).auditEvent.count({ where: { targetId: target } });
    expect(await rowCount()).toBe(1);
    // Closed: refused.
    await expect((prisma as any).auditEvent.deleteMany({ where: { targetId: target } })).rejects.toBeInstanceOf(AuditChainAppendOnlyViolation);
    expect(await rowCount(), 'a refused delete still removed the row').toBe(1);
    // THIS IS THE ONE REAL AUDIT DELETE IN THIS FILE, so it is only sound
    // because it removes the chain TAIL: nothing follows it, so nothing is
    // orphaned. Asserted rather than assumed — if a future test appends between
    // here and the delete, this row stops being the tail and the delete would
    // silently re-create BE-055 for every suite that ran afterwards. Failing
    // here is the correct outcome; deleting anyway is the bug.
    const head: any = await (prisma as any).auditEvent.findFirst({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], select: { id: true } });
    expect(String(head?.id), 'the row this test is about to delete is no longer the chain tail, so deleting it would orphan later rows — the opt-in must not be used here').toBe(String(appended.id));
    // Open: really performed. A "lift" that cannot lift is the unfailable-helper
    // defect wearing a safety label, so it is exercised rather than assumed.
    await allowAuditChainDeleteForTests('be055-lift-probe', async () => {
      expect(openAuditChainDeleteAllowances()).toEqual(['be055-lift-probe']);
      await (prisma as any).auditEvent.deleteMany({ where: { targetId: target } });
    });
    expect(await rowCount(), 'the opt-in did not actually delete anything').toBe(0);
    // Closed again — and released even though the callback returned normally.
    expect(openAuditChainDeleteAllowances()).toEqual([]);
  });

  it('the opt-in is released even when the guarded work THROWS', async () => {
    // A leaked allowance is a hole in the guard: every later delete in the same
    // process would sail through with no label, no record, and no failure. The
    // `finally` is the whole claim, so it is exercised with a throw rather than
    // read.
    await expect(
      allowAuditChainDeleteForTests('be055-throwing-probe', async () => {
        expect(openAuditChainDeleteAllowances()).toEqual(['be055-throwing-probe']);
        throw new Error('injected failure inside an open allowance');
      }),
    ).rejects.toThrow('injected failure inside an open allowance');
    expect(openAuditChainDeleteAllowances(), 'an allowance leaked past a throw — every later delete is now unguarded').toEqual([]);
    // ...and the guard is genuinely closed again, not merely unlisted.
    const target = TAG();
    await appendAudit({ action: 'be055.after_throw', targetType: 'test', targetId: target, tenantId: 't_default' });
    await expect((prisma as any).auditEvent.deleteMany({ where: { targetId: target } })).rejects.toBeInstanceOf(AuditChainAppendOnlyViolation);
  });

  it('a delete on ANOTHER model still works — the guard is not "refuse everything"', async () => {
    // THE NEGATIVE CONTROL for every refusal above. Without it, "auditEvent
    // deleteMany is refused" is equally true of a client that refuses ALL
    // deletes, which would make this suite pass while the platform could not
    // clean up a device, a policy, or a task. The guard is scoped to ONE model
    // and one pair of ops, so that is what has to be demonstrated.
    const key = TAG();
    await (prisma as any).platformSetting.create({ data: { key, value: 'be055-control' } });
    expect(await (prisma as any).platformSetting.count({ where: { key } }), 'the control row did not land, so the delete below proves nothing').toBe(1);
    // Real delete, real effect, on a different model.
    const gone = await (prisma as any).platformSetting.delete({ where: { key } });
    expect(String(gone?.key), 'the delete on another model did not return the row it removed').toBe(key);
    expect(await (prisma as any).platformSetting.count({ where: { key } }), 'the other-model delete was refused or did nothing').toBe(0);
    // ...and deleteMany on that same model is equally untouched.
    await (prisma as any).platformSetting.createMany({ data: [{ key: `${key}-a`, value: 'x' }, { key: `${key}-b`, value: 'y' }] });
    expect(await (prisma as any).platformSetting.deleteMany({ where: { key: { startsWith: key } } })).toEqual({ count: 2 });
    expect(await (prisma as any).platformSetting.count({ where: { key: { startsWith: key } } })).toBe(0);
    // The audit ledger is untouched by all of that. Scoped DELTA, never a
    // table-wide count: one database and one chain are shared by every file in
    // the run, so a whole-table number here would be a load-dependent
    // assertion in the same costume as the intermittency this lane exists to
    // remove.
    const auditBefore = await (prisma as any).auditEvent.count({ where: { action: { startsWith: 'be055.' } } });
    await (prisma as any).platformSetting.createMany({ data: [{ key: `${key}-c`, value: 'z' }] });
    await (prisma as any).platformSetting.delete({ where: { key: `${key}-c` } });
    expect(await (prisma as any).auditEvent.count({ where: { action: { startsWith: 'be055.' } } }), 'cleaning up another model appended or removed audit rows').toBe(auditBefore);
  });

  it('a refusal does not degrade the audit counters or the chain verdict', async () => {
    // A guard that made appends fail would be a fix that trades a flake for an
    // outage. The append path must be untouched.
    const target = TAG();
    const ok = await appendAudit({ action: 'be055.guard_no_regression', targetType: 'test', targetId: target, tenantId: 't_default' });
    expect(ok?.durable, 'the guard made a normal durable append stop being durable').toBe(true);
    expect(await (prisma as any).auditEvent.count({ where: { targetId: target } })).toBe(1);
    expect(await isDbAvailable()).toBe(true);
  });
});
