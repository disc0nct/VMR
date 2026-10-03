/**
 * BE-032 — the windows-os evaluation is ONE commit, and its audit events are
 * part of that commit.
 *
 * THE DEFECT, and the row's warning was right to insist on the order. The write
 * phase of `evaluateWindowsOs` was nine separate statements on the module-level
 * `prisma` client - a `createMany` of new OS findings, per-row `updateMany` that
 * closes MSRC false-positives, per-row `updateMany` that resolves stale rows -
 * and THREE `appendAudit` calls, each in its own `try {} catch {}`. A failure
 * between any two of them left the host half-evaluated with nothing recording
 * that a pass was in flight, and an audit event that failed simply vanished
 * while the rows it described stood.
 *
 * This is the MSRC '*' false-positive closure: the path AGENTS.md records as
 * having once left 4,074 findings in the wrong state. A resolver that closes
 * findings and then fails to say so is exactly the absence this campaign keeps
 * finding, and it is why the audit had to move onto the transaction BEFORE the
 * transaction existed - three `appendAudit` calls from a second connection
 * would have blocked behind the transaction's own SQLite write lock.
 *
 * WHAT IS ASSERTED, and why each is a behavioural claim about the CALLER:
 *
 *   - The MSRC path STILL CLOSES. This is the regression the whole change
 *     risks, so it is the first thing asserted and it runs the real
 *     `evaluateWindowsOs` against the real KB oracle.
 *   - The close and its `finding.batch_auto_closed_kb` event are ONE commit.
 *     The proof is a failure injected into the AUDIT append itself: the
 *     `appendAuditDurable` call is the last statement before commit, so if the
 *     close were not in the same transaction the findings would survive the
 *     injection as `false_positive` and the test would see a closed finding
 *     with no event. With the fix, the whole evaluation rolls back.
 *   - The run row is the durable record. `windows_os_evaluate:<device>:<build>`
 *     is `succeeded` on a clean pass and `failed` after the injected failure -
 *     so "did the windows-os pass happen" is a fact somebody can look up, not
 *     an inference from a missing audit row.
 *   - A NEGATIVE claim needs its POSITIVE control in the same test: the same
 *     fixture, the same code path, with nothing injected, must produce BOTH the
 *     closed finding AND its event. Without that, "no event after rollback"
 *     would be satisfied by a resolver that never closes anything - which is
 *     what the pre-fix code would also have done if the fixture were wrong.
 *
 * HOW THE AUDIT FAILURE IS INJECTED. `vi.spyOn` on the live `appendAuditDurable`
 * export of `../../modules/audit/routes.js` - the exact function the code calls.
 * NOT `vi.mock`: vitest 4.1.11 reports a throw from a `vi.mock` module function
 * as a TEST ERROR even when production code catches it, so a mock-based
 * injection can never prove a rollback. The spy is on a live module namespace
 * and a dynamic `import()` inside the function reads the patched binding.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { prisma } from './prisma.js';
import { isSqliteUrl } from './db.js';
import { requireDb } from '../../tests/require-db.js';
import * as lifecycleSync from './lifecycle-sync.js';
import * as auditRoutes from '../modules/audit/routes.js';

/**
 * Read through `as any` ON PURPOSE, and the reason is the revert proof.
 *
 * `windowsOsEvalRunId` and the `runId` on the return value are both part of
 * this fix. A named import and a typed property would make the REVERTED tree
 * fail `tsc`, and "the package does not compile" is not evidence that a
 * behaviour changed - it is evidence that a symbol is missing, which any test
 * asserting the new shape would "prove" without running a single assertion.
 * Reading them dynamically keeps the package compiling on both trees, so the
 * revert proof observes a REAL ASSERTION FAILURE instead.
 */
const evaluateWindowsOs: (id: string) => Promise<any> = (lifecycleSync as any).evaluateWindowsOs;
const windowsOsEvalRunId: (d: string, i: any) => string = (lifecycleSync as any).windowsOsEvalRunId;

const uid = () => Math.random().toString(36).slice(2, 10);

let tenantId = '';
let deviceId = '';
let coveredVulnId = '';
let otherVulnId = '';
let otherVulnId2 = '';

const KB = 'KB4500327';
const MISSING_KB = 'KB9999999';

/**
 * A Windows 7 host whose '*' catalog finding IS covered by an installed
 * fixing KB, plus two that are not (one mapped-but-missing, one unmapped).
 * The same shape `msrc-oracle.test.ts` uses, so the oracle itself stays the
 * thing under test rather than a re-derivation of it.
 */
async function seed(): Promise<void> {
  const t: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
  tenantId = t.id;
  const dev: any = await prisma.device.create({
    data: { id: 'dev_be032_' + uid(), tenantId, hostname: 'be032-' + uid(), os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601', arch: 'x64', criticality: 3, group: 'be032' } as any,
  });
  deviceId = dev.id;
  const mk = async (tag: string) => {
    const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-BE032${tag}${uid().toUpperCase()}`, cvss: 8.5 } as any });
    await prisma.patch.create({ data: { vulnerabilityId: v.id, os: 'windows', pkg: 'windows_7', fixedVersion: '*', source: 'nvd' } as any });
    return v;
  };
  const covered = await mk('A');
  const mappedButMissing = await mk('B');
  const unmapped = await mk('C');
  coveredVulnId = covered.id;
  otherVulnId = mappedButMissing.id;
  otherVulnId2 = unmapped.id;
  await prisma.patch.create({ data: { vulnerabilityId: covered.id, os: 'windows', pkg: 'windows_7', fixedVersion: KB, source: 'msrc' } as any });
  await prisma.patch.create({ data: { vulnerabilityId: mappedButMissing.id, os: 'windows', pkg: 'windows_7', fixedVersion: MISSING_KB, source: 'msrc' } as any });
  await prisma.software.create({ data: { deviceId, name: KB, version: '1/1/2020', vendor: 'windows-kb' } as any });
  const isS = isSqliteUrl();
  for (const v of [covered, mappedButMissing, unmapped]) {
    const ev = { os: { product: 'windows', release: '7', fullBuild: '6.1.7601.0', fixedBuild: '*', cpe: 'windows_7', source: 'nvd' }, pkg: 'Windows 7 (7601)' };
    await prisma.finding.create({
      data: { tenantId, deviceId, vulnerabilityId: v.id, status: 'open', riskScore: 80, evidenceJson: (isS ? JSON.stringify(ev) : ev) as any } as any,
    });
  }
}

const statusOf = async (vulnId: string) => String((await prisma.finding.findFirst({ where: { deviceId, vulnerabilityId: vulnId } }))?.status || 'missing');

const eventsFor = (action: string) =>
  prisma.auditEvent.findMany({ where: { action, targetId: deviceId } });

const runRow = () => prisma.operationRun.findMany({ where: { targetId: deviceId, kind: 'windows_os_evaluate' }, orderBy: { startedAt: 'desc' } });

beforeEach(async () => {
  requireDb('be-032');
  await seed();
});

afterEach(async () => {
  vi.restoreAllMocks();
  try { await prisma.auditEvent.deleteMany({ where: { targetId: deviceId } }); } catch { /* best effort */ }
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.patch.deleteMany({ where: { vulnerabilityId: { in: [coveredVulnId, otherVulnId, otherVulnId2] } } }); } catch { /* best effort */ }
  try { await prisma.vulnerability.deleteMany({ where: { id: { in: [coveredVulnId, otherVulnId, otherVulnId2] } } }); } catch { /* best effort */ }
  try { await prisma.operationRun.deleteMany({ where: { targetId: deviceId } }); } catch { /* best effort */ }
  try { await prisma.device.deleteMany({ where: { id: deviceId } }); } catch { /* best effort */ }
});

describe('BE-032: the windows-os write phase is one commit, and its audit is inside it', () => {
  it('POSITIVE CONTROL: the MSRC path still closes the covered finding, writes its event, and records a succeeded run', async () => {
    const r = await evaluateWindowsOs(deviceId);
    expect(r.evaluated).toBe(true);
    // THE REGRESSION THIS CHANGE RISKS: the oracle must still close.
    expect(await statusOf(coveredVulnId), 'the MSRC KB oracle stopped closing').toBe('false_positive');
    expect(await statusOf(otherVulnId)).toBe('open');
    expect(await statusOf(otherVulnId2)).toBe('open');
    // …and it says so, durably.
    const events = await eventsFor('finding.batch_auto_closed_kb');
    expect(events.length, 'a closed MSRC finding wrote no batch_auto_closed_kb event').toBe(1);
    const runs = await runRow();
    expect(runs.length, 'the evaluation left no run row to look up').toBe(1);
    expect(runs[0].state).toBe('succeeded');
    // The run id is derived, not read off the response: `evaluateWindowsOs`
    // returns `{ evaluated, created, resolved }` verbatim to
    // POST /lifecycle/evaluate/:deviceId, which `tests/e2e/t12-windows-os.e2e`
    // pins with an exact `toEqual`. The durable record is the ROW, and this is
    // where a caller looks it up.
    expect(runs[0].id).toBe(windowsOsEvalRunId(deviceId, { product: 'windows', release: '7', fullBuild: '6.1.7601.0' }));
  }, 60000);

  it('a failure to append the MSRC audit event ROLLS BACK the close - a finding is never false_positive with no record of why', async () => {
    // The seam is the LIVE export of the audit module - the exact function the
    // transaction arm calls. Only the `batch_auto_closed_kb` append is refused,
    // so the evaluation gets all the way to its last statement.
    const real = (auditRoutes as any).appendAuditDurable;
    const spy = vi.spyOn(auditRoutes as any, 'appendAuditDurable').mockImplementation(async (client: any, event: any) => {
      if (event?.action === 'finding.batch_auto_closed_kb') throw new Error('be032-sentinel: audit append refused');
      return real(client, event);
    });
    let threw = false;
    try {
      await evaluateWindowsOs(deviceId);
    } catch {
      threw = true;
    } finally {
      spy.mockRestore();
    }

    // THE POINT: the close is not standing on its own.
    expect(await statusOf(coveredVulnId), 'a finding was closed false_positive even though its audit append failed').toBe('open');
    // And the run says the attempt FAILED, so a retry knows to happen.
    const runs = await runRow();
    expect(runs.length).toBe(1);
    expect(runs[0].state, 'a rolled-back evaluation is recorded as succeeded').toBe('failed');
    expect(String(runs[0].errorCode || '')).not.toBe('');
    // A refusal that nobody can observe is not a safety property, so the
    // inventory caller is expected to be able to see it: the throw is what
    // `POST /:id/inventory` catches and logs.
    expect(threw, 'the failure was swallowed and the caller learned nothing').toBe(true);
  }, 60000);

  it('the run id is keyed on the FULL BUILD, so a different UBR is different work rather than a refused duplicate', () => {
    expect(typeof windowsOsEvalRunId, 'windowsOsEvalRunId is not exported - the run row is not addressable').toBe('function');
    const a = windowsOsEvalRunId('dev1', { product: 'windows', release: '10', fullBuild: '10.0.19045.1' });
    const b = windowsOsEvalRunId('dev1', { product: 'windows', release: '10', fullBuild: '10.0.19045.2' });
    const c = windowsOsEvalRunId('dev1', { product: 'windows', release: '10', fullBuild: '10.0.19045.1' });
    // Different build, different run: these are genuinely different patch sets,
    // and `runInTransaction` refuses a concurrent duplicate of ONE id by
    // default - so a shared id would 409 the second host's evaluation.
    expect(a).not.toBe(b);
    // Same build, same id: a retry must CONTINUE the run, not start a second.
    expect(a).toBe(c);
    // And it is namespaced away from the lifecycle pass, which owns different rows.
    expect(a.startsWith('windows_os_evaluate:')).toBe(true);
    expect(a).not.toContain('lifecycle_sync:');
  });
});
