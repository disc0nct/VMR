import { describe, it, expect, vi, afterAll, beforeEach } from 'vitest';

// Round-6 msrc-refresh worker: maps '*' windows patches to MSRC fix KBs and
// persists them as Patch rows (source 'msrc' / negative 'msrc-none'). SUG is
// mocked - the test locks the PERSISTENCE contract, not Microsoft's API.
//
// P2 Task 20 added the claim, the mapping identity and the quarantine, and this
// file now also pins the two properties that are about the WORKER rather than
// about the claim machinery (which src/worker/msrc-claim.test.ts owns):
//
//   - a mapping key that is too NARROW would drop a real mapping, and the case
//     that catches it is two DIFFERENT CVEs fixed by the same KB for the same
//     family, driven end to end through the worker;
//   - a `checked` claim must not WEDGE a CVE. Before this task the "already
//     looked this up" record was the Patch row, so a row deleted out from under
//     it self-healed; a claim that short-circuited on its own `checked` state
//     would have turned a deleted mapping into a CVE that is never looked up
//     again. That is the regression this file exists to prevent.
//
// The `isDbAvailable()` early return this file used to open with was a silent
// skip - it returns false both for a broken environment and for a transient
// locked SQLite file, and "a suite that skipped its own work" is
// indistinguishable from a pass. It is `requireDb()` now, which throws.
//
// TIMEOUTS: every case drives real database I/O and a paced SUG call (260 ms by
// design). Measured with `--reporter=verbose`: 677, 571 and 610 ms. The 60 s
// budget below is ~100x the slowest measurement, so a failure means the
// property broke rather than that the machine was loaded.
vi.mock('../modules/intel/kb-lookup.js', () => ({ lookupKbsCached: vi.fn() }));

import { prisma } from '../lib/prisma.js';
import { lookupKbsCached } from '../modules/intel/kb-lookup.js';
import { refreshMsrcKbMap } from './msrc-refresh.js';
import { requireDb } from '../../tests/require-db.js';

const kbLookup = vi.mocked(lookupKbsCached);

const madeVulns: string[] = [];
const madeCveIds: string[] = [];

let seq = 0;
/** Monotone, collision-free within a run, and inside the SUG id contract. */
function digits(): string {
  seq += 1;
  return String(Date.now()).slice(-5) + String(seq).padStart(2, '0');
}

async function freshVuln(tag: string) {
  // Worker only queries MSRC for strict CVE-YYYY-NNNNNN ids (its format guard
  // mirrors the SUG contract) - so the fixture must use digits.
  const cveId = `CVE-2099-${digits()}`;
  const v: any = await prisma.vulnerability.create({ data: { cveId, cvss: 7.8 } as any });
  madeVulns.push(v.id);
  madeCveIds.push(cveId);
  await prisma.patch.create({ data: { vulnerabilityId: v.id, os: 'windows', pkg: 'windows_7', fixedVersion: '*', source: 'nvd' } as any });
  return v;
}

function answer(cve: string, articles: Array<{ kb: string; product: string }>): any {
  return { cveId: cve, kbs: articles.map((a) => a.kb), source: 'msrc', articles } as any;
}

const WIN7 = 'Windows 7 for x64-based Systems Service Pack 1';
// A genuinely DISTINCT catalog family from windows_7. (Windows Server 2008 R2
// is not: lib/msrc-kb.ts maps it to windows_7 because it shares the 6.1 kernel,
// which is the dedup the first case above pins.)
const SRV2019 = 'Windows Server 2019';
const msrcRows = (vulnerabilityId: string) =>
  prisma.patch.findMany({ where: { vulnerabilityId, source: 'msrc' }, orderBy: { pkg: 'asc' } });

describe('refreshMsrcKbMap', () => {
  beforeEach(() => kbLookup.mockReset());

  it('persists one msrc KB row per (family,kb) and negative-caches no-data CVEs', async () => {
    await requireDb('msrc-refresh: persistence contract');
    const withData = await freshVuln('1');
    const noData = await freshVuln('2');
    kbLookup.mockImplementation(async (cve: string) => {
      if (cve === (withData as any).cveId) {
        return { cveId: cve, kbs: ['4500327'], bestKb: '4500327', source: 'msrc', articles: [
          { kb: '4500327', product: 'Windows 7 for x64-based Systems Service Pack 1' },
          { kb: 'KB4500327', product: 'Windows Server 2008 R2' }, // dedup: same family
          { kb: '999', product: 'Windows 7' }, // malformed: dropped
        ] } as any;
      }
      return { cveId: cve, kbs: [], source: 'none', articles: [] } as any;
    });
    const r1 = await refreshMsrcKbMap({ limit: 100, only: [withData.id, noData.id] });
    expect(r1.checked).toBe(2);
    const rows = await msrcRows(withData.id);
    expect(rows.length).toBe(1);
    expect(rows[0].pkg).toBe('windows_7');
    expect(rows[0].fixedVersion).toBe('KB4500327');
    const neg = await prisma.patch.findFirst({ where: { vulnerabilityId: noData.id, source: 'msrc-none' } });
    expect(neg).toBeTruthy();
    // Second run: everything cached -> neither CVE re-fetched.
    kbLookup.mockReset();
    await refreshMsrcKbMap({ limit: 100, only: [withData.id, noData.id] });
    expect(kbLookup).not.toHaveBeenCalled();
  }, 60_000);

  // The "too narrow" direction, end to end. MSRC routinely answers two
  // different CVEs with the same KB for the same family, and a mapping identity
  // of (source, pkg, fixedVersion) - i.e. one that left the vulnerability out -
  // would refuse the second CVE's row as a "duplicate" and lose a real mapping,
  // silently, because a refused insert is indistinguishable from a duplicate.
  it('maps two different CVEs onto the same KB and family without losing either', async () => {
    await requireDb('msrc-refresh: distinct CVEs, same KB');
    const first = await freshVuln('3');
    const second = await freshVuln('4');
    kbLookup.mockImplementation(async (cve: string) => answer(cve, [{ kb: '4500327', product: WIN7 }]));

    await refreshMsrcKbMap({ limit: 100, only: [first.id, second.id] });

    // Positive control first: both CVEs were really looked up.
    expect(kbLookup.mock.calls.map((c) => c[0])).toEqual(expect.arrayContaining([(first as any).cveId, (second as any).cveId]));
    const a = await msrcRows(first.id);
    const b = await msrcRows(second.id);
    expect(a.map((r) => [r.pkg, r.fixedVersion])).toEqual([['windows_7', 'KB4500327']]);
    expect(b.map((r) => [r.pkg, r.fixedVersion])).toEqual([['windows_7', 'KB4500327']]);
  }, 60_000);

  // The other direction, and the one the worker gets wrong most easily: one
  // CVE legitimately maps to SEVERAL families for the same KB. Keying on
  // (vulnerability, source, fixedVersion) would merge these and keep one.
  it('keeps every family one CVE is fixed for, and re-derives a deleted mapping', async () => {
    await requireDb('msrc-refresh: one CVE, several families');
    const v = await freshVuln('5');
    kbLookup.mockImplementation(async (cve: string) => answer(cve, [
      { kb: '4500327', product: WIN7 },
      { kb: 'KB4500327', product: SRV2019 },
    ]));

    await refreshMsrcKbMap({ limit: 100, only: [v.id] });
    const first = await msrcRows(v.id);
    expect(first.length, 'a second product family for the same CVE was merged away').toBe(2);
    expect(first.map((r) => r.pkg).sort()).toEqual(['windows_7', 'windows_server_2019']);

    // Now delete the mapping rows out from under the finished claim. The
    // candidate walk reads the Patch rows, not the claim's own `checked` state,
    // so a deleted mapping is re-derived. A worker that short-circuited on the
    // claim instead would leave this CVE permanently unmapped and permanently
    // un-looked-up - the silent wedge this assertion exists to prevent.
    await prisma.patch.deleteMany({ where: { vulnerabilityId: v.id, source: 'msrc' } });
    expect(await msrcRows(v.id)).toHaveLength(0);
    expect((await prisma.msrcClaim.findUnique({ where: { cveId: (v as any).cveId } }))?.state).toBe('checked');

    // mockClear, NOT mockReset: reset would drop the implementation and the
    // re-run below would publish an `msrc-none` marker instead of the mappings.
    kbLookup.mockClear();
    const again = await refreshMsrcKbMap({ limit: 100, only: [v.id] });
    expect(again.checked, 'a CVE whose mapping was deleted was never looked up again').toBe(1);
    expect(kbLookup.mock.calls.length, 'the re-derivation did not reach the SUG').toBe(1);
    expect(await msrcRows(v.id)).toHaveLength(2);
  }, 60_000);
});

afterAll(async () => {
  await prisma.msrcClaim.deleteMany({ where: { cveId: { in: madeCveIds } } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { vulnerabilityId: { in: madeVulns } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: { in: madeVulns } } }).catch(() => {});
});
