import { describe, it, expect, vi, afterAll, beforeEach } from 'vitest';

// Round-6 msrc-refresh worker: maps '*' windows patches to MSRC fix KBs and
// persists them as Patch rows (source 'msrc' / negative 'msrc-none'). SUG is
// mocked - the test locks the PERSISTENCE contract, not Microsoft's API.
vi.mock('../modules/intel/kb-lookup.js', () => ({ lookupKbsCached: vi.fn() }));

import { prisma, isDbAvailable } from '../lib/prisma.js';
import { lookupKbsCached } from '../modules/intel/kb-lookup.js';
import { refreshMsrcKbMap } from './msrc-refresh.js';

const kbLookup = vi.mocked(lookupKbsCached);

const madeVulns: string[] = [];

async function freshVuln(tag: string) {
  // Worker only queries MSRC for strict CVE-YYYY-NNNNNN ids (its format guard
  // mirrors the SUG contract) - so the fixture must use digits.
  const digits = String(Date.now()).slice(-5) + tag;
  const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-${digits}`, cvss: 7.8 } as any });
  madeVulns.push(v.id);
  await prisma.patch.create({ data: { vulnerabilityId: v.id, os: 'windows', pkg: 'windows_7', fixedVersion: '*', source: 'nvd' } as any });
  return v;
}

describe('refreshMsrcKbMap', () => {
  beforeEach(() => kbLookup.mockReset());

  it('persists one msrc KB row per (family,kb) and negative-caches no-data CVEs', async () => {
    if (!(await isDbAvailable())) return;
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
    const rows = await prisma.patch.findMany({ where: { vulnerabilityId: withData.id, source: 'msrc' } });
    expect(rows.length).toBe(1);
    expect(rows[0].pkg).toBe('windows_7');
    expect(rows[0].fixedVersion).toBe('KB4500327');
    const neg = await prisma.patch.findFirst({ where: { vulnerabilityId: noData.id, source: 'msrc-none' } });
    expect(neg).toBeTruthy();
    // Second run: everything cached -> neither CVE re-fetched.
    kbLookup.mockReset();
    await refreshMsrcKbMap({ limit: 100, only: [withData.id, noData.id] });
    expect(kbLookup).not.toHaveBeenCalled();
  }, 60000);
});

afterAll(async () => {
  await prisma.patch.deleteMany({ where: { vulnerabilityId: { in: madeVulns } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: { in: madeVulns } } }).catch(() => {});
});
