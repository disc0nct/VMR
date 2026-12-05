import { describe, expect, it } from 'vitest';
import { recomputeDeviceRisks } from './risk-recompute.js';

const NOW = new Date('2026-11-29T12:00:00.000Z');
const device = { id: 'device-1', criticality: 4, lifecycleState: 'supported', internetFacing: true, portsAt: null, portsJson: '[]', servicesJson: '[]' };
const vulnerability = { cveId: 'CVE-2026-1000', cvss: 7.5, kev: false, epss: null, aliases: null };

function fakeClient(rows: any[]) {
  const queries: any[] = [];
  const updates: any[] = [];
  return {
    queries,
    updates,
    finding: {
      async findMany(args: any) {
        queries.push(args);
        const cursor = args.where?.id?.gt;
        return rows
          .filter((row) => !cursor || row.id > cursor)
          .slice(0, args.take);
      },
      async update(args: any) {
        updates.push(args);
        if (args.where.id === 'update-fails') throw new Error('injected update failure');
        return { id: args.where.id, ...args.data };
      },
    },
  };
}

describe('recomputeDeviceRisks', () => {
  it('tightens later deadlines, preserves earlier ones and skips pinned detectors', async () => {
    const client = fakeClient([
      { id: 'a', status: 'open', riskScore: 0, slaDue: new Date('2026-12-01T12:00:00.000Z'), vulnerability },
      { id: 'b', status: 'open', riskScore: 0, slaDue: new Date('2027-01-01T12:00:00.000Z'), vulnerability },
      { id: 'c', status: 'open', riskScore: 95, slaDue: new Date('2026-12-01T12:00:00.000Z'), vulnerability: { ...vulnerability, cveId: 'EOL-TEST', aliases: 'lifecycle-detector' } },
    ]);
    const out = await recomputeDeviceRisks('device-1', { client, device, now: NOW });
    expect(out).toMatchObject({ status: 'ok', scanned: 3, updated: 2, unchanged: 0, skipped: 1, failed: 0, deadlineTightened: 1, deadlinePreserved: 1, capReached: false });
    expect(client.updates.map((u) => u.where.id)).toEqual(['a', 'b']);
    expect(client.updates[0].data.slaDue).toEqual(new Date('2026-12-01T12:00:00.000Z'));
    expect(client.updates[1].data.slaDue).toEqual(new Date('2026-12-29T12:00:00.000Z'));
  });

  it('stops at the measured 5000-row cap using keyset pages, never offsets', async () => {
    const rows = Array.from({ length: 5001 }, (_, i) => ({
      id: `finding-${String(i).padStart(5, '0')}`,
      status: 'open',
      riskScore: 0,
      slaDue: null,
      vulnerability,
    }));
    const client = fakeClient(rows);
    const out = await recomputeDeviceRisks('device-1', { client, device, now: NOW });
    expect(out.scanned).toBe(5000);
    expect(out.updated).toBe(5000);
    expect(out.capReached).toBe(true);
    // Ten 500-row pages, then ONE probe row past the cap to prove truncation.
    expect(client.queries).toHaveLength(11);
    expect(client.queries.slice(0, 10).every((q) => q.take === 500 && q.skip === undefined)).toBe(true);
    expect(client.queries[10].take).toBe(1);
    expect(client.queries[9].where.id.gt).toBe('finding-04499');
    expect(client.updates.some((u) => u.where.id === 'finding-05000')).toBe(false);
  });

  it('does not claim the cap when exactly 5000 eligible rows exist and none follow', async () => {
    const rows = Array.from({ length: 5000 }, (_, i) => ({
      id: `finding-${String(i).padStart(5, '0')}`,
      status: 'open',
      riskScore: 0,
      slaDue: null,
      vulnerability,
    }));
    const client = fakeClient(rows);
    const out = await recomputeDeviceRisks('device-1', { client, device, now: NOW });
    expect(out.scanned).toBe(5000);
    expect(out.capReached).toBe(false);
    expect(client.queries).toHaveLength(11);
    expect(client.queries[10].take).toBe(1);
  });

  it('reports a row update failure without concealing committed updates', async () => {
    const client = fakeClient([
      { id: 'update-fails', status: 'open', riskScore: 0, slaDue: null, vulnerability },
      { id: 'ok', status: 'open', riskScore: 0, slaDue: null, vulnerability },
    ]);
    const out = await recomputeDeviceRisks('device-1', { client, device, now: NOW });
    expect(out).toMatchObject({ status: 'ok', scanned: 2, updated: 1, failed: 1 });
    expect(client.updates.map((u) => u.where.id)).toEqual(['update-fails', 'ok']);
  });
});
