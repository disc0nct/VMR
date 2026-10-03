import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

// Regression: GET /api/v1/scans ignored limit/offset (unbounded findMany).
// Now mirrors the remediations route: ?limit clamped 1–1000 (default 500),
// ?offset >= 0 (default 0), `total` = pre-page filtered count, and the
// envelope stays backward-compatible ({ scans, source } + total/limit/offset).
describe('scans list pagination', () => {
  const devId = 'dev_scan_page_' + uid();

  async function cleanup() {
    if (!(await isDbAvailable())) return;
    await prisma.scan.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.device.delete({ where: { id: devId } }).catch(() => {});
  }

  // This is the FIXTURE BUILDER, and it is called only from test bodies, so the
  // right guard here is one that throws: a database that is missing or
  // unreachable must fail the test that needs it, not hand back a `false` the
  // caller turns into a silent pass. It therefore returns void - there is no
  // longer a value a caller could skip on, and the early returns that consumed
  // one are gone from both test bodies below rather than left as dead skips.
  //
  // `cleanup()` above keeps its soft guard on purpose: it is a teardown, it runs
  // from `finally` blocks AND from `afterAll`, and a teardown that throws is worse
  // than a teardown that does nothing.
  async function setup() {
    await requireDb('scan-pagination/setup');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    await prisma.device.create({
      data: { id: devId, tenantId: tenant.id, hostname: 'scan-page-e2e', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    }).catch(() => null);
    // 5 scans via the public trigger path (sequential = distinct startedAt).
    for (let i = 0; i < 5; i++) {
      const r = await request(app).post('/api/v1/scans/trigger').set('Authorization', op()).send({ deviceId: devId });
      expect(r.status).toBe(201);
    }
  }

  it('pages with disjoint windows and a stable total', async () => {
    await setup();
    try {
      const q = (qs: string) => request(app).get(`/api/v1/scans?deviceId=${devId}${qs}`).set('Authorization', op());
      const w0 = await q('&limit=2&offset=0');
      expect(w0.status).toBe(200);
      expect(w0.body.scans.length).toBe(2);
      expect(w0.body.total).toBe(5);
      expect(w0.body.limit).toBe(2);
      expect(w0.body.offset).toBe(0);
      expect(Array.isArray(w0.body.scans)).toBe(true);
      expect(typeof w0.body.source).toBe('string');

      const w1 = await q('&limit=2&offset=2');
      expect(w1.body.scans.length).toBe(2);
      expect(w1.body.total).toBe(5);
      const w2 = await q('&limit=2&offset=4');
      expect(w2.body.scans.length).toBe(1);
      expect(w2.body.total).toBe(5);

      const ids = (b: any) => (b.body.scans as any[]).map((s: any) => s.id);
      const all = [...ids(w0), ...ids(w1), ...ids(w2)];
      expect(new Set(all).size).toBe(5); // disjoint windows, full coverage
    } finally {
      await cleanup();
    }
  });

  it('clamps limit/offset and defaults sanely', async () => {
    await setup();
    try {
      const q = (qs: string) => request(app).get(`/api/v1/scans?deviceId=${devId}${qs}`).set('Authorization', op());
      const def = await q('');
      expect(def.status).toBe(200);
      expect(def.body.limit).toBe(500);
      expect(def.body.offset).toBe(0);
      expect(def.body.total).toBe(5);
      expect(def.body.scans.length).toBe(5);

      const zero = await q('&limit=0');
      expect(zero.body.limit).toBe(1);
      expect(zero.body.scans.length).toBe(1);
      const huge = await q('&limit=5000');
      expect(huge.body.limit).toBe(1000);
      expect(huge.body.total).toBe(5);
      const neg = await q('&offset=-5&limit=2');
      expect(neg.body.offset).toBe(0);
      expect(neg.body.scans.length).toBe(2);

      const beyond = await q('&limit=2&offset=99');
      expect(beyond.body.scans).toEqual([]);
      expect(beyond.body.total).toBe(5);
    } finally {
      await cleanup();
    }
  });

  afterAll(async () => {
    await cleanup().catch(() => {});
  });
});
