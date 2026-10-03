import { describe, it, expect, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

describe('GET /api/v1/lifecycle/releases', () => {
  afterEach(async () => {
    // Sweep only this suite's product=testos rows — never touch seeded rows.
    if (!(await isDbAvailable())) return;
    try {
      await prisma.lifecycleRelease.deleteMany({ where: { product: 'testos' } });
    } catch {}
  });

  it('lists seeded ubuntu releases', async () => {
    const res = await request(app).get('/api/v1/lifecycle/releases?product=ubuntu').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    expect(res.body.releases.some((r: any) => r.cycle === '22.04')).toBe(true);
  });

  it('requires Analyst+ role', async () => {
    const res = await request(app).get('/api/v1/lifecycle/releases').set('Authorization', bearer('Viewer'));
    expect(res.status).toBe(403);
  });

  // BE-036. The guard here was the SPLIT spelling - `const dbOk =
  // await isDbAvailable();` on one line and `if (!dbOk) return;` on the next -
  // so the ratchet's single-line pattern never counted it, which is exactly why
  // the number in tests/silent-skip.test.ts is a floor and not the debt. It was
  // the worse half anyway: this is the only case in the file that WRITES a
  // fixture, so a false probe left `product=testos` absent and the two length
  // and filter assertions below silently never ran. `requireDb()` throws
  // instead, and the early return is DELETED rather than left as a dead skip.
  it('filters by product and returns all releases unfiltered', async () => {
    await requireDb('lifecycle/releases (product filter fixture)');
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: 'testos', cycle: '1.0' } },
      update: {},
      create: { product: 'testos', cycle: '1.0', eolDate: new Date('2030-01-01'), source: 'test' },
    });
    const filtered = await request(app).get('/api/v1/lifecycle/releases?product=testos').set('Authorization', bearer('Analyst'));
    expect(filtered.status).toBe(200);
    expect(filtered.body.releases.length).toBe(1);
    expect(filtered.body.releases[0].cycle).toBe('1.0');
    const all = await request(app).get('/api/v1/lifecycle/releases').set('Authorization', bearer('Analyst'));
    expect(all.status).toBe(200);
    expect(all.body.releases.some((r: any) => r.product === 'testos')).toBe(true);
    expect(all.body.releases.some((r: any) => r.product === 'ubuntu' && r.cycle === '22.04')).toBe(true);
  });
});
