import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const admin = () => bearer('SuperAdmin');

const createdIds: string[] = [];

afterAll(async () => {
  if (!(await isDbAvailable())) return;
  for (const id of createdIds.splice(0)) {
    try { await prisma.policy.delete({ where: { id } }); } catch {}
  }
});

async function createPolicy(name: string) {
  const c = await request(app).post('/api/v1/policies').set('Authorization', admin())
    .send({ type: 'patch_validation_test', name, configJson: { probe: true }, enabled: true });
  expect([200, 201]).toContain(c.status);
  const id = c.body.policy?.id;
  expect(id).toBeTruthy();
  if (await isDbAvailable()) createdIds.push(id);
  return id;
}

describe('policies PATCH — Zod body validation (security fix)', () => {
  it('enabled as string "false" → 400 (must be a boolean, not a truthy string)', async () => {
    const id = await createPolicy('patch-val-string-enabled');
    const r = await request(app).patch(`/api/v1/policies/${id}`).set('Authorization', admin()).send({ enabled: 'false' });
    expect(r.status).toBe(400);
    expect(typeof r.body.error).toBe('string');
  });

  it('enabled as boolean false → 200', async () => {
    const id = await createPolicy('patch-val-bool-enabled');
    const r = await request(app).patch(`/api/v1/policies/${id}`).set('Authorization', admin()).send({ enabled: false });
    expect(r.status).toBe(200);
    expect(r.body.policy.enabled).toBe(false);
  });

  it('configJson as a string → 400 (was a 500 path on sqlite)', async () => {
    const id = await createPolicy('patch-val-string-configjson');
    const r = await request(app).patch(`/api/v1/policies/${id}`).set('Authorization', admin()).send({ configJson: '{"not":"an object"}' });
    expect(r.status).toBe(400);
  });

  it('name as empty string / oversized → 400', async () => {
    const id = await createPolicy('patch-val-name-bounds');
    const empty = await request(app).patch(`/api/v1/policies/${id}`).set('Authorization', admin()).send({ name: '' });
    expect(empty.status).toBe(400);
    const huge = await request(app).patch(`/api/v1/policies/${id}`).set('Authorization', admin()).send({ name: 'x'.repeat(201) });
    expect(huge.status).toBe(400);
  });

  it('unknown keys rejected (strict schema, mass-assignment guard)', async () => {
    const id = await createPolicy('patch-val-strict');
    const r = await request(app).patch(`/api/v1/policies/${id}`).set('Authorization', admin()).send({ enabled: true, tenantId: 't_other' });
    expect(r.status).toBe(400);
  });

  it('valid combined patch → 200 and fields applied', async () => {
    const id = await createPolicy('patch-val-happy');
    const r = await request(app).patch(`/api/v1/policies/${id}`).set('Authorization', admin())
      .send({ name: 'patch-val-happy-renamed', configJson: { probe: false }, enabled: false });
    expect(r.status).toBe(200);
    expect(r.body.policy.name).toBe('patch-val-happy-renamed');
    expect(r.body.policy.enabled).toBe(false);
    expect(r.body.policy.configJson).toEqual({ probe: false });
  });
});
