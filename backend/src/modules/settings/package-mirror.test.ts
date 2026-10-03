import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { AGENT_MIRROR_TEST_ROOT_ENV, packagesDir } from '../../lib/agent-mirror.js';

// Staging goes into a PER-RUN MIRROR through the one seam
// (lib/agent-mirror.ts), never into the operator's agent/dist/packages. The
// staging route and the serving route resolve the same directory, so this file
// stages where the server reads instead of beside a developer's staged apps.
let mirrorRoot = '';
const previousSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
beforeAll(() => {
  mirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-settings-mirror-'));
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = mirrorRoot;
});
afterAll(() => {
  if (previousSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = previousSeam;
  try { fs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
});

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

// Server-retention toggle for the per-app package mirror (v2):
// package_mirror_retain_server ON = staged MSIs kept on server disk;
// OFF = pass-through cache (fetch upstream, stream, delete).
describe('settings package-mirror retention toggle', () => {
  it('GET defaults the toggle to true when unset', async () => {
    await requireDb('package-mirror');
    try { await prisma.platformSetting.delete({ where: { key: 'package_mirror_retain_server' } }); } catch {}
    const res = await request(app).get('/api/v1/settings/').set('Authorization', bearer('SuperAdmin'));
    expect(res.status).toBe(200);
    expect(res.body.settings['package_mirror_retain_server']).toBe('true');
  });

  it('SuperAdmin can flip the toggle both ways (audited, exact key)', async () => {
    await requireDb('package-mirror');
    for (const value of ['false', 'true']) {
      const res = await request(app).put('/api/v1/settings/').set('Authorization', bearer('SuperAdmin')).send({ key: 'package_mirror_retain_server', value });
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ ok: true, key: 'package_mirror_retain_server', value });
    }
    const got = await request(app).get('/api/v1/settings/').set('Authorization', bearer('SuperAdmin'));
    expect(got.body.settings['package_mirror_retain_server']).toBe('true');
    // Leave the default ON for the fleet.
  });

  it('non-boolean values are rejected', async () => {
    const res = await request(app).put('/api/v1/settings/').set('Authorization', bearer('SuperAdmin')).send({ key: 'package_mirror_retain_server', value: 'yes' });
    expect(res.status).toBe(400);
  });

  it('non-SuperAdmin cannot flip the toggle', async () => {
    const res = await request(app).put('/api/v1/settings/').set('Authorization', bearer('Operator')).send({ key: 'package_mirror_retain_server', value: 'false' });
    expect(res.status).toBe(403);
  });
});

describe('settings on-demand package staging (POST /settings/packages/stage)', () => {
  function metaPath() { return path.join(packagesDir(), 'packages-meta.json'); }

  it('non-SuperAdmin cannot stage packages', async () => {
    const res = await request(app).post('/api/v1/settings/packages/stage')
      .set('Authorization', bearer('Operator'))
      .field('app', 'r8stage').field('version', '1.0')
      .attach('installer', Buffer.from('X'), 'r8stage-1.0.msi');
    expect(res.status).toBe(403);
  });

  it('missing file or fields are 400', async () => {
    const admin = bearer('SuperAdmin');
    const noFile = await request(app).post('/api/v1/settings/packages/stage').set('Authorization', admin).field('app', 'r8stage').field('version', '1.0');
    expect(noFile.status).toBe(400);
    const noApp = await request(app).post('/api/v1/settings/packages/stage').set('Authorization', admin).field('version', '1.0').attach('installer', Buffer.from('X'), 'x.msi');
    expect(noApp.status).toBe(400);
    const badApp = await request(app).post('/api/v1/settings/packages/stage').set('Authorization', admin).field('app', '../../evil').field('version', '1.0').attach('installer', Buffer.from('X'), 'x.msi');
    expect(badApp.status).toBe(400);
  });

  it('stages an installer, lists it in the manifest, serves it, then cleans up', async () => {
    await requireDb('package-mirror');
    fs.mkdirSync(packagesDir(), { recursive: true });
    const realMeta = fs.existsSync(metaPath()) ? fs.readFileSync(metaPath(), 'utf8') : null;
    try {
      const up = await request(app).post('/api/v1/settings/packages/stage')
        .set('Authorization', bearer('SuperAdmin'))
        .field('app', 'r8stage').field('version', '1.0')
        .attach('installer', Buffer.from('STAGED-MSI-BYTES'), 'r8stage-1.0.msi');
      expect(up.status).toBe(200);
      expect(up.body.app).toBe('r8stage');
      expect(up.body.sha256).toMatch(/^[0-9a-f]{64}$/);
      // Staged where the one resolver says, i.e. the per-run mirror.
      expect(fs.existsSync(path.join(packagesDir(), 'r8stage-1.0.msi'))).toBe(true);
      const m = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', bearer('Operator'));
      expect(m.body.apps.r8stage.version).toBe('1.0');
      const b = await request(app).get('/api/v1/agent/packages/r8stage');
      expect(b.status).toBe(200);
      expect(Buffer.from(b.body).toString()).toBe('STAGED-MSI-BYTES');
    } finally {
      fs.rmSync(path.join(packagesDir(), 'r8stage-1.0.msi'), { force: true });
      if (realMeta !== null) fs.writeFileSync(metaPath(), realMeta);
      else fs.rmSync(metaPath(), { force: true });
    }
  });
});
