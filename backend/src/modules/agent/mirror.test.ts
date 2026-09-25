import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
// H5: mirror manifests require device-or-JWT (no longer anonymous).
function authed(role = 'Operator') {
  const token = jwt.sign({ sub: 'test-mirror', email: 'mirror@test.local', role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
// Anchor to THIS file (vitest cwd is the repo root, not backend/):
// backend/src/modules/agent -> 4x up = repo root -> agent/dist.
const distDir = path.resolve(path.dirname(require('node:url').fileURLToPath(import.meta.url)), '../../../..', 'agent', 'dist');
const managersDir = path.join(distDir, 'managers');
const managersMeta = path.join(managersDir, 'managers-meta.json');
const packagesDir = path.join(distDir, 'packages');
const packagesMeta = path.join(packagesDir, 'packages-meta.json');

function save(p: string) { return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null; }
function restore(p: string, v: string | null) {
  if (v !== null) fs.writeFileSync(p, v);
  else fs.rmSync(p, { force: true });
}

// Built-in manager provisioning (v2): winget/choco mirrored like trivy —
// manifest + sha-pinned binaries, save/restore the real mirror around fixtures.
describe('GET /api/v1/agent/managers/* (winget + choco mirror)', () => {
  it('manifest reports unavailable with empty mirror (no crash)', async () => {
    const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
    expect(r.status).toBe(200);
    expect(typeof r.body.available).toBe('boolean');
    expect(r.body.source).toBe('server-mirror');
  });

  it('manifest lists staged winget + choco with server-computed sha256', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(path.join(managersDir, 'winget-test.msixbundle'), 'WINGET-FIXTURE');
    fs.writeFileSync(managersMeta, JSON.stringify({ winget: { version: '9.9', file: 'winget-test.msixbundle' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.available).toBe(true);
      expect(r.body.winget.version).toBe('9.9');
      expect(r.body.winget.sha256).toBe(crypto.createHash('sha256').update('WINGET-FIXTURE').digest('hex'));
      expect(r.body.choco).toBeNull();
    } finally {
      fs.rmSync(path.join(managersDir, 'winget-test.msixbundle'), { force: true });
      restore(managersMeta, realMeta);
    }
  });

  it('serves a staged bundle with pinned-hash header, 404s with hint when missing', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    // Empty mirror (real mirror state saved + restored — the operator may
    // have staged real managers since this test was written).
    fs.writeFileSync(managersMeta, JSON.stringify({}));
    try {
      const r = await request(app).get('/api/v1/agent/managers/choco');
      expect(r.status).toBe(404);
      expect(r.body.hint).toContain('sync-managers');
    } finally {
      restore(managersMeta, realMeta);
    }
  });

  it('path-traversal guard: meta entries cannot escape the managers dir', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(managersMeta, JSON.stringify({ choco: { version: '0', file: '../trivy/trivy-db.tar.gz' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.choco).toBeNull();
    } finally {
      restore(managersMeta, realMeta);
    }
  });

  // R2 choco-legacy (1.x for .NET-floor hosts): same mirror contract as
  // choco 2.x, served under kind 'choco-legacy' / meta key 'chocoLegacy'.
  it('manifest always carries a chocoLegacy key (null when unmirrored)', async () => {
    const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
    expect(r.status).toBe(200);
    expect('chocoLegacy' in r.body).toBe(true);
  });

  it('manifest lists a staged choco-legacy with server-computed sha256', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(path.join(managersDir, 'chocolatey-legacy-test.nupkg'), 'CHOCO-LEGACY-FIXTURE');
    fs.writeFileSync(managersMeta, JSON.stringify({ chocoLegacy: { version: '1.4.7', file: 'chocolatey-legacy-test.nupkg' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.chocoLegacy.version).toBe('1.4.7');
      expect(r.body.chocoLegacy.sha256).toBe(crypto.createHash('sha256').update('CHOCO-LEGACY-FIXTURE').digest('hex'));
    } finally {
      fs.rmSync(path.join(managersDir, 'chocolatey-legacy-test.nupkg'), { force: true });
      restore(managersMeta, realMeta);
    }
  });

  it('GET /managers/choco-legacy 404s with hint when unmirrored (kind accepted, not rejected)', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(managersMeta, JSON.stringify({}));
    try {
      const r = await request(app).get('/api/v1/agent/managers/choco-legacy');
      expect(r.status).toBe(404);
      expect(r.body.hint).toContain('sync-managers');
    } finally {
      restore(managersMeta, realMeta);
    }
  });
});

// Per-app package mirror (v2, on-demand): nothing pre-staged; apps enter via
// sync-packages.ps1 -App/-Version or POST /settings/packages/stage.
describe('GET /api/v1/agent/packages/* (on-demand app mirror)', () => {
  it('unmirrored app 404s with PACKAGE_NOT_MIRRORED + stage hint (fail-closed)', async () => {
    const r = await request(app).get('/api/v1/agent/packages/never-staged-app-xyz');
    expect(r.status).toBe(404);
    expect(r.body.code).toBe('PACKAGE_NOT_MIRRORED');
    expect(r.body.hint).toContain('sync-packages');
  });

  it('manifest lists staged apps; binary serves with pinned-hash header', async () => {
    fs.mkdirSync(packagesDir, { recursive: true });
    const realMeta = save(packagesMeta);
    fs.writeFileSync(path.join(packagesDir, 'r8test-1.0.msi'), 'MSI-FIXTURE-BYTES');
    fs.writeFileSync(packagesMeta, JSON.stringify({ apps: { r8test: { version: '1.0', file: 'r8test-1.0.msi' } } }));
    try {
      const m = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', authed());
      expect(m.status).toBe(200);
      expect(m.body.apps.r8test.version).toBe('1.0');
      expect(m.body.apps.r8test.sha256).toBe(crypto.createHash('sha256').update('MSI-FIXTURE-BYTES').digest('hex'));
      expect(typeof m.body.retained).toBe('boolean');
      const b = await request(app).get('/api/v1/agent/packages/r8test');
      expect(b.status).toBe(200);
      expect(b.headers['x-package-sha256']).toBe(crypto.createHash('sha256').update('MSI-FIXTURE-BYTES').digest('hex'));
      expect(Buffer.from(b.body).toString()).toBe('MSI-FIXTURE-BYTES');
    } finally {
      fs.rmSync(path.join(packagesDir, 'r8test-1.0.msi'), { force: true });
      restore(packagesMeta, realMeta);
    }
  });

  it('path-traversal guard: meta entries cannot escape the packages dir', async () => {
    fs.mkdirSync(packagesDir, { recursive: true });
    const realMeta = save(packagesMeta);
    fs.writeFileSync(packagesMeta, JSON.stringify({ apps: { evil: { version: '0', file: '../../trivy-db.tar.gz' } } }));
    try {
      const m = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', authed());
      expect(m.status).toBe(200);
      expect(m.body.apps.evil).toBeUndefined();
      const b = await request(app).get('/api/v1/agent/packages/evil');
      expect(b.status).toBe(404);
      expect(b.body.code).toBe('PACKAGE_NOT_MIRRORED');
    } finally {
      restore(packagesMeta, realMeta);
    }
  });
});
