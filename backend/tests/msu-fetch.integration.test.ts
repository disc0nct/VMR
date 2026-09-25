/**
 * MSU fetch integration (Task 8): mocked-HTTP happy path + negatives.
 *
 * A local node:http fixture server stands in for the Microsoft CDN. The
 * production CDN allowlist would reject 127.0.0.1, so the suite swaps it via
 * the vitest-guarded __setAllowlistForTests hatch (restored afterAll) and
 * proves the guard throws outside vitest.
 *
 * Served bytes are GENUINE Microsoft-signed MSU bytes (the tracked KB5066587
 * SSU fixture, hash-pinned in tests/fixtures/msu/manifest.json), so the happy
 * path exercises the real osslsigncode verify + SHA256 pinning + atomic catalog
 * write. Those bytes come from a PER-RUN MIRROR staged by
 * tests/provision-isolated-db.mjs and published through the VMR_TEST_MSU_ROOT
 * test-only seam (src/lib/msu-store.ts) — this suite never reads or mutates
 * agent/dist/msu or the shipped msu-catalog.json, so a developer's live MSU
 * cache can neither be required nor corrupted by running the tests.
 * Environments without the verifier binary skip the happy path with a logged
 * reason; the bit-flip negative runs everywhere (it rejects with or without the
 * binary).
 *
 * Run: npx vitest run backend/tests/msu-fetch.integration.test.ts
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { stageMsuFixtures, readMsuManifest } from './provision-isolated-db.mjs';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

// --- MSU store mirror ---------------------------------------------------------
// The global setup normally staged the mirror already (and exported the seam);
// stage one here when this file is run without it so a SINGLE-FILE run is
// self-sufficient. Either way the app below reads the mirror, never agent/dist.
const MANIFEST = readMsuManifest();
const KB_FIXTURE = MANIFEST.files.find((f: any) => f.kb === '5066587')!;
if (!process.env.VMR_TEST_MSU_ROOT) {
  const staged = stageMsuFixtures({ log: (m) => console.log(m) });
  process.env.VMR_TEST_MSU_ROOT = staged.dir;
}
const MSU_STORE = path.resolve(process.env.VMR_TEST_MSU_ROOT!);
const MSU_DIR = path.join(MSU_STORE, 'msu');
const CATALOG_PATH = path.join(MSU_STORE, 'msu-catalog.json');
const GENUINE_MSU = path.join(MSU_DIR, KB_FIXTURE.name);
const GENUINE_SHA256 = KB_FIXTURE.sha256; // manifest pin == the ingest-time pin
if (!fs.existsSync(GENUINE_MSU)) {
  throw new Error(`MSU fixture ${GENUINE_MSU} is missing — the provisioner must stage it before this suite runs`);
}
if (!fs.existsSync(CATALOG_PATH)) {
  throw new Error(`MSU catalog ${CATALOG_PATH} is missing — the provisioner must stage it before this suite runs`);
}

// src/main.js and the msu libs resolve the store at call time, so importing
// them AFTER the seam is set is what keeps the mirror in play.
const { app } = await import('../src/main.js');
const { __setAllowlistForTests } = await import('../src/lib/msu-egress.js');
const { startFetchJob } = await import('../src/lib/msu-fetch.js');
const { loadMsuCatalog, saveMsuCatalogAtomic } = await import('../src/modules/agent/routes.js');
const { loadMsuUrlMap, recordMsuUrl, forgetMsuUrl } = await import('../src/lib/msu-urls.js');
const { MSU_UPLOAD_LIMIT_BYTES } = await import('../src/modules/lifecycle/routes.js');
const { prisma } = await import('../src/lib/prisma.js');

const KB_HAPPY = '8999999'; // guaranteed absent from the provisioned mirror catalog
const KB_EVIL = '8999998';
const KB_CORRUPT = '8999001';
const KB_AIRGAP = '8999997';
const KB_LEARNED = '8999996';
const KB_ROT = '8999995';

// Sync probe at import: happy-path tests need the real verifier binary.
// Missing binary → skip with reason (CI without osslsigncode stays green;
// the negatives below still prove fail-closed either way).
let HAS_VERIFIER = false;
try {
  execFileSync('osslsigncode', ['--version'], { stdio: 'ignore' });
  HAS_VERIFIER = true;
} catch {
  HAS_VERIFIER = false;
}

let base = '';
let closeServer: () => Promise<void> = async () => {};

function startFixtureServer(): Promise<{ base: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    let localBase = '';
    const srv = http.createServer((req, res) => {
      if (req.url === '/good.msu') {
        const size = fs.statSync(GENUINE_MSU).size;
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': size });
        fs.createReadStream(GENUINE_MSU).pipe(res);
      } else if (req.url === '/redir-local') {
        res.writeHead(302, { Location: `${localBase}/good.msu` });
        res.end();
      } else if (req.url === '/redir-evil') {
        res.writeHead(302, { Location: 'https://evil.invalid/x.msu' });
        res.end();
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      localBase = `http://127.0.0.1:${port}`;
      resolve({ base: localBase, close: () => new Promise((r) => srv.close(() => r())) });
    });
  });
}

function scrubTestCatalogKey(kb: string): void {
  const catalog = loadMsuCatalog();
  if (catalog[kb]) {
    delete catalog[kb];
    saveMsuCatalogAtomic(catalog);
  }
  // The learned URL map is per-KB state too — scrub alongside the catalog so
  // learned entries never leak between tests (or into the shipped fixtures).
  forgetMsuUrl(kb);
  for (const f of fs.readdirSync(MSU_DIR)) {
    if (f.startsWith(`KB${kb}-`)) {
      try { fs.unlinkSync(path.join(MSU_DIR, f)); } catch { /* keep going */ }
    }
  }
}

async function pollFetchReady(kb: string, timeoutMs = 60000) {
  const start = Date.now();
  for (;;) {
    const r = await request(app).get(`/api/v1/lifecycle/kb-fetch/${kb}`).set('Authorization', bearer('Operator'));
    if (r.body?.status === 'ready' || r.body?.status === 'error') return r.body;
    if (Date.now() - start > timeoutMs) throw new Error(`fetch for KB${kb} never settled`);
    await new Promise((r2) => setTimeout(r2, 500));
  }
}

async function waitForAudit(action: string, targetId: string, timeoutMs = 10000) {
  const start = Date.now();
  for (;;) {
    const row = await prisma.auditEvent.findFirst({ where: { action, targetId } });
    if (row) return row;
    if (Date.now() - start > timeoutMs) throw new Error(`audit row missing: ${action} ${targetId}`);
    await new Promise((r) => setTimeout(r, 200));
  }
}

beforeAll(async () => {
  const { base: b, close } = await startFixtureServer();
  base = b;
  closeServer = close;
  __setAllowlistForTests(['127.0.0.1']);
  scrubTestCatalogKey(KB_HAPPY);
  scrubTestCatalogKey(KB_EVIL);
  scrubTestCatalogKey(KB_CORRUPT);
  scrubTestCatalogKey(KB_AIRGAP);
  scrubTestCatalogKey(KB_LEARNED);
  scrubTestCatalogKey(KB_ROT);
});

afterAll(async () => {
  __setAllowlistForTests(null); // production parity: https-only Microsoft pin
  scrubTestCatalogKey(KB_HAPPY);
  scrubTestCatalogKey(KB_EVIL);
  scrubTestCatalogKey(KB_CORRUPT);
  scrubTestCatalogKey(KB_AIRGAP);
  scrubTestCatalogKey(KB_LEARNED);
  scrubTestCatalogKey(KB_ROT);
  await closeServer();
});

describe('test-only allowlist hatch', () => {
  it('throws outside vitest', () => {
    const saved = process.env.VITEST;
    delete process.env.VITEST;
    try {
      expect(() => __setAllowlistForTests(['127.0.0.1'])).toThrow(/vitest/i);
    } finally {
      if (saved !== undefined) process.env.VITEST = saved;
    }
  });
  it('upload cap is 2 GB', () => {
    expect(MSU_UPLOAD_LIMIT_BYTES).toBe(2_000_000_000);
  });
});

describe('redirect handling', () => {
  it('redirect to a non-allowlisted host fails naming the allowlist', { timeout: 30000 }, async () => {
    const snap = await startFetchJob(KB_EVIL, { downloadUrl: `${base}/redir-evil` });
    expect(snap.status).toBe('error');
    expect(snap.error || '').toMatch(/allowlist/);
  });
  it('MSRC search-page links are skipped, never downloaded as files', { timeout: 60000 }, async () => {
    // CVE-2025-21391 maps to KB5052006 via MSRC, but every MSRC downloadUrl
    // is a catalog Search.aspx link. The job must fall through (MSRC skipped
    // → scrape finds no direct file) with the honest no-download error —
    // never fetch HTML into the verify path.
    const snap = await startFetchJob('5052006', { cveId: 'CVE-2025-21391' });
    expect(snap.status).toBe('error');
    expect(snap.error || '').toMatch(/no direct MSU download found/);
    expect(loadMsuCatalog()['5052006']).toBeUndefined();
  });
});

describe('learned url cache', () => {
  it('a taught url makes the next fetch one-click (no override needed)', { timeout: 120000 }, async () => {
    if (!HAS_VERIFIER) {
      console.warn('[integration] osslsigncode missing — skipping learned-hit path');
      return;
    }
    recordMsuUrl(KB_LEARNED, `${base}/good.msu`, 'override');
    try {
      const snap = await startFetchJob(KB_LEARNED, {});
      expect(snap.status).toBe('ready');
      expect(snap.sha256).toBe(GENUINE_SHA256);
      // Re-recorded as learned: the map entry stays warm for the time after.
      expect(loadMsuUrlMap()[KB_LEARNED]).toMatchObject({ url: `${base}/good.msu`, source: 'learned' });
    } finally {
      scrubTestCatalogKey(KB_LEARNED);
    }
  });
  it('a rotted learned url is evicted and falls through honestly', { timeout: 60000 }, async () => {
    recordMsuUrl(KB_ROT, `${base}/gone.msu`, 'override');
    const snap = await startFetchJob(KB_ROT, {});
    expect(snap.status).toBe('error');
    expect(snap.error || '').toMatch(/no direct MSU download found/);
    expect(loadMsuUrlMap()[KB_ROT]).toBeUndefined(); // evicted, not retried forever
    expect(loadMsuCatalog()[KB_ROT]).toBeUndefined(); // nothing indexed
    scrubTestCatalogKey(KB_ROT);
  });
});

describe('mocked-HTTP happy path (genuine signed bytes)', () => {
  it('downloads, verifies, catalogs with the shipped SHA256 + audits', { timeout: 120000 }, async () => {
    if (!HAS_VERIFIER) {
      console.warn('[integration] osslsigncode missing — skipping genuine happy path (negatives still run)');
      return;
    }
    expect(loadMsuCatalog()[KB_HAPPY]).toBeUndefined();
    try {
      // Same-host redirect hop first: proves the walker follows allowlisted
      // hops before streaming the body.
      const post = await request(app).post(`/api/v1/lifecycle/kb-fetch/${KB_HAPPY}`)
        .set('Authorization', bearer('Operator'))
        .send({ downloadUrl: `${base}/redir-local` });
      expect(post.status).toBe(202);
      const final = await pollFetchReady(KB_HAPPY);
      expect(final.status).toBe('ready');
      expect(final.sha256).toBe(GENUINE_SHA256); // byte-identity through the pipeline
      expect(final.file).toMatch(/\.msu$/);
      expect(loadMsuCatalog()[KB_HAPPY]).toEqual({ file: final.file, sha256: GENUINE_SHA256 });
      // The verified ingest teaches the URL map: the next Fetch needs no paste.
      expect(loadMsuUrlMap()[KB_HAPPY]).toMatchObject({ url: `${base}/redir-local`, source: 'override' });
      await waitForAudit('lifecycle.msu_fetch_ready', KB_HAPPY);
    } finally {
      scrubTestCatalogKey(KB_HAPPY);
    }
  });
});

describe('air-gap upload (genuine signed bytes)', () => {
  it('uploads + catalogs a genuine MSU with 201, serves it hashed, gate passes', { timeout: 120000 }, async () => {
    if (!HAS_VERIFIER) {
      console.warn('[integration] osslsigncode missing — skipping genuine upload path (negatives still run)');
      return;
    }
    expect(loadMsuCatalog()[KB_AIRGAP]).toBeUndefined();
    try {
      const res = await request(app).post('/api/v1/lifecycle/msu-upload')
        .set('Authorization', bearer('Operator'))
        .field('kb', KB_AIRGAP)
        .attach('msu', GENUINE_MSU, { filename: KB_FIXTURE.name });
      expect(res.status).toBe(201);
      expect(res.body.sha256).toBe(GENUINE_SHA256);
      expect(loadMsuCatalog()[KB_AIRGAP]).toEqual({ file: res.body.file, sha256: GENUINE_SHA256 });
      // Agent serve path carries the pinned hash header.
      const get = await request(app).get(`/api/v1/agent/msu/${KB_AIRGAP}`);
      expect(get.status).toBe(200);
      expect(get.headers['x-msu-sha256']).toBe(GENUINE_SHA256);
      // Dispatch gate no longer refuses it as catalog-miss.
      const { checkKbInstallable } = await import('../src/modules/remediation/routes.js');
      const gate = await checkKbInstallable({ id: 't-live', action: 'patch_install', findingId: null, deviceId: 'dev_x', paramsJson: JSON.stringify({ kb: KB_AIRGAP }) });
      expect(gate.ok).toBe(true);
      await waitForAudit('lifecycle.msu_uploaded', KB_AIRGAP);
    } finally {
      scrubTestCatalogKey(KB_AIRGAP);
    }
  });
});

describe('negatives', () => {
  it('corrupt upload fails closed with 422 (bit-flipped genuine bytes)', { timeout: 60000 }, async () => {
    const genuine = fs.readFileSync(GENUINE_MSU);
    const corrupt = Buffer.from(genuine);
    corrupt[50000] = corrupt[50000] ^ 0xff; // flip a byte mid-file: digest mismatch
    const res = await request(app).post('/api/v1/lifecycle/msu-upload')
      .set('Authorization', bearer('Operator'))
      .attach('msu', corrupt, { filename: `KB${KB_CORRUPT}.msu` });
    expect(res.status).toBe(422);
    expect(String(res.body?.error || '')).toMatch(/verif/i);
    expect(loadMsuCatalog()[KB_CORRUPT]).toBeUndefined(); // nothing indexed
  });
  it('evil downloadUrl is rejected with 400', async () => {
    const res = await request(app).post(`/api/v1/lifecycle/kb-fetch/${KB_EVIL}`)
      .set('Authorization', bearer('Operator'))
      .send({ downloadUrl: 'https://evil.com/x.msu' });
    expect(res.status).toBe(400);
  });
  it('2 GB+1 byte upload is rejected with 413', { timeout: 180000 }, async () => {
    const bigPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-msu-413-')), 'big.msu');
    const fd = fs.openSync(bigPath, 'w');
    fs.writeSync(fd, Buffer.from([1]), 0, 1, 2_000_000_000); // apparent size 2 GB + 1
    fs.closeSync(fd);
    expect(fs.statSync(bigPath).size).toBe(2_000_000_001);
    try {
      const res = await request(app).post('/api/v1/lifecycle/msu-upload')
        .set('Authorization', bearer('Operator'))
        .attach('msu', bigPath, { filename: 'KB8999002.msu' });
      expect(res.status).toBe(413);
    } finally {
      try { fs.unlinkSync(bigPath); } catch { /* already gone */ }
      try { fs.rmdirSync(path.dirname(bigPath)); } catch { /* keep going */ }
      // Sweep any multer partial the abort left behind.
      const upDir = path.join(os.tmpdir(), 'vmr-msu-upload');
      try {
        for (const f of fs.readdirSync(upDir)) {
          try { fs.unlinkSync(path.join(upDir, f)); } catch { /* keep going */ }
        }
      } catch { /* dir never created */ }
    }
  });
});
