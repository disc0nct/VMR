import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

// Isolated EVIDENCE_ROOT (tmpdir) so the suite never touches backend/data.
// Set BEFORE importing main.js — evidence.ts resolves EVIDENCE_ROOT at module load.
let app: any;
let evidenceRoot = '';

// Lazy read: process.env.JWT_SECRET is only populated after main.js (dotenv) loads in beforeAll.
const bearer = (role: string) =>
  `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min', { expiresIn: '1h' })}`;

beforeAll(async () => {
  evidenceRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-evidence-test-'));
  process.env.EVIDENCE_ROOT = evidenceRoot;
  ({ app } = await import('../../main.js'));
  // H4 ownership gate (fail-closed): the clean-ids case below writes/reads
  // evidence for dev_evtest_ok/f_evtest_ok, so those rows must exist in the
  // caller's (default) tenant. Traversal cases still 400 before ownership.
  if (await isDbAvailable()) {
    try {
      await prisma.finding.deleteMany({ where: { id: 'f_evtest_ok' } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: 'dev_evtest_ok' } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: 'CVE-2099-07701' } }).catch(() => {});
      // A fresh checkout has no dev.db, so the throwaway test DB is schema-only
      // and has no seeded tenant; create it rather than letting the device
      // INSERT fail on the tenant FK (which silently skipped this suite).
      //
      // The id MUST be the canonical 't_default'. Every route in this codebase
      // falls back to the literal 't_default' when a tenant cannot be resolved,
      // and the suite's JWTs carry tenantId 't_default'. Creating the row with a
      // generated cuid instead would make a device land under one tenant while
      // its queries are scoped to another - which is exactly how
      // tests/e2e/t01-t10.e2e.test.ts started failing with zero findings.
      //
      // Deliberately NOT deleted in afterAll: the `default` tenant is shared
      // seed data, created by NAME on every run by
      // tests/provision-isolated-db.mjs (see AGENTS.md "Test isolation"), so a
      // suite that removes it breaks every later suite in the same run.
      const dflt = await prisma.tenant.findFirst({ where: { name: 'default' } });
      const tenantId = dflt?.id
        ?? (await prisma.tenant.create({ data: { id: 't_default', name: 'default' } as any })).id;
      await prisma.device.create({ data: { id: 'dev_evtest_ok', tenantId, hostname: 'evtest-ok', os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
      const vuln = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-07701', cvss: 5.0, kev: false, description: 'evidence-test fixture' } as any });
      await prisma.finding.create({ data: { id: 'f_evtest_ok', tenantId, deviceId: 'dev_evtest_ok', vulnerabilityId: vuln.id, status: 'open', riskScore: 40, evidenceJson: JSON.stringify({ software: { name: 'evtest-pkg', version: '1.0' } }) } as any });
    } catch (e) {
      console.warn('[evidence.test] fixture seed failed', String(e).slice(0, 120));
    }
  }
  // The dynamic `import('../../main.js')` above pulls in the whole application,
  // and on a COLD first run of this directory that alone can exceed vitest's 10s
  // default hook timeout - which is reported as a hook-timeout failure, not as
  // the thing that actually went wrong. It reproduced once before any change in
  // this area and passed standalone and in the full run, i.e. a load-dependent
  // flake rather than a real fault. Budget for a cold import instead.
}, 120_000);

afterAll(async () => {
  try { fs.rmSync(evidenceRoot, { recursive: true, force: true }); } catch {}
  try {
    if (await isDbAvailable()) {
      await prisma.finding.deleteMany({ where: { id: 'f_evtest_ok' } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: 'dev_evtest_ok' } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: 'CVE-2099-07701' } }).catch(() => {});
    }
  } catch {}
});

describe('evidence path-traversal guard (Fix 2)', () => {
  it('POST /reports/evidence with traversal deviceId → 400, nothing written outside root', async () => {
    const r = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({ deviceId: '../../evil', findingId: 'f_ok', preJson: { a: 1 }, postJson: { a: 2 } });
    expect(r.status).toBe(400);
    expect(fs.existsSync(path.join(evidenceRoot, '..', 'evil'))).toBe(false);
  });

  it('POST /reports/evidence with traversal findingId → 400', async () => {
    const r = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({ deviceId: 'dev_ok', findingId: '..\\..\\windows\\temp', preJson: { a: 1 }, postJson: { a: 2 } });
    expect(r.status).toBe(400);
  });

  it('GET diff with URL-encoded traversal → 400 (no arbitrary read)', async () => {
    const r = await request(app).get('/api/v1/reports/evidence/..%2F..%2Fsecrets/f1/diff')
      .set('Authorization', bearer('Analyst'));
    expect(r.status).toBe(400);
  });

  it('clean ids: POST → 201 with files under the root, GET diff → 200', async () => {
    const post = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({ deviceId: 'dev_evtest_ok', findingId: 'f_evtest_ok', preJson: { v: 1 }, postJson: { v: 2 } });
    expect(post.status).toBe(201);
    expect(fs.existsSync(path.join(evidenceRoot, 'dev_evtest_ok', 'f_evtest_ok', 'pre.json'))).toBe(true);
    expect(fs.existsSync(path.join(evidenceRoot, 'dev_evtest_ok', 'f_evtest_ok', 'diff.json'))).toBe(true);
    const get = await request(app).get('/api/v1/reports/evidence/dev_evtest_ok/f_evtest_ok/diff')
      .set('Authorization', bearer('Analyst'));
    expect(get.status).toBe(200);
    expect(get.body.evidence?.deviceId).toBe('dev_evtest_ok');
    // AG-003: this row carries NO device proof, so it is unverified and the
    // recorded marker is the server's own - which is deliberately not an
    // `ed25519:` signature, so it can never be mistaken for device proof.
    // This assertion previously pinned /^ed25519:/, i.e. it pinned the exact
    // behaviour I3 removed.
    expect(get.body.evidence?.verified).toBe(false);
    expect(get.body.evidence?.attestationSig).toMatch(/^server-attestation:v1:/);
    expect(get.body.evidence?.verifiedReason).toMatch(/unverified/i);
  // EXPLICIT TIMEOUT, DECLARED, NOT DISCOVERED BY A FLAKE. Measured at 3 021 ms
  // against vitest's 5 000 ms per-test default - a 40% margin - with FIVE TEST
  // LANES RUNNING. The individual HTTP calls in here are 2-7 ms each, so the cost
  // is the bundle's own file writes and hashing, not the request path. The same
  // class of load-dependence the e2e gate had (see OP-023), one layer down: a
  // timeout is reported as a test FAILURE when nothing is wrong, which is how a
  // green suite starts costing an engineer's afternoon.
  //
  // The budget is generous on purpose. It is not there to catch a slow test - it
  // is there so that a test doing real I/O fails on its own terms with its own
  // name in the output, rather than being killed by a default that has nothing to
  // do with what this test is doing.
  }, 30_000);

  it('a caller-supplied signature string cannot make a row verified', async () => {
    const post = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({
        deviceId: 'dev_evtest_ok', findingId: 'f_evtest_ok',
        preJson: { v: 3 }, postJson: { v: 4 },
        attestationSig: 'ed25519:totally-made-up-signature-value',
      });
    expect(post.status).toBe(201);
    const get = await request(app).get('/api/v1/reports/evidence/dev_evtest_ok/f_evtest_ok/diff')
      .set('Authorization', bearer('Analyst'));
    expect(get.body.evidence?.verified).toBe(false);
    // The caller's string is kept for forensics, clearly not load-bearing.
    expect(get.body.evidence?.claimedAttestationSig).toBe('ed25519:totally-made-up-signature-value');
    expect(get.body.evidence?.attestationSig).toMatch(/^server-attestation:v1:/);
  });

  it('the request body cannot assert its own verification', async () => {
    const post = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({
        deviceId: 'dev_evtest_ok', findingId: 'f_evtest_ok',
        preJson: { v: 5 }, postJson: { v: 6 },
        verified: true,
      });
    expect(post.status).toBe(201);
    const get = await request(app).get('/api/v1/reports/evidence/dev_evtest_ok/f_evtest_ok/diff')
      .set('Authorization', bearer('Analyst'));
    expect(get.body.evidence?.verified).toBe(false);
  });

  it('rejects an over-long or non-string attestationSig', async () => {
    const long = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({ deviceId: 'dev_evtest_ok', findingId: 'f_evtest_ok', preJson: { v: 7 }, postJson: { v: 8 }, attestationSig: 'a'.repeat(513) });
    expect(long.status).toBe(400);
    const nonString = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({ deviceId: 'dev_evtest_ok', findingId: 'f_evtest_ok', preJson: { v: 9 }, postJson: { v: 10 }, attestationSig: { a: 1 } });
    expect(nonString.status).toBe(400);
  });

  it('rejects a resultProof that is not an object', async () => {
    const r = await request(app).post('/api/v1/reports/evidence')
      .set('Authorization', bearer('Analyst'))
      .send({ deviceId: 'dev_evtest_ok', findingId: 'f_evtest_ok', preJson: { v: 11 }, postJson: { v: 12 }, resultProof: 'nope' });
    expect(r.status).toBe(400);
  });

  it('unit: safeEvidenceSegment allow-list + storeEvidence rejects traversal segments', async () => {
    const { safeEvidenceSegment, storeEvidence } = await import('./evidence.js');
    expect(safeEvidenceSegment('dev_abc-1.2_3')).toBe('dev_abc-1.2_3');
    expect(() => safeEvidenceSegment('../..')).toThrow();
    expect(() => safeEvidenceSegment('a/b')).toThrow();
    expect(() => safeEvidenceSegment('a\\b')).toThrow();
    expect(() => safeEvidenceSegment('')).toThrow();
    expect(() => safeEvidenceSegment('CVE-2024; rm -rf /')).toThrow();
    await expect(storeEvidence({
      deviceId: '../../escape', findingId: 'f', preJson: {}, postJson: {},
      preHash: 'sha256:a', postHash: 'sha256:b', createdAt: new Date().toISOString(),
    } as any)).rejects.toThrow();
  });
});

/**
 * P1 Task 14 — the bundle path validates the device id ITSELF.
 *
 * The route already ran `safeEvidenceSegment` before calling in, which is why
 * the selection bug that survived was subtler than traversal: it compared
 * `files.filter((f) => f.includes(deviceId))` against the ABSOLUTE path. This
 * is the second, independent layer — `getEvidenceBundle` now resolves the
 * device directory from the SAME allow-list the read/write paths share, so a
 * caller that reached the helper through a future route without that check
 * still cannot aim it outside the evidence root.
 *
 * (The exact-selection / prefix / symlink / truncation behaviour is exercised
 * end-to-end in tenant-report.test.ts, which parses the archive.)
 */
describe('evidence bundle validates its own device segment (P1 Task 14)', () => {
  it('refuses a deviceId the segment allow-list rejects, instead of walking anyway', async () => {
    const { getEvidenceBundle } = await import('./evidence.js');
    for (const bad of ['../..', 'a/b', 'a\\b', '', 'CVE-2024; rm -rf /']) {
      await expect(getEvidenceBundle(bad), `deviceId ${JSON.stringify(bad)}`).rejects.toThrow();
    }
  // 4 325 ms measured against a 5 000 ms default - a 15% margin, and the
  // THINNEST in the suite, with five lanes running. Five sequential real
  // filesystem rejections at ~870 ms each. See the sibling test above for why
  // the budget is declared rather than left to the default.
  }, 30_000);

  it('exposes its caps so a caller can tell a capped bundle from a complete one', async () => {
    const { EVIDENCE_BUNDLE_CAPS } = await import('./evidence.js');
    expect(EVIDENCE_BUNDLE_CAPS.maxFiles).toBeGreaterThan(0);
    expect(EVIDENCE_BUNDLE_CAPS.maxFileBytes).toBeGreaterThan(0);
    expect(EVIDENCE_BUNDLE_CAPS.maxTotalBytes).toBeGreaterThanOrEqual(EVIDENCE_BUNDLE_CAPS.maxFileBytes);
  });
});
