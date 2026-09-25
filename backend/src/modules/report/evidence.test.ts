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
      const dflt = await prisma.tenant.findFirst({ where: { name: 'default' } });
      const tenantId = dflt?.id || 't_default';
      await prisma.device.create({ data: { id: 'dev_evtest_ok', tenantId, hostname: 'evtest-ok', os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
      const vuln = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-07701', cvss: 5.0, kev: false, description: 'evidence-test fixture' } as any });
      await prisma.finding.create({ data: { id: 'f_evtest_ok', tenantId, deviceId: 'dev_evtest_ok', vulnerabilityId: vuln.id, status: 'open', riskScore: 40, evidenceJson: JSON.stringify({ software: { name: 'evtest-pkg', version: '1.0' } }) } as any });
    } catch (e) {
      console.warn('[evidence.test] fixture seed failed', String(e).slice(0, 120));
    }
  }
});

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
    expect(get.body.evidence?.attestationSig).toMatch(/^ed25519:/);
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
