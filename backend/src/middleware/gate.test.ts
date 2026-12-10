// BE-036: every database-backed case in this file opened with the
// `isDbAvailable()` early-return guard, so a run whose probe failed reported them
// all as PASSED having asserted nothing - and that probe answers false both for a
// misconfigured run (a legitimate reason to stop) and for a transiently locked
// SQLite file (not one). They are `requireDb()` now, which cannot return a
// boolean, so there is no value a caller could skip with: it retries the contended
// probe three times and then throws, naming the cause. A test that cannot skip
// cannot silently pass.
//
// The guard is spelled out in `tests/silent-skip.test.ts` and NOT here, on
// purpose: the ratchet counts matched LINES and does not skip comments, so a file
// that documents the shape in its own header silently adds to the very number it
// is documenting. This file's contribution to that count is now zero.
import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../main.js";
import { prisma } from "../lib/prisma.js";
import { requireDb } from "../../tests/require-db.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = (sub?: string) => bearer('Operator', sub);
const uid = () => Math.random().toString(36).slice(2, 8);

// The gate compares the header against Device.certFingerprint (lower-cased, so
// any stable string works as a fixture; 64 hex chars mirrors real sha256 fps).
const FINGERPRINT = 'ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12';

async function createDevice(opts: { fingerprint?: string } = {}) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: {
      id: 'dev_gate_' + uid(), tenantId: tenant.id, hostname: 'gate-test-' + uid(),
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default',
      ...(opts.fingerprint ? { certFingerprint: opts.fingerprint } : {}),
    } as any,
  });
  return dev;
}

async function createTask(deviceId: string) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
    deviceId, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
  });
  expect([200, 201]).toContain(c.status);
  return c.body.task.id as string;
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

describe('agent gate — JWT fallback role restriction', () => {
  it('Viewer JWT fallback → 403 on inventory POST (read-only role must not write device data)', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice();
    try {
      const viewer = await request(app).post(`/api/v1/agents/${dev.id}/inventory`)
        .set('Authorization', bearer('Viewer'))
        .send({ os: 'Windows', osVersion: '10', hostname: 'pwned-host' });
      expect(viewer.status).toBe(403);
      // 403 = role denial; 401 would mean the token itself was rejected
      expect(viewer.body.error).toMatch(/[Rr]ole/i);
      // Prove the write did not land
      const got = await request(app).get(`/api/v1/devices/${dev.id}`).set('Authorization', op());
      expect(got.body.device?.hostname).not.toBe('pwned-host');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('Auditor JWT fallback → 403 on inventory POST', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice();
    try {
      const auditor = await request(app).post(`/api/v1/devices/${dev.id}/inventory`)
        .set('Authorization', bearer('Auditor'))
        .send({ os: 'Windows', osVersion: '10' });
      expect(auditor.status).toBe(403);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('Operator JWT fallback → 200 on inventory POST (dashboard compat preserved)', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice();
    try {
      const ok = await request(app).post(`/api/v1/agents/${dev.id}/inventory`)
        .set('Authorization', op())
        .send({ os: 'Linux', osVersion: '22.04', hostname: 'gate-inv-host', collectors: { software: [{ name: 'openssl', version: '3.0.2', vendor: 'OpenSSL' }] } });
      expect(ok.status).toBe(200);
    } finally {
      await cleanup(dev.id);
    }
  });
});

describe('per-route body limits', () => {
  it('non-inventory JSON POST over 1mb → 413', async () => {
    const big = { pad: 'x'.repeat(1024 * 1024 + 1024) };
    const r = await request(app).post('/api/v1/auth/login').send(big);
    expect(r.status).toBe(413);
  });

  it('inventory POST between 1mb and 64mb is accepted (route-level override)', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice();
    try {
      // ~300 entries × ~4KB ≈ 1.2MB JSON — over the 1mb global limit, well
      // under the 64mb route override. CVE year 2999 is a dedicated test prefix
      // (cleaned below, never colliding with other fixtures). Row count is
      // deliberately modest: each trivy row fans out to vuln upsert + finding
      // + policy/audit writes, and 1200 rows on a production-sized sqlite file
      // exceeds the 30s budget (the contract under test is the BODY LIMIT,
      // not ingest throughput — pipeline batching is covered by dedup/resolve
      // suites with small payloads).
      const trivy = Array.from({ length: 300 }, (_, i) => ({
        cve: `CVE-2999-${String(10000 + i)}`, pkg: `pkg-${i % 40}`, installed: '1.0.0', fixed: '1.0.1',
        cvss: 5.0, severity: 'MEDIUM', title: `filler vulnerability ${i}`, description: 'x'.repeat(3600),
      }));
      const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`)
        .set('Authorization', op())
        .send({ os: 'Windows', osVersion: '10', hostname: 'trivy-size-host', collectors: { trivy } });
      // Not 413: the 64mb route parser accepted the >1mb body (a 1mb parser
      // would have rejected it before the route ran).
      expect(r.status).not.toBe(413);
      expect(r.status).toBe(200);
    } finally {
      try { await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: 'CVE-2999-' } } }); } catch {}
      await cleanup(dev.id);
    }
  }, 120000);

  it('inventory POST over 25mb is accepted by the 64mb route parser (404 for unknown device, not 413)', async () => {
    await requireDb('middleware/gate.test.ts');
    // One entry with a >25MB description: the body-limit contract under test
    // is the PARSER, and an unknown device id 404s right after parsing
    // (sync ingest returns null) — no ingest fan-out, so this stays fast
    // where a full 26MB ingest would blow the test budget. At the old 25mb
    // limit this answered 413 before the route ever ran.
    const raw = JSON.stringify({
      os: 'Linux', osVersion: '22.04', hostname: 'oversize-host',
      collectors: { trivy: [{ cve: 'CVE-2999-99999', pkg: 'pad', installed: '1.0', fixed: '2.0', cvss: 5.0, severity: 'MEDIUM', description: 'x'.repeat(26 * 1024 * 1024) }] },
    });
    const r = await request(app)
      .post('/api/v1/agents/dev-gate-unknown-oversize/inventory')
      .set('Authorization', op())
      .set('Content-Type', 'application/json')
      .send(raw);
    expect(r.status).not.toBe(413);
    expect(r.status).toBe(404);
    // The oversized entry must never reach the catalog.
    const leaked = await prisma.vulnerability.findUnique({ where: { cveId: 'CVE-2999-99999' } }).catch(() => null);
    expect(leaked).toBeNull();
    // Positive control (R2-06): the 404 above must come from the inventory
    // ROUTE (unknown device), not an unmounted-route catch-all. A known
    // device with an equally oversized but schema-invalid body (no `os`)
    // must answer the route's own 400 validation — parser accepted the
    // >25MB body AND the inventory handler ran.
    const dev2 = await createDevice();
    try {
      const invalidRaw = JSON.stringify({
        hostname: 'oversize-host',
        collectors: { trivy: [{ cve: 'CVE-2999-99999', pkg: 'pad', installed: '1.0', fixed: '2.0', cvss: 5.0, severity: 'MEDIUM', description: 'x'.repeat(26 * 1024 * 1024) }] },
      });
      const r2 = await request(app)
        .post(`/api/v1/agents/${dev2.id}/inventory`)
        .set('Authorization', op())
        .set('Content-Type', 'application/json')
        .send(invalidRaw);
      expect(r2.status).toBe(400);
    } finally {
      await cleanup(dev2.id);
    }
  }, 120000);
});

describe('agent gate — POST /remediations/:id/result resolves task→device identity', () => {
  it('anonymous POST without fingerprint → 401 and the forged result is not stored', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice();
    try {
      const taskId = await createTask(dev.id);
      const anon = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .send({ exitCode: 0, stdout: 'forged success evidence', attestationSig: 'ed25519:attacker' });
      expect([401, 403]).toContain(anon.status);
      const got = await request(app).get(`/api/v1/remediations/${taskId}`).set('Authorization', op());
      expect(got.body.task.status).toBe('pending_approval');
      expect(got.body.task.resultJson?.exitCode).toBeUndefined();
    } finally {
      await cleanup(dev.id);
    }
  });

  it('correct X-VMR-Cert-Fingerprint header → the post is authorized (AG-003: success needs a device proof)', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice({ fingerprint: FINGERPRINT });
    try {
      const taskId = await createTask(dev.id);
      // A correctly pinned device is authorized at the gate - but an UNSIGNED
      // success is refused at the result gate (AG-003): the server never signs a
      // caller's own success, so an accepted "it worked" must carry a device
      // signature. The task must be untouched.
      const unsigned = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .set('X-VMR-Cert-Fingerprint', FINGERPRINT)
        .send({ exitCode: 0, stdout: 'upgraded openssl to 3.0.14', attestationSig: 'ed25519:agent-sig' });
      expect([401, 409]).toContain(unsigned.status);
      const got = await request(app).get(`/api/v1/remediations/${taskId}`).set('Authorization', op());
      expect(got.body.task.status).not.toBe('success');
      expect(got.body.task.resultJson?.attestation).toBeUndefined();
      // A FAILURE needs no proof (it fixes nothing), and it is accepted - which
      // is what proves the pin itself still authorizes a device post.
      const failure = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .set('X-VMR-Cert-Fingerprint', FINGERPRINT)
        .send({ exitCode: 1, stdout: 'attempted upgrade failed' });
      expect(failure.status).toBe(200);
      expect(failure.body.task.status).toBe('failed');
      expect(failure.body.task.resultJson.attestation).toBe('none');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('wrong fingerprint (device exists with a pinned fp) → 401', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice({ fingerprint: FINGERPRINT });
    try {
      const taskId = await createTask(dev.id);
      const bad = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .set('X-VMR-Cert-Fingerprint', 'ff'.repeat(32))
        .send({ exitCode: 0, stdout: 'spoofed fp' });
      expect([401, 403]).toContain(bad.status);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('operator JWT fallback still accepted (dashboard compat)', async () => {
    await requireDb('middleware/gate.test.ts');
    const dev = await createDevice();
    try {
      const taskId = await createTask(dev.id);
      const ok = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .set('Authorization', op())
        .send({ exitCode: 1, stdout: 'attempted upgrade failed' });
      expect(ok.status).toBe(200);
      expect(ok.body.task.status).toBe('failed');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('unknown task id → 404 (no silent fall-through)', async () => {
    await requireDb('middleware/gate.test.ts');
    const nf = await request(app).post('/api/v1/remediations/t_gate_missing_' + uid() + '/result')
      .send({ exitCode: 0, stdout: 'x' });
    expect(nf.status).toBe(404);
  });
});
