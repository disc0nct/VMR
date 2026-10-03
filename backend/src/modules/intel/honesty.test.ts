import { describe, it, expect, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { __setPinnedTransportForTests } from '../../lib/public-destination.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * The n8n probe must reach a VALIDATED PUBLIC target before it will POST, and
 * every such target is by definition routable. These tests used 192.0.2.1
 * (TEST-NET-1) as an "unreachable but public" fixture; the pinned dialer now
 * refuses reserved/documentation ranges outright, so the unreachable endpoint
 * is installed through the module's own test seam instead - deterministic,
 * offline, and it no longer spends five seconds per probe on a real timeout.
 * Address classification itself is asserted in integration/ssrf-pinned.test.ts.
 */
const UNREACHABLE_N8N_URL = 'http://n8n-unreachable.example.test/n8n-hook';
const UNREACHABLE_N8N_ADDRESS = '93.184.216.34'; // a public address, never actually dialled
function unreachableN8nTransport(): () => void {
  __setPinnedTransportForTests({
    resolver: async () => [{ address: UNREACHABLE_N8N_ADDRESS, family: 4 }],
    connect: async () => ({ peerAddress: UNREACHABLE_N8N_ADDRESS, response: new Response('', { status: 502 }) }),
  });
  return () => __setPinnedTransportForTests(null);
}

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = () => bearer('Operator');
const uid = () => Math.random().toString(36).slice(2, 8);

function saveEnv(keys: string[]) {
  const saved: Record<string, string | undefined> = {};
  for (const k of keys) saved[k] = process.env[k];
  return saved;
}
function restoreEnv(saved: Record<string, string | undefined>) {
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
}

describe('intel status/kev/refresh are real (never faked)', () => {  it('GET /status counts come from the DB, not hardcoded constants', async () => {
    const r = await request(app).get('/api/v1/intel/status').set('Authorization', op());
    expect(r.status).toBe(200);
    expect(typeof r.body.cveCount).toBe('number');
    expect(typeof r.body.kevCount).toBe('number');
    expect(r.body.kevCount).toBeLessThanOrEqual(r.body.cveCount);
    // The old hardcoded fakes must never reappear.
    expect(r.body.cveCount).not.toBe(234891);
    expect(r.body.kevCount).not.toBe(1123);
    expect(Array.isArray(r.body.sources)).toBe(true);
    if (await isDbAvailable()) {
      expect(r.body.cveCount).toBe(await prisma.vulnerability.count());
      expect(r.body.kevCount).toBe(await prisma.vulnerability.count({ where: { kev: true } }));
    }
  });

  it('GET /kev lists real KEV rows with limit/pagination', async () => {
    const r = await request(app).get('/api/v1/intel/kev?limit=2&offset=0').set('Authorization', op());
    expect(r.status).toBe(200);
    expect(Array.isArray(r.body.kev)).toBe(true);
    expect(r.body.kev.length).toBeLessThanOrEqual(2);
    expect(typeof r.body.total).toBe('number');
    expect(r.body.limit).toBe(2);
    expect(r.body.offset).toBe(0);
    for (const row of r.body.kev) {
      expect(typeof row.cve).toBe('string');
    }
    if (await isDbAvailable()) {
      expect(r.body.total).toBe(await prisma.vulnerability.count({ where: { kev: true } }));
    }
    // No hardcoded 2-row fixture: full list honors limit and total.
    const big = await request(app).get('/api/v1/intel/kev?limit=500').set('Authorization', op());
    expect(big.status).toBe(200);
    expect(big.body.kev.length).toBeLessThanOrEqual(500);
    expect(big.body.total).toBeGreaterThanOrEqual(big.body.kev.length);
  });

  it('POST /refresh is offline-safe: failure keeps old data with { refreshed:false, reason }', async () => {
    const saved = saveEnv(['CISA_KEV_URL']);
    process.env.CISA_KEV_URL = 'http://127.0.0.1:9/unreachable-kev.json';
    try {
      const before = await request(app).get('/api/v1/intel/status').set('Authorization', op());
      const r = await request(app).post('/api/v1/intel/refresh').set('Authorization', op()).send({});
      expect(r.status).toBe(200);
      expect(r.body.refreshed).toBe(false);
      expect(typeof r.body.reason).toBe('string');
      expect(r.body.reason.length).toBeGreaterThan(0);
      // Old data kept: counts still real and unchanged.
      expect(r.body.status.cveCount).toBe(before.body.cveCount);
      expect(r.body.status.kevCount).toBe(before.body.kevCount);
    } finally {
      restoreEnv(saved);
    }
  });
});

describe('integration honesty: stubs labeled, never fake-connected', () => {
  it('seeded demo webhooks are labeled demo and report dispatch truthfully', async () => {
    const list = await request(app).get('/api/v1/integrations/webhooks').set('Authorization', op());
    expect(list.status).toBe(200);
    const seed = (list.body.webhooks || []).find((w: any) => w.id === 'wh_001');
    expect(seed?.demo).toBe(true);
    const t = await request(app).post('/api/v1/integrations/webhooks/wh_001/test').set('Authorization', op()).send({});
    expect(t.status).toBe(200);
    expect(t.body.demo).toBe(true);
    expect(typeof t.body.delivered).toBe('boolean');
    expect(typeof t.body.stub).toBe('boolean');
    expect(typeof t.body.message).toBe('string');
  });

  it('GET /siem/test and /ticketing/test admit when nothing is configured', async () => {
    const saved = saveEnv(['WAZUH_URL', 'SIEM_URL', 'JIRA_URL', 'GLPI_URL']);
    delete process.env.WAZUH_URL;
    delete process.env.SIEM_URL;
    delete process.env.JIRA_URL;
    delete process.env.GLPI_URL;
    try {
      const siem = await request(app).get('/api/v1/integrations/siem/test').set('Authorization', op());
      expect(siem.status).toBe(200);
      expect(siem.body.stub).toBe(true);
      expect(typeof siem.body.message).toBe('string');
      expect(siem.body.siem).not.toBe('connected');
      const tick = await request(app).get('/api/v1/integrations/ticketing/test').set('Authorization', op());
      expect(tick.status).toBe(200);
      expect(tick.body.stub).toBe(true);
      expect(typeof tick.body.message).toBe('string');
    } finally {
      restoreEnv(saved);
    }
  });

  it('GET /:provider/test carries stub:true + plain-English message when unconfigured', async () => {
    const saved = saveEnv(['GVM_HOST', 'GREENBONE_URL', 'WAZUH_URL', 'SIEM_URL', 'TACTICAL_URL', 'GRAFANA_URL', 'OCS_URL', 'GLPI_URL']);
    delete process.env.GVM_HOST;
    delete process.env.GREENBONE_URL;
    delete process.env.WAZUH_URL;
    delete process.env.SIEM_URL;
    try {
      const g = await request(app).get('/api/v1/integrations/greenbone/test').set('Authorization', op());
      expect(g.body.stub).toBe(true);
      expect(typeof g.body.message).toBe('string');
      const w = await request(app).get('/api/v1/integrations/wazuh/test').set('Authorization', op());
      expect(w.body.stub).toBe(true);
      expect(typeof w.body.message).toBe('string');
    } finally {
      restoreEnv(saved);
    }
  });

  it('POST /n8n/test sends a labeled synthetic probe without findingId, 404s unknown findingId', async () => {
    const saved = saveEnv(['N8N_WEBHOOK_URL']);
    delete process.env.N8N_WEBHOOK_URL;
    const restoreTransport = unreachableN8nTransport();
    try {
      const noUrl = await request(app).post('/api/v1/integrations/n8n/test').set('Authorization', op()).send({});
      expect(noUrl.status).toBe(400);
      // H3 SSRF guard: loopback targets are refused before any fetch.
      const blocked = await request(app).post('/api/v1/integrations/n8n/test').set('Authorization', op()).send({ url: 'http://127.0.0.1:9/n8n-hook' });
      expect(blocked.status).toBe(400);
      expect(blocked.body.code).toBe('PRIVATE_TARGET');
      // A validated public target that is unreachable → deterministic offline
      // behavior, synthetic probe path, delivered honestly false.
      const probe = await request(app).post('/api/v1/integrations/n8n/test').set('Authorization', op()).send({ url: UNREACHABLE_N8N_URL });
      expect(probe.status).toBe(200);
      expect(probe.body.synthetic).toBe(true);
      expect(probe.body.findingId).toBeNull();
      expect(probe.body.delivered).toBe(false);
      const badId = await request(app).post('/api/v1/integrations/n8n/test').set('Authorization', op()).send({ url: UNREACHABLE_N8N_URL, findingId: 'find_nope_xyz' });
      expect(badId.status).toBe(404);
    } finally {
      restoreTransport();
      restoreEnv(saved);
    }
  }, 25000);

  it('POST /n8n/test with a real findingId uses the real finding', async () => {
    // `requireDb`, NOT `if (!(await isDbAvailable())) return;` - and this site is
    // one of three the silent-skip ratchet CANNOT COUNT, which is why it survived
    // every wave that drove the baseline down. The two spellings here differ only
    // in where the probe result is bound, and the detector's classification puts
    // this shape outside what it walks, so a skip here was invisible to the
    // instrument whose whole job is to notice skips.
    //
    // And the cost of the old form is not theoretical: `isDbAvailable()` returns
    // false for BOTH "DATABASE_URL is unset" and "`SELECT 1` threw" - typically
    // SQLite reporting "database is locked" under contention. So the old line made
    // a CONTENDED database indistinguishable from a broken environment, and this
    // case returned having asserted nothing. `requireDb` distinguishes them and
    // retries the transient one three times before concluding anything.
    await requireDb('modules/intel/honesty.test.ts: POST /n8n/test with a real findingId');
    const saved = saveEnv(['N8N_WEBHOOK_URL']);
    delete process.env.N8N_WEBHOOK_URL;
    const restoreTransport = unreachableN8nTransport();
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid().toUpperCase().slice(0, 5);
    const cve = `CVE-2099-08${tag}`.slice(0, 14);
    const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 8.8, kev: false, description: 'n8n honesty test', aliases: 'n8ntestpkg' } as any });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_n8n_' + uid(), tenantId: tenant.id, hostname: 'n8n-host-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    const finding: any = await prisma.finding.create({
      data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 70, slaDue: new Date(Date.now() + 86400000), evidenceJson: JSON.stringify({ test: true }) } as any,
    });
    try {
      const r = await request(app).post('/api/v1/integrations/n8n/test').set('Authorization', op()).send({ url: UNREACHABLE_N8N_URL, findingId: finding.id });
      expect(r.status).toBe(200);
      expect(r.body.synthetic).toBe(false);
      expect(r.body.findingId).toBe(finding.id);
    } finally {
      restoreTransport();
      restoreEnv(saved);
      await prisma.finding.delete({ where: { id: finding.id } }).catch(() => {});
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
      await prisma.vulnerability.delete({ where: { id: vuln.id } }).catch(() => {});
    }
  }, 25000);
});
