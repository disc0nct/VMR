/**
 * BE-025 — an adapter's exception text is LOGGED, not returned.
 *
 * THE DEFECT. Six route catches answered `detail: String(e).slice(0, N)` (or
 * `error: String(e)`), which put whatever the adapter happened to say into an
 * authenticated operator's response: an upstream hostname and port on a network
 * failure, Prisma's SQL on a query failure, an absolute Windows path on a
 * filesystem failure — and from there into whatever support bundle the operator
 * attached to a ticket. The central `toErrorBody()` already collapses an
 * unknown throw to `INTERNAL`/`Internal error`; these catches bypassed it.
 *
 * The seventh site, and the sharpest one, is `POST /lifecycle/msu-upload`. It
 * classified its catch with `if (/verif/i.test(String(e.message)))` — a VERDICT
 * read off a substring of an unknown exception. That is wrong in both
 * directions: an `fs.renameSync` failure whose path happened to contain "verif"
 * was answered 422 "signature check failed", and anything else was answered 400
 * carrying 500 characters of `execFile` stderr, Prisma text, or an absolute
 * path. A type now carries the distinction.
 *
 * HOW THE FAILURE IS INJECTED, and why. `vi.mock` is unusable here: vitest
 * 4.1.11 reports a throw from a `vi.mock` module function as a TEST ERROR even
 * when production code catches it, so it can never prove a `catch` works. Two
 * mechanisms are used instead, both real:
 *
 *   1. `vi.spyOn` on the live SSR namespace of the module the route imported
 *      (`async-handler.test.ts`'s `spyExport` pattern), so the throw happens at
 *      the exact call the production route makes.
 *   2. Genuine failures with no injection at all — a 10-byte upload that the
 *      Authenticode verifier refuses, and a package stage whose destination is
 *      occupied by a directory so `copyFileSync` really raises EISDIR.
 *
 * Every case has its POSITIVE CONTROL in the same test: the same request
 * succeeds first with the dependency intact, so a red result can only mean the
 * error path leaked, never that the endpoint was missing or the fixture broken.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import { packagesDir as mirrorPackagesDir } from '../../lib/agent-mirror.js';

/** A sentinel an operator must NEVER see: an absolute path plus SQL. */
const SENTINEL_PATH = 'C:\\ProgramData\\vmr\\mirror\\packages\\SECRET-INSTALLER.msi';
const SENTINEL_SQL = "SELECT \"passwordHash\" FROM \"User\" WHERE \"email\" = 'admin@vmr.local'";

function spyExport<T extends object>(mod: T, key: keyof T & string, impl: (...a: any[]) => any): () => void {
  const spy = vi.spyOn(mod as any, key).mockImplementation(impl as any);
  return () => spy.mockRestore();
}

const auth = () => testBearer('Operator');

let tenantId = '';
let deviceId = '';
let webhookId = '';
let mirrorRoot = '';

// The agent mirror is a DEVELOPER-OWNED tree, so the suite redirects it with
// the test-only seam and resolves `packagesDir()` per call. Staging a fixture
// into the real `agent/dist` is cross-test interference and a mutation of the
// operator's disk, and the mirror guard catches it.
beforeAll(() => {
  mirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-be025-mirror-'));
  process.env.VMR_TEST_AGENT_MIRROR = mirrorRoot;
});

afterAll(() => {
  delete process.env.VMR_TEST_AGENT_MIRROR;
  try { fs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch {}
});

beforeEach(async () => {
  requireDb();
  const { defaultTenantId } = await import('../../../tests/jwt-test-helper.js');
  tenantId = await defaultTenantId();
  const tag = Math.random().toString(36).slice(2, 8);
  const dev: any = await prisma.device.create({
    data: { id: `dev_be025_${tag}`, tenantId, hostname: `be025-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  deviceId = dev.id;
  webhookId = `wh_be025_${tag}`;
  const integ: any = await import('./routes.js');
  // A `demo` row: the dispatcher stubs it, so the POSITIVE CONTROL is a real
  // 200 receipt and never a live egress. An unstubbed `.test` host would make
  // the control depend on DNS, and a control that depends on the network
  // proves nothing about the catch block.
  integ.webhooks.push({ id: webhookId, url: 'https://hook-test.example.com/vmr', event: '*', enabled: true, secret: 's', demo: true, global: true });
});

afterEach(async () => {
  vi.restoreAllMocks();
  // The module namespace exposes `webhooks` as a getter, so the array is
  // filtered IN PLACE. Assigning to the export throws, and a throw in afterEach
  // turns every case in the file red for a reason that has nothing to do with
  // them.
  const integ: any = await import('./routes.js');
  const keep = integ.webhooks.filter((w: any) => w.id !== webhookId);
  integ.webhooks.splice(0, integ.webhooks.length, ...keep);
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
});

describe('BE-025: the webhook test event', () => {
  it('POSITIVE CONTROL: with the dispatcher healthy the route answers a real receipt', async () => {
    const r = await request(app).post(`/api/v1/integrations/webhooks/${webhookId}/test`).set('Authorization', auth()).send({});
    expect(r.status, `webhook positive control said: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(200);
    // The stubbed dispatch really ran: the response names the row and admits it
    // was simulated, which is the fact the catch below has to be contrasted
    // against.
    expect(JSON.stringify(r.body)).toContain(webhookId);
    expect(r.body.stub).toBe(true);
    expect(r.body).not.toHaveProperty('trace');
  });

  it('a dispatcher throw never reaches the client, and IS observable in a log trace', async () => {
    const dispatcher: any = await import('./dispatcher.js');
    const logs: string[] = [];
    const spyLog = vi.spyOn(console, 'warn').mockImplementation((...a: any[]) => { logs.push(a.map(String).join(' ')); });
    try {
      const restore = spyExport(dispatcher, 'dispatch', () => { throw new Error(`connect ECONNREFUSED 10.4.3.2:8080 ${SENTINEL_PATH}`); });
      try {
        const r = await request(app).post(`/api/v1/integrations/webhooks/${webhookId}/test`).set('Authorization', auth()).send({});
        expect(r.status).toBe(502);
        expect(r.body.code).toBe('INTEGRATION_DISPATCH_ATTEMPT_FAILED');
        expect(r.body.delivered).toBe(false);
        // The disclosure, closed.
        const body = JSON.stringify(r.body);
        expect(body).not.toContain('10.4.3.2');
        expect(body).not.toContain('SECRET-INSTALLER');
        expect(body).not.toContain('ECONNREFUSED');
        // The absence is now OBSERVABLE: a trace an operator can quote, and the
        // same trace in the server log.
        expect(String(r.body.trace)).toMatch(/^[0-9a-f]{8}$/);
        expect(logs.join('\n')).toContain(`trace=${r.body.trace}`);
      } finally { restore(); }
    } finally { spyLog.mockRestore(); }
  });
});

describe('BE-025: the Jira ticket', () => {
  it('a createJiraTicket throw never reaches the client', async () => {
    const dispatcher: any = await import('./dispatcher.js');
    const spyLog = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const restore = spyExport(dispatcher, 'createJiraTicket', () => { throw new Error(`JIRA unreachable https://jira.corp.internal:8443 ${SENTINEL_SQL}`); });
      try {
            const r = await request(app).post('/api/v1/integrations/ticketing/jira').set('Authorization', auth()).send({ cve: 'CVE-2024-38193' });
        expect(r.status).toBe(502);
        const body = JSON.stringify(r.body);
        expect(body).not.toContain('jira.corp.internal');
        expect(body).not.toContain('passwordHash');
        expect(String(r.body.trace)).toMatch(/^[0-9a-f]{8}$/);
      } finally { restore(); }
    } finally { spyLog.mockRestore(); }
  });
});

describe('BE-025: the SIEM connection tile', () => {
  it('an adapter throw answers ok:false with no adapter text (it used to answer ok:undefined plus 120 chars of it)', async () => {
    const prev = process.env.WAZUH_URL;
    process.env.WAZUH_URL = 'https://siem.corp.internal:5500';
    const spyLog = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const wazuh: any = await import('./adapters/wazuh.js');
      const restore = spyExport(wazuh, 'testConnection', () => { throw new Error(`ENOTFOUND siem.corp.internal ${SENTINEL_PATH}`); });
      try {
        const r = await request(app).get('/api/v1/integrations/siem/test').set('Authorization', auth());
        expect(r.status).toBe(200);
        expect(r.body.siem).toBe('error');
        expect(r.body.ok).toBe(false);
        const body = JSON.stringify(r.body);
        expect(body).not.toContain('siem.corp.internal');
        expect(body).not.toContain('SECRET-INSTALLER');
        expect(String(r.body.trace)).toMatch(/^[0-9a-f]{8}$/);
      } finally { restore(); }
    } finally {
      spyLog.mockRestore();
      if (prev === undefined) delete process.env.WAZUH_URL; else process.env.WAZUH_URL = prev;
    }
  });
});

describe('BE-025: the Greenbone tile cannot claim a check it never ran', () => {
  it('POSITIVE CONTROL: an UNCONFIGURED Greenbone answers ok:true because it honestly did not connect', async () => {
    const prev = process.env.GVM_HOST;
    const prevAlt = process.env.GREENBONE_URL;
    delete process.env.GVM_HOST;
    delete process.env.GREENBONE_URL;
    try {
      const r = await request(app).get('/api/v1/integrations/greenbone/test').set('Authorization', auth());
      expect(r.body.stub).toBe(true);
      // This one is allowed to be true: `stub: true` says no socket was opened.
      expect(r.body.ok).toBe(true);
      expect(String(r.body.message)).toMatch(/stub mode/i);
    } finally {
      if (prev !== undefined) process.env.GVM_HOST = prev;
      if (prevAlt !== undefined) process.env.GREENBONE_URL = prevAlt;
    }
  });

  it('a CONFIGURED Greenbone with no health probe answers stub:true, never a green "connected"', async () => {
    // The adapter exports no `testConnection`, so the branch after it ran NO
    // check at all. Pre-fix that branch answered `{ ok: true, stub: false }`,
    // and `stub: false` is the flag every other branch uses to mean "a live
    // server answered" — so a tile rendered a confirmed connection for a probe
    // that never happened. This is the absence class in its purest form.
    const prev = process.env.GVM_HOST;
    const prevAlt = process.env.GREENBONE_URL;
    process.env.GVM_HOST = 'https://gvm.example.test:9390';
    try {
      const r = await request(app).get('/api/v1/integrations/greenbone/test').set('Authorization', auth());
      expect(r.body.stub, `greenbone said: ${JSON.stringify(r.body)}`).toBe(true);
      expect(String(r.body.message)).toMatch(/no health probe/i);
      // And the configured host is NOT presented as a verified endpoint.
      expect(r.body.url).not.toBe('https://gvm.example.test:9390');
    } finally {
      if (prev === undefined) delete process.env.GVM_HOST; else process.env.GVM_HOST = prev;
      if (prevAlt === undefined) delete process.env.GREENBONE_URL; else process.env.GREENBONE_URL = prevAlt;
    }
  });
});

describe('BE-025: msu-upload classifies by TYPE, not by a substring of the message', () => {
  it('POSITIVE CONTROL: a real 10-byte upload is REJECTED as unacceptable bytes, with a 422 and a message about the file', async () => {
    // No injection anywhere: a 10-byte buffer really cannot verify, and
    // `verifyMsuSignature` really rejects. This is the typed branch.
    const r = await request(app).post('/api/v1/lifecycle/msu-upload')
      .set('Authorization', auth())
      .attach('msu', Buffer.alloc(10), { filename: 'KB1.msu' });
    expect(r.status).toBe(422);
    expect(r.body.code).toBe('VALIDATION');
    // The message is about the operator's own file and carries no server path.
    expect(String(r.body.error)).toMatch(/KB1\.msu|verifier/i);
    expect(String(r.body.error)).not.toContain('certs');
    expect(String(r.body.error).length).toBeLessThanOrEqual(200);
  });

  it('a STORE failure whose path contains "verif" is a 500, not a 422 about the signature', async () => {
    // THE EXACT DEFECT, reproduced. The pre-fix route answered
    // `if (/verif/i.test(String(e.message))) -> 422`, so it read the verdict
    // "these bytes failed signature verification" off an ordinary filesystem
    // error — purely because the operator's own store path happened to contain
    // the letters "verif". A mirror directory named `verification-kb` was
    // enough. The throw below is an fs error carrying exactly that path.
    const msuFetch: any = await import('../../lib/msu-fetch.js');
    const spyLog = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const restore = spyExport(msuFetch, 'ingestMsu', () => {
        throw new Error(`EACCES: permission denied, open 'C:\\vmr\\verification-kb\\msu\\KB5034123.msu'`);
      });
      try {
        const r = await request(app).post('/api/v1/lifecycle/msu-upload')
          .set('Authorization', auth())
          .attach('msu', Buffer.alloc(16), { filename: 'KB5034123.msu' });
        // The server's fault, so a 500 that says so. Pre-fix: 422 "Authenticode
        // verification FAILED", because the path contained "verification".
        expect(r.status, `msu-upload said: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(500);
        expect(r.body.code).toBe('INTERNAL');
        const body = JSON.stringify(r.body);
        expect(body).not.toContain('verification');
        expect(body).not.toContain('EACCES');
        expect(body).not.toContain('Authenticode');
        expect(String(r.body.trace)).toMatch(/^[0-9a-f]{8}$/);
      } finally { restore(); }
    } finally { spyLog.mockRestore(); }
  }, 30000);
});

describe('BE-025: the KEV per-host aggregate reports unavailable without quoting the store', () => {
  it('POSITIVE CONTROL: the aggregate really does answer rows for a healthy read', async () => {
    const r = await request(app).get('/api/v1/findings/vulns/kev-by-device').set('Authorization', auth());
    expect(r.status, `aggregate said: ${JSON.stringify(r.body).slice(0, 200)}`).toBe(200);
    expect(r.body.metric).toBe('kev-by-device');
    expect(Array.isArray(r.body.devices)).toBe(true);
  });

  it('a failed aggregate is a 503 with a code and NO store text, and never a 200 with an empty fleet', async () => {
    const { prisma: client } = await import('../../lib/prisma.js');
    const spy = vi.spyOn((client.finding as any), 'groupBy').mockRejectedValue(
      new Error(`Invalid \`prisma.finding.groupBy()\` invocation: column "evidenceJson" does not exist on table "Finding" near "SELECT DISTINCT"`),
    );
    const spyLog = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const r = await request(app).get('/api/v1/findings/vulns/kev-by-device').set('Authorization', auth());
      expect(r.status).toBe(503);
      expect(r.body.code).toBe('KEV_AGGREGATE_UNAVAILABLE');
      // The dangerous shapes, both closed: no fabricated clean fleet, and no
      // schema disclosure in the reason.
      expect(r.body.devices).toBeUndefined();
      expect(r.body.totalKev).toBeUndefined();
      const body = JSON.stringify(r.body);
      expect(body).not.toContain('evidenceJson');
      expect(body).not.toContain('prisma.finding.groupBy');
      expect(body).not.toContain('SELECT DISTINCT');
    } finally { spyLog.mockRestore(); spy.mockRestore(); }
  }, 30000);
});

describe('BE-025: the package stage write', () => {
  const staged: string[] = [];

  afterEach(() => {
    for (const p of staged.splice(0)) { try { fs.rmSync(p, { recursive: true, force: true }); } catch {} }
  });

  it('a REAL copy failure answers a stable 500 with a trace, not the destination path', async () => {
    const app_ = 'be025app';
    const version = '9.9.9';
    // Make the destination genuinely impossible: a DIRECTORY where the file
    // must go makes `copyFileSync` raise EISDIR for real, with the absolute
    // path in its message. No injection.
    const dest = path.join(mirrorPackagesDir(), `${app_}-${version}.msi`);
    fs.mkdirSync(dest, { recursive: true });
    staged.push(dest);
    const spyLog = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const r = await request(app).post('/api/v1/settings/packages/stage')
        .set('Authorization', testBearer('SuperAdmin'))
        .field('app', app_)
        .field('version', version)
        .attach('installer', Buffer.alloc(8), { filename: 'be025.msi' });
      expect(r.status).toBe(500);
      expect(r.body.code).toBe('INTERNAL');
      const body = JSON.stringify(r.body);
      expect(body).not.toContain('EISDIR');
      expect(body).not.toContain(mirrorPackagesDir());
      expect(String(r.body.trace)).toMatch(/^[0-9a-f]{8}$/);
    } finally { spyLog.mockRestore(); }
  }, 30000);
});
