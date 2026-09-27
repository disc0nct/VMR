import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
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

/**
 * The export-scope fixtures (P2 Task 13). ONE device in the caller's own tenant
 * and ONE in a second tenant of this file's own making, so the bundle's
 * ownership refusal can be exercised without borrowing another suite's rows.
 *
 * `EVT_OTHER_TENANT` is created with a unique name and removed in afterAll, so
 * this file still never deletes the shared `default` tenant (see the note in
 * beforeAll) — the cross-tenant test needs a tenant that is definitely not
 * `default`, and one that is definitely this file's to remove.
 */
const EVT_DEVICE = 'dev_evtest_ok';
const EVT_HOST = 'evtest-ok';
const EVT_OTHER_TENANT = 't_evtest_other';
const EVT_FOREIGN_DEVICE = 'dev_evtest_foreign';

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
      // P2 Task 13: a SECOND tenant, owned by this file, holding one device. The
      // bundle's 404-for-a-foreign-device is a security boundary, so it needs a
      // device that provably belongs to somebody else.
      await prisma.tenant.create({ data: { id: EVT_OTHER_TENANT, name: EVT_OTHER_TENANT } as any });
      await prisma.device.create({ data: { id: EVT_FOREIGN_DEVICE, tenantId: EVT_OTHER_TENANT, hostname: 'evtest-foreign', os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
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
      await prisma.device.deleteMany({ where: { id: { in: ['dev_evtest_ok', EVT_FOREIGN_DEVICE] } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: 'CVE-2099-07701' } }).catch(() => {});
      // Only this file's own second tenant. The shared `default` tenant is NOT
      // removed — see the note in beforeAll.
      await prisma.tenant.deleteMany({ where: { id: EVT_OTHER_TENANT } }).catch(() => {});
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

/* ================================================================== *
 * P2 Task 13 — what an EXPORT contains, and who may ask for it.
 *
 * The report module's two download doors were the ones with the weakest
 * relationship between what they sent and what they had read:
 *
 *   1. `GET /reports/export/csv` ended in TWO fallbacks that were reachable
 *      after a CONFIGURED database had already failed. The first answered with
 *      `vuln/routes`' in-memory array — a different, unscoped dataset — and
 *      the second answered a HEADER-ONLY csv, which opens in every tool as a
 *      fleet with zero findings. This is the EOL page's KEV-tonnage defect one
 *      door over: a file whose contents did not come from the source, with
 *      nothing in the file to suggest it. An operator taking that file to an
 *      audit would be wrong, silently, about a whole fleet.
 *   2. The bundle's scope is a SECURITY boundary and was already enforced
 *      server-side (400 unscoped for a non-SuperAdmin, 404 for a device the
 *      caller does not own). That is pinned here so the console's client-side
 *      mirror of it cannot drift into being the only thing enforcing it.
 *
 * TIMEOUTS. None declared on the tests below, on purpose: measured at 9-42 ms
 * each against vitest's 5 000 ms default (119x margin), so a budget here would
 * be a number with nothing behind it. The two tests in this file that DO
 * declare 30 s declare it because they measured 3 021 ms and 4 325 ms on a
 * five-lane box; see the comments on those.
 * ================================================================== */

describe('the findings CSV export fails CLOSED when the database read fails', () => {
  it('answers 503 with a code, never a header-only file and never the memory arm', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    // POSITIVE CONTROL, and the reason the assertion below is not vacuous: with
    // the real client the same route answers 200 and the tenant's own row is in
    // the bytes. Without this, "the export contains no rows" would also be true
    // of a route that had stopped exporting anything at all.
    const ok = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Operator'));
    expect(ok.status, 'positive control: the export did not work at all').toBe(200);
    expect(ok.headers['content-type']).toMatch(/text\/csv/);
    expect(ok.text).toContain(EVT_HOST);

    // Injected at the call the route actually makes: `prisma.finding.findMany`
    // inside report/routes.ts. (AGENTS.md: `vi.spyOn` does not reach a static
    // ESM import, but both this file and the route resolve the SAME
    // `lib/prisma.js` instance, and the route reads the method at call time.)
    const spy = vi.spyOn(prisma.finding, 'findMany').mockRejectedValueOnce(new Error('injected read failure'));
    let r: request.Response;
    try {
      r = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Operator'));
    } finally {
      spy.mockRestore();
    }

    // UNKNOWN, not zero. The flat error funnel of middleware/errorHandler.
    expect(r.status).toBe(503);
    expect(r.body?.code).toBe('FINDINGS_EXPORT_UNAVAILABLE');
    expect(typeof r.body?.error).toBe('string');
    // The two answers that used to be served as data:
    expect(r.text, 'a failed read was answered with a header-only csv').not.toContain('id,cve,package');
    expect(r.text, 'a failed read was answered with the memory arm rows').not.toContain(EVT_HOST);
    // ...and the response does not LOOK like a file, so nothing on the wire
    // invites a browser to save a JSON error body as `vmr-findings-all.csv`.
    expect(String(r.headers['content-type'])).toMatch(/json/);
    expect(String(r.headers['content-disposition'] || '')).toBe('');
  });

  it('still exports the tenant row once the read works again (the guard is not a blanket refusal)', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const r = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Operator'));
    expect(r.status).toBe(200);
    expect(r.headers['content-type']).toMatch(/text\/csv/);
    expect(r.text).toContain(EVT_HOST);
    // Named for the scope it holds, and carrying no period token: this route
    // takes no `?period=` at all.
    expect(String(r.headers['content-disposition'])).toContain('filename=');
    expect(String(r.headers['content-disposition'])).not.toMatch(/\b(7d|30d|90d)\b/);
  });

  it('refuses Auditor and Viewer, and the refusal is the route not the console', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    for (const role of ['Viewer', 'Auditor'] as const) {
      const r = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer(role));
      expect(r.status, `${role} was served an export`).toBe(403);
    }
    // The client-side gate is a convenience; this is the control.
    const anon = await request(app).get('/api/v1/reports/export/csv');
    expect(anon.status).toBe(401);
  });
});

describe('P1 Task 13: an evidence record becomes visible atomically, or not at all', () => {
  // The measured defect (backend/src/lib/measure-evidence.ts, run in a clean
  // process because EVIDENCE_ROOT is a module-load constant): `storeEvidence`
  // wrote pre.json, post.json and diff.json as three separate `writeFile` calls
  // into the LIVE record directory. A directory holding only pre.json was
  // archived by `getEvidenceBundle` as a complete member of that device's
  // evidence - `truncated: false`, no incompleteness marker - while
  // `getEvidenceDiff` for the SAME finding answered `null`, which the console
  // reads identically to "this device has produced no evidence". Two readers of
  // one directory disagreed about whether the record existed.
  const tag = Math.random().toString(36).slice(2, 8);
  const DEVICE = `dev_p1t13_ev_${tag}`;

  /**
   * Imported inside each body, not at describe-collection time: EVIDENCE_ROOT is
   * a MODULE-LOAD constant, and the dynamic `import('../../main.js')` in
   * beforeAll is what loads it. A top-level import here would bind the module
   * before the temp root exists, and every case below would be reading and
   * writing the operator's real `backend/data/evidence`.
   */
  async function subject() {
    return {
      ...(await import('./evidence.js')),
      ...(await import('./evidence-publish.js')),
    };
  }

  function record(findingId: string, postJson: any = { a: 2 }) {
    // `preHash`/`postHash` are required by the type but DERIVED by
    // `storeEvidence` when empty, which is the path this file exercises: an
    // agent that supplies no hash gets one computed from its own bytes.
    return { deviceId: DEVICE, findingId, preHash: '', postHash: '', preJson: { a: 1 }, postJson, createdAt: new Date().toISOString() } as any;
  }

  /**
   * Entry names out of the archive's CENTRAL DIRECTORY.
   *
   * Not a walk of local file headers: the archiver deflates, so the local
   * headers are followed by compressed data whose length is not in the header
   * and the offsets cannot be stepped. The central directory is where the
   * authoritative name list lives, and an archive with a corrupt one is a
   * failure rather than an empty list.
   */
  function zipEntryNames(bytes: Buffer): string[] {
    const eocd = bytes.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    if (eocd < 0) throw new Error('ZIP_EOCD_MISSING');
    const count = bytes.readUInt16LE(eocd + 10);
    let offset = bytes.readUInt32LE(eocd + 16);
    const names: string[] = [];
    for (let index = 0; index < count; index += 1) {
      if (bytes.readUInt32LE(offset) !== 0x02014b50) throw new Error('ZIP_CENTRAL_DIRECTORY_INVALID');
      const nameLength = bytes.readUInt16LE(offset + 28);
      const extraLength = bytes.readUInt16LE(offset + 30);
      const commentLength = bytes.readUInt16LE(offset + 32);
      names.push(bytes.subarray(offset + 46, offset + 46 + nameLength).toString('utf8'));
      offset += 46 + nameLength + extraLength + commentLength;
    }
    return names;
  }

  it('a complete store is published atomically, is reported as such, and is readable by BOTH readers', async () => {
    const { storeEvidence, getEvidenceDiff, getEvidenceBundle } = await subject();
    const stored: any = await storeEvidence(record('f_complete'));
    expect(stored.stored).toBe(true);
    // The durability answer is REPORTED, not assumed: the old code returned
    // `stored: true` whether or not the S3 upload had happened.
    expect(stored.durable).toBe('local-only');
    expect(stored.publication).toBe('atomic');
    // All three files, and the readers agree the record exists.
    for (const name of ['pre.json', 'post.json', 'diff.json']) {
      expect(fs.existsSync(path.join(evidenceRoot, DEVICE, 'f_complete', name)), `${name} is missing from a published record`).toBe(true);
    }
    const diff: any = await getEvidenceDiff(DEVICE, 'f_complete');
    expect(diff, 'getEvidenceDiff cannot see a record that was just published').toBeTruthy();
    expect(diff.changed).toBe(true);
    const bundle = await getEvidenceBundle(DEVICE);
    expect(bundle.matched).toBe(3);
    expect(bundle.truncated, 'a complete record was reported as truncated').toBe(false);
  });

  it('a half-written record is never visible: a crash before publication leaves an ABSENT record, not a partial one', async () => {
    const { getEvidenceDiff, getEvidenceBundle, EVIDENCE_STAGING_PREFIX, isEvidenceStagingName } = await subject();
    // Reproduce the interruption exactly: the staging directory exists with a
    // pre.json in it and the rename never happened.
    fs.mkdirSync(path.join(evidenceRoot, DEVICE), { recursive: true });
    const staged = path.join(evidenceRoot, DEVICE, `${EVIDENCE_STAGING_PREFIX}f_crash-deadowner`);
    fs.mkdirSync(staged, { recursive: true });
    fs.writeFileSync(path.join(staged, 'pre.json'), '{"a":1}', 'utf8');
    // POSITIVE CONTROL that the marker test below is not matching everything:
    // a real finding directory is NOT staging, and a staging directory IS.
    expect(isEvidenceStagingName(path.basename(staged))).toBe(true);
    expect(isEvidenceStagingName('f_real')).toBe(false);

    // (a) The diff reader: an absent record, which the console renders as "no
    // evidence" - an honest answer, unlike a partial one.
    expect(await getEvidenceDiff(DEVICE, 'f_crash'), 'a record that was never published is readable').toBeNull();

    // (b) The bundle walk: a record mid-publication contributes NOTHING. Before
    // this change the walk descended into the live record directory and archived
    // whatever regular file it found there.
    const bundle = await getEvidenceBundle(DEVICE);
    const names = zipEntryNames(bundle.zip);
    expect(names.filter((n) => n.includes('f_crash')), 'a record mid-publication was archived as evidence').toEqual([]);
    // The complete record from the first case is still there: the walk skipped
    // the staging directory and nothing else, so this is a filter and not an
    // empty archive.
    expect(names.filter((n) => n.includes('f_complete')).length).toBe(3);
    expect(bundle.truncated).toBe(false);
  });

  it('re-publishing the same finding replaces it whole, and never leaves two readers disagreeing', async () => {
    const { storeEvidence, getEvidenceDiff, EVIDENCE_STAGING_PREFIX } = await subject();
    // `rename` over an existing directory fails on both providers, so a second
    // store of the same finding takes the retire-then-rename path. The property
    // that matters is the one a reader observes: whatever it sees is a COMPLETE
    // record, and both readers see the same one.
    await storeEvidence(record('f_republish', { a: 2 }));
    const first: any = await getEvidenceDiff(DEVICE, 'f_republish');
    expect(first.postHash).toBeTruthy();
    const second: any = await storeEvidence(record('f_republish', { a: 3 }));
    expect(second.stored).toBe(true);
    expect(second.publication).toBe('atomic');
    const diff: any = await getEvidenceDiff(DEVICE, 'f_republish');
    expect(diff, 'the re-published record is not readable').toBeTruthy();
    expect(diff.postJson).toEqual({ a: 3 });
    // The pre.json on disk is the NEW one, so the directory was replaced rather
    // than merged - which is the "whole or not at all" property.
    expect(JSON.parse(fs.readFileSync(path.join(evidenceRoot, DEVICE, 'f_republish', 'pre.json'), 'utf8'))).toEqual({ a: 1 });
    expect(JSON.parse(fs.readFileSync(path.join(evidenceRoot, DEVICE, 'f_republish', 'post.json'), 'utf8'))).toEqual({ a: 3 });
    expect(first.postHash).not.toBe(diff.postHash);
    // And no retired copy was left behind under the staging prefix.
    const deviceDir = path.join(evidenceRoot, DEVICE);
    const leftovers = fs.readdirSync(deviceDir).filter((n) => n.startsWith(`${EVIDENCE_STAGING_PREFIX}retired-`));
    expect(leftovers, 'a retired record was left on disk').toEqual([]);
  });

  it('a publication that cannot happen throws instead of leaving a half-written record behind', async () => {
    const { EVIDENCE_STAGING_PREFIX, publishStagedDirectory } = await subject();
    // The staged path is a FILE, so publishing it as a directory must fail. The
    // honest outcome is a throw with no leftover - not a `stored: true` over a
    // directory holding one of three files.
    const deviceDir = path.join(evidenceRoot, DEVICE);
    const blocked = path.join(deviceDir, `${EVIDENCE_STAGING_PREFIX}f_blocked`);
    fs.mkdirSync(deviceDir, { recursive: true });
    fs.writeFileSync(blocked, 'not a directory', 'utf8');
    const failure = await publishStagedDirectory(blocked, path.join(deviceDir, 'f_blocked_final')).then(() => null, (e: unknown) => e);
    expect(failure, 'publishing a file as a directory reported success').toBeTruthy();
    expect(fs.existsSync(path.join(deviceDir, 'f_blocked_final')), 'a failed publication left a record behind').toBe(false);
    fs.rmSync(blocked, { force: true });
  });
});

describe('the evidence bundle is scoped server-side, not only in the console', () => {
  it('refuses an unscoped bundle for every role but SuperAdmin', async () => {
    for (const role of ['Viewer', 'Auditor', 'Analyst', 'Operator', 'TenantAdmin'] as const) {
      const r = await request(app).get('/api/v1/reports/evidence/bundle.zip').set('Authorization', bearer(role));
      expect(r.status, `${role} received the whole platform's evidence`).toBe(400);
      expect(r.body?.code).toBe('VALIDATION');
    }
  });

  it('refuses a device in another tenant as NOT FOUND, and serves the caller its own', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    // POSITIVE CONTROL: the caller's OWN device is served, so the 404 below is
    // about ownership and not about the route refusing everything.
    const mine = await request(app)
      .get(`/api/v1/reports/evidence/bundle.zip?deviceId=${EVT_DEVICE}`)
      .set('Authorization', bearer('Auditor'));
    expect(mine.status, 'an auditor could not pull its own device bundle').toBe(200);
    expect(mine.headers['content-type']).toMatch(/application\/zip/);
    // ...and the integrity header the console prints inline is really there.
    expect(String(mine.headers['x-bundle-sha256'] || '')).toMatch(/^[0-9a-f]{64}$/);

    const foreign = await request(app)
      .get(`/api/v1/reports/evidence/bundle.zip?deviceId=${EVT_FOREIGN_DEVICE}`)
      .set('Authorization', bearer('Auditor'));
    expect(foreign.status, 'a cross-tenant evidence bundle was served').toBe(404);
    // A 404, not an empty zip: "no evidence" and "not yours" must not look alike.
    expect(foreign.headers['content-type'] || '').not.toMatch(/application\/zip/);
  });
});
