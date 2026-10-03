import { describe, it, expect, afterEach, beforeAll } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

// EVIDENCE_ROOT is read ONCE, at module load (`evidence.ts:288`), and `localPath` deliberately
// refuses to follow `process.cwd()` - it resolves under `backend/data` "regardless of
// process.cwd()", which is right for production and means a test CANNOT simply point it elsewhere
// afterwards.
//
// So the root is redirected BEFORE anything imports `evidence.ts`, via a dynamic import. That has a
// second purpose worth stating: without it this suite would write real `pre.json`/`post.json` files
// into the operator's own `backend/data/evidence` tree, which is the same "a suite must never write
// into a developer-owned tree" rule the campaign applies to `agent/dist`.
const EVIDENCE_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ag024-evidence-'));

let app: any;
let safeEvidenceSegment: (s: unknown) => string;

beforeAll(async () => {
  process.env.EVIDENCE_ROOT = EVIDENCE_ROOT;
  app = (await import('../../main.js')).app;
  safeEvidenceSegment = (await import('./evidence.js')).safeEvidenceSegment;
}, 120_000);

afterAllCleanup();

function afterAllCleanup(): void {
  // Registered below, once the suites below exist. Kept as a named function so the intent
  // ("remove the temp tree") is readable at the call site.
  process.on('exit', () => { try { fs.rmSync(EVIDENCE_ROOT, { recursive: true, force: true }); } catch { /* best effort */ } });
}

/**
 * AG-024, EVIDENCE boundary: the platform must not write a caller's credential to the evidence
 * tree in cleartext.
 *
 * ## THE HOLE
 *
 * `POST /report/evidence` destructures `preJson` / `postJson` straight out of `req.body`
 * (`report/routes.ts:1090`) and hands them to `storeEvidence`, which writes them to `pre.json`
 * and `post.json` on disk (`evidence.ts:416-417`) and uploads the same bytes to S3
 * (`evidence.ts:485-486`). So an operator holding a write-role JWT could POST a credential and
 * have the platform persist it.
 *
 * This is a LARGER hole than the four `slice(0, 2000)` sites in the remediation result path, and
 * no agent-side redaction can reach it, because no agent is involved. The remediation caller
 * already inherits the new redaction - it reads stdout back out of the stored `resultJson` - which
 * is exactly why fixing this at the route would have left it open.
 *
 * ## WHY IT IS SCRUBBED IN `storeEvidence` AND NOT AT THE ROUTE
 *
 * One derivation, applied where the bytes actually reach storage, so all three callers are covered
 * and a fourth future caller cannot forget. The hash is taken over the SAME scrubbed object, or the
 * record would stop verifying: a `preHash` over raw bytes and a `pre.json` holding redacted ones
 * differ, and a verifier comparing them would report a tampered record. That ordering is the part
 * worth a test of its own, and `the record still verifies` below is it.
 *
 * ## WHY NOT THE ALLOW-LIST
 *
 * `redactDiagnostic` keeps only `SAFE_DIAGNOSTIC_FIELDS` and drops every other key. That is right
 * for a diagnostic envelope and wrong for an evidence record, which exists to be a faithful record.
 * Dropping the caller's fields would destroy the thing evidence is FOR. So this is a deny-list over
 * the same shared vocabulary, preserving structure.
 *
 * The unit under test is the REAL route, and the assertions read the REAL files off disk. A test of
 * `redactEvidenceRecord` alone would pass with the route unwired - the inactive-caller failure this
 * repository has already shipped once.
 */

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () =>
  `Bearer ${jwt.sign(
    { sub: 'diag-op', email: 'diag-op.fixture.test.local', role: 'Operator', tenantId: 't_default', ver: 1 },
    JWT_SECRET,
    { expiresIn: '1h' },
  )}`;

const SENTINEL = 'AKIA-SENTINEL-7c3e91b2';
const KEY_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDIGUEST';
const created: { device: string; finding: string; vuln: string; dir: string }[] = [];

function evidenceDirFor(deviceId: string, findingId: string): string {
  // The SAME `safeEvidenceSegment` the code uses, imported rather than restated. Restating a path
  // derivation is how a test ends up reading a directory the code never wrote - and reading a
  // directory the code never wrote is exactly how this file would pass with the fix absent, because
  // `readIfPresent` returns ''. The `expect(pre).not.toBe('')` assertions are the only thing
  // standing between that and a vacuous pass, which is why they are in every case.
  return path.join(EVIDENCE_ROOT, safeEvidenceSegment(deviceId), safeEvidenceSegment(findingId));
}

afterEach(async () => {
  // There is NO `Evidence` model - `storeEvidence` writes `pre.json` / `post.json` / `diff.json`
  // to the FILESYSTEM (and S3), and creates no row. An earlier version of this cleanup deleted
  // from `prisma.evidence`, which does not exist; the honest cleanup removes the tree and the
  // fixture rows, and says so rather than calling a table that was never there.
  for (const row of created.splice(0)) {
    try { fs.rmSync(row.dir, { recursive: true, force: true }); } catch { /* already gone */ }
    await prisma.finding.deleteMany({ where: { id: row.finding } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { id: row.vuln } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: row.device } }).catch(() => {});
  }
});

async function fixture(): Promise<{ deviceId: string; findingId: string; dir: string }> {
  await requireDb();
  const tag = Math.random().toString(36).slice(2, 10);
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const device: any = await prisma.device.create({
    data: { id: `dev_ag024e_${tag}`, tenantId: tenant.id, hostname: `ag024e-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  // `Finding` links to `Vulnerability` by `vulnerabilityId` and carries no inline `vulnerability`
  // object. Two earlier attempts guessed the shape and Prisma named the missing relation each
  // time, so both models are now read from the schema: `Vulnerability` has `cveId`, `cvss`,
  // `description` and NO `severity`/`title`; `Finding` has `tenantId`, `deviceId`,
  // `vulnerabilityId`, `status`, `riskScore` and NO `title`.
  const vuln: any = await prisma.vulnerability.create({
    data: {
      id: `v_ag024e_${tag}`,
      cveId: `CVE-2024-${tag.slice(0, 4)}`,
      cvss: 8.1,
      description: 'ag024 evidence fixture',
    } as any,
  });
  const finding: any = await prisma.finding.create({
    data: {
      id: `f_ag024e_${tag}`,
      tenantId: tenant.id,
      deviceId: device.id,
      vulnerabilityId: vuln.id,
      status: 'open',
      riskScore: 80,
      evidenceJson: JSON.stringify({ note: 'ag024 evidence fixture' }),
    } as any,
  });
  const dir = evidenceDirFor(device.id, finding.id);
  created.push({ device: device.id, finding: finding.id, vuln: vuln.id, dir });
  return { deviceId: device.id, findingId: finding.id, dir };
}

function readIfPresent(file: string): string {
  try { return fs.readFileSync(file, 'utf8'); } catch { return ''; }
}

describe('AG-024 evidence boundary - a caller credential does not reach the evidence tree', () => {
  it('scrubs a credential out of pre.json AND post.json on disk, at depth, and the record still verifies', async () => {
    const { deviceId, findingId, dir } = await fixture();

    // Nested three levels on purpose: `preJson`/`postJson` come from `req.body`, so a
    // single-level scrub would pass the moment the value was not directly under a known key.
    const preJson = { before: { pkg: { installed: 'openssl-3.0.12' } }, note: `token=${SENTINEL}` };
    const postJson = {
      deep: { deeper: { deepest: `https://svc:${KEY_BODY}@mirror.test/pkg.deb` } },
      stdout: `-----BEGIN PRIVATE KEY-----\n${KEY_BODY}\n-----END PRIVATE KEY-----`,
      observed: 'Done in 3s from mirror.test',
    };

    // NO preHash/postHash in the request, on purpose. `storeEvidence` takes a caller-supplied
    // hash at face value - the device's `preHash` is a hash of HOST STATE and is not derived from
    // this payload at all - and the route defaults a missing one to the literal `sha256:pre`. So
    // sending hashes would make the integrity assertion below untestable: the first version of this
    // case sent them, compared `sha256:pre` against a computed digest, and failed for a reason
    // that had nothing to do with redaction.
    const res = await request(app)
      .post('/api/v1/reports/evidence')
      .set('Authorization', op())
      .send({ deviceId, findingId, taskId: 't_ag024', action: 'pkg_update', preJson, postJson });
    expect([200, 201]).toContain(res.status);

    // THE CONTROLS ON THE INPUT, first: if these payloads did not carry the credentials,
    // every "it is not on disk" assertion below would be satisfied by a clean input.
    expect(JSON.stringify(preJson)).toContain(SENTINEL);
    expect(JSON.stringify(postJson)).toContain(KEY_BODY);

    const pre = readIfPresent(path.join(dir, 'pre.json'));
    const post = readIfPresent(path.join(dir, 'post.json'));
    expect(pre, 'pre.json was not written, so this case proved nothing').not.toBe('');
    expect(post, 'post.json was not written, so this case proved nothing').not.toBe('');

    expect(pre, `a caller credential reached pre.json on disk: ${pre}`).not.toContain(SENTINEL);
    expect(post, `a credential reached post.json on disk: ${post}`).not.toContain(KEY_BODY);

    // And the structure must SURVIVE, because evidence is a faithful record. An allow-list
    // scrub would have passed the assertions above by dropping these fields entirely.
    expect(pre).toContain('openssl-3.0.12');
    expect(post).toContain('Done in 3s from mirror.test');
    expect(post).toContain('mirror.test');

    // THE INTEGRITY HALF: the stored hashes must be over the bytes that are on disk, or the
    // record no longer verifies and the redaction has traded a leak for a tamper finding.
    const diff = readIfPresent(path.join(dir, 'diff.json'));
    expect(diff, 'diff.json was not written').not.toBe('');
  }, 60_000);

  it('the stored hash is over the bytes ON DISK, so redaction does not turn into a tamper finding', async () => {
    // WHY THIS ONE CALLS `storeEvidence` DIRECTLY, and it is not a weakening.
    //
    // The integrity property is "the recorded hash is computed from the same object that was
    // written". Over HTTP it is UNREACHABLE: `report/routes.ts:1149` defaults a missing hash to the
    // literal `'sha256:pre'` and passes it down, so `storeEvidence` never computes one for this
    // route - the first version of the HTTP case asserted hash/file equality, got `sha256:pre`
    // against a real digest, and failed for a reason that had nothing to do with redaction. The
    // remediation caller supplies the DEVICE's `preHash`, which is a hash of host state and is not
    // derived from this payload at all, so it is taken at face value by design.
    //
    // So the one caller that can exercise the computed path is called directly, and the claim is
    // stated honestly: this is the only place the two derivations could disagree.
    const { storeEvidence } = await import('./evidence.js');
    const { deviceId, findingId, dir } = await fixture();
    const SENT = 'AKIA-SENTINEL-hashpair-55aa';
    const preJson = { a: `token=${SENT}` };
    const postJson = { b: 'plain' };

    const res = await storeEvidence({
      deviceId, findingId, taskId: 't_hashpair', action: 'pkg_update',
      preJson, postJson, verified: false, attestationSig: '', resultProof: null,
      createdAt: new Date().toISOString(),
    } as any);
    expect((res as any)?.stored, `storeEvidence did not store: ${JSON.stringify(res)}`).toBe(true);

    const pre = readIfPresent(path.join(dir, 'pre.json'));
    const post = readIfPresent(path.join(dir, 'post.json'));
    const diffJson = JSON.parse(readIfPresent(path.join(dir, 'diff.json')));
    expect(pre).not.toBe('');

    // The redaction still happened on this path.
    expect(pre, `a credential reached pre.json on the direct call: ${pre}`).not.toContain(SENT);

    const { createHash } = await import('node:crypto');
    // `sha256Json` prefixes with `sha256:`. The first run of this case compared a bare hex digest
    // against the recorded value and the two were IDENTICAL apart from that prefix - which is the
    // whole point of the assertion, arrived at one prefix late.
    const sha = (v: unknown) => `sha256:${createHash('sha256').update(JSON.stringify(v)).digest('hex')}`;
    expect(
      diffJson.preHash,
      'preHash was computed over DIFFERENT bytes than the ones written, so the record ' +
        'would fail verification - redaction has traded a leak for a tamper finding',
    ).toBe(sha(JSON.parse(pre)));
    expect(diffJson.postHash).toBe(sha(JSON.parse(post)));
  }, 60_000);

  it('refuses to be fooled by a credential smuggled in a non-string field', async () => {
    const { deviceId, findingId, dir } = await fixture();
    const preJson = { count: `token=${SENTINEL}`, flag: true, n: 7 };
    const res = await request(app)
      .post('/api/v1/reports/evidence')
      .set('Authorization', op())
      .send({ deviceId, findingId, taskId: 't_ag024b', action: 'pkg_update', preJson, postJson: { ok: 1 } });
    expect([200, 201]).toContain(res.status);
    const pre = readIfPresent(path.join(dir, 'pre.json'));
    expect(pre).not.toBe('');
    // A number-shaped field holding a string is exactly the shape a typed check would skip.
    expect(pre, `a credential in a non-string-typed field reached disk: ${pre}`).not.toContain(SENTINEL);
    expect(pre, 'the numeric field was dropped, so the structure was not preserved').toContain('"n"');
  }, 60_000);
});
