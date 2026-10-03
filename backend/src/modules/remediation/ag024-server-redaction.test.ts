import { describe, it, expect, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';
import { signCommand } from '../../lib/pki.js';
import { taskIndexFields } from '../../lib/finding-index.js';
import { requireDb } from '../../../tests/require-db.js';
import { TEST_SESSION_VERSION } from '../../../tests/jwt-test-helper.js';

/**
 * AG-024, SERVER half: the platform scrubs what it PERSISTS, not just the agent what it
 * captures.
 *
 * WHY THIS FILE IS THE WHOLE FIX. `backend/src/lib/diagnostic-redaction.ts` shipped in
 * `83cdcd3`, is bounded, is allow-listed, and is pinned against the Go agent in BOTH
 * directions by `agent/supervisor/redaction_contract_test.go` - and had **ZERO production
 * callers**. `git grep` returned the module, its own test, two Go contract comments and
 * `AGENTS.md`, and not one line of `src/modules/**` or `src/worker/**`. The plan that created
 * it (`docs/superpowers/plans/2026-09-24-p1-remediation.md:901`) wired it with a test named
 * "redacts before retaining diagnostics"; the wiring was never done.
 *
 * So the server persisted `String(stdout || '').slice(0, 2000)` from FOUR separate sites,
 * and a safety property looked present because a module existed, was exported and was
 * unit-tested, while the code that actually stored the data did nothing. It is invisible to
 * any test that exercises the agent, because the agent redacts on its own side - the common
 * path genuinely was clean, and the gap was only the shapes the shared vocabulary does not
 * enumerate.
 *
 * WHY THIS DRIVES THE ROUTE AND NOT THE HELPER. A test of `redactDiagnosticStream` would stay
 * green with `redactPersistedStream` never called, which is the inactive-caller failure this
 * repository has already shipped. So every case below posts over HTTP and reads what came back
 * OUT OF THE DATABASE. The unit under test is the persistence boundary.
 *
 * WHY THE LATE-RESULT PATH. It is the one agent-result write that needs no device crypto: the
 * handler admits the write whenever the task is already terminal, so an Operator JWT reaches the
 * real `updateTask` and the real `resultJson` column. That is a genuine persistence boundary,
 * not a test-only seam - and it is one of the four sites the fix replaced.
 */

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
// A SEEDED principal. Since session revocation, `authRequired` reloads the User row behind every
// token, so a subject with no row is refused and a test can no longer invent a principal. The
// catalogue in `tests/setup-test-identities.ts` is the standard set; inventing a subject here is
// what produced a 401 on the first run of this file, which is a probe failing for the wrong reason
// rather than a defect in the thing under test.
const op = () =>
  `Bearer ${jwt.sign(
    { sub: 'diag-op', email: 'diag-op.fixture.test.local', role: 'Operator', tenantId: 't_default', ver: TEST_SESSION_VERSION },
    JWT_SECRET,
    { expiresIn: '1h' },
  )}`;

const SENTINEL = 'AKIA-SENTINEL-9f3c1d2e4f';
const ORDINARY = 'Installing package... Done in 3s from mirror.test';

const created: { task: string; device: string }[] = [];

afterEach(async () => {
  for (const row of created.splice(0)) {
    await prisma.remediationTask.deleteMany({ where: { id: row.task } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: row.device } }).catch(() => {});
  }
});

/** A task already in a TERMINAL status, so a posted result is kept for forensics. */
async function terminalTask(): Promise<string> {
  await requireDb();
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const tag = Math.random().toString(36).slice(2, 9);
  const dev: any = await prisma.device.create({
    data: {
      id: `dev_ag024_${tag}`,
      tenantId: tenant.id,
      hostname: `ag024-${tag}`,
      os: 'Linux',
      osVersion: '22.04',
      arch: 'x64',
      criticality: 2,
      group: 'servers',
    } as any,
  });
  // Field-for-field the shape `cancel.test.ts` uses. `paramsJson` is stringified for sqlite
  // because the two schemas differ there, and the indexed columns come from the ONE
  // derivation rather than being restated - both are rules this repository has been bitten by.
  const params = { pkg: 'openssl', version: '3.0.13' };
  const task: any = await prisma.remediationTask.create({
    data: {
      tenantId: tenant.id,
      deviceId: dev.id,
      action: 'pkg_update',
      paramsJson: (isSqliteUrl() ? JSON.stringify(params) : params) as any,
      ...taskIndexFields(params),
      payloadHash: `ph-${tag}`,
      signature: signCommand(`ph-${tag}`),
      status: 'failed',
      dryRun: false,
    } as any,
  });
  created.push({ task: task.id, device: dev.id });
  return task.id;
}

async function postLateResult(taskId: string, stdout: unknown): Promise<number> {
  const res = await request(app)
    .post(`/api/v1/remediations/${taskId}/result`)
    .set('Authorization', op())
    .send({ exitCode: 0, stdout });
  return res.status;
}

async function storedStdout(taskId: string): Promise<string> {
  const row: any = await prisma.remediationTask.findUnique({ where: { id: taskId } });
  return JSON.stringify(row?.resultJson ?? null);
}

describe('AG-024 server half - the platform scrubs what it persists', () => {
  it('redacts a credential out of the stdout the platform PERSISTS, keeping the ordinary output', async () => {
    const id = await terminalTask();
    const payload = [ORDINARY, `Configuring endpoint... token=${SENTINEL}`, 'finishing'].join('\n');

    // POSITIVE CONTROL, asserted on the INPUT first: if the payload did not actually
    // contain the credential, every "the sentinel is gone" assertion below would be
    // satisfied by a payload that never carried it.
    expect(payload).toContain(SENTINEL);
    expect(payload).toContain('Installing package');
    expect(payload).toContain('mirror.test');

    const status = await postLateResult(id, payload);
    expect(status).toBe(409); // terminal task: kept for forensics, state unchanged

    const stored = await storedStdout(id);

    expect(
      stored,
      `a credential sentinel reached the DATABASE. Stored resultJson: ${stored}`,
    ).not.toContain(SENTINEL);
    // And the control on the OUTPUT: this is a scrub, not a delete. Without this, an
    // implementation that dropped the field entirely would pass the test above.
    expect(stored, 'the whole stdout was dropped, so "redacted" proved nothing').toContain('Installing package');
    expect(stored).toContain('Done in 3s');
    expect(stored).toContain('mirror.test');
  }, 30_000);

  it('REDACTS BEFORE BOUNDING: a PEM key STRADDLING the 2000-byte cap does not survive', async () => {
    const id = await terminalTask();
    // THIS IS THE SHAPE THAT ACTUALLY DISCRIMINATES, and finding it took three attempts.
    //
    // Attempt 1 placed an ASSIGNMENT sentinel entirely inside the cap. Nothing was cut, so the
    // ordering never mattered and the bound-then-redact implementation passed.
    // Attempt 2 moved it to straddle the cap. That version DID cut the value - and passed anyway,
    // because `RE_SECRET_ASSIGNMENT`'s value alternative is `[^\s&,;]+`, which matches a run of
    // ANY length. A truncated `token=AKIA-SENT` is caught exactly as the full one is.
    // Attempt 3 asserted on 8/10/12-character prefixes instead of the whole sentinel, which was
    // a real improvement and STILL passed, for the same reason.
    //
    // The measured answer: `RE_PEM_PRIVATE_KEY` needs its `-----END ... PRIVATE KEY-----`
    // terminator. A PEM cut anywhere before that line matches nothing, so the key body is stored
    // in cleartext. Cutting a 66-byte block at 54, 60 and 65 bytes leaks the body every time.
    const KEY_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ';
    const pem = `-----BEGIN PRIVATE KEY-----\n${KEY_BODY}\n-----END PRIVATE KEY-----`;

    // Position the block so the WINDOW contains the key BODY but not the terminator. Getting this
    // wrong is what made attempts 1-4 pass their own revert: at start=1990 only the ten bytes
    // `-----BEGI` are inside a 2000-byte window, so there is no body to leak and the case is
    // vacuous. The condition that actually discriminates is stated below and ASSERTED, not
    // eyeballed - the two offsets are computed from the block itself.
    const CAP = 2000;
    const bodyEnd = pem.indexOf('\n-----END');            // last byte of the key material
    const startAt = CAP - bodyEnd - 10;                    // terminator lands 10 bytes past the cut
    const prefix = 'x'.repeat(startAt);
    const payload = `${prefix}${pem}`;

    const start = payload.indexOf('-----BEGIN');
    // THE DISCRIMINATING CONDITION, both halves, as assertions.
    expect(
      start + bodyEnd,
      'the key body must be INSIDE the cap, or there is nothing to leak and the case is vacuous',
    ).toBeLessThanOrEqual(CAP);
    expect(
      start + pem.length,
      'the PEM must NOT finish inside the cap, or the whole block is redacted anyway',
    ).toBeGreaterThan(CAP);
    expect(payload).toContain(KEY_BODY); // the control: the key body WAS there

    const status = await postLateResult(id, payload);
    expect(status).toBe(409);

    const stored = await storedStdout(id);
    expect(
      stored,
      `the private key straddled the byte cap and its body reached the database in cleartext, ` +
        `which means the implementation bounds BEFORE it redacts. Stored tail: ` +
        `${JSON.stringify(stored.slice(-120))}`,
    ).not.toContain(KEY_BODY);

    // And the positive control on the OUTPUT, so "the body is gone" cannot be satisfied by an
    // empty field: the ordinary filler must still be there.
    expect(stored, 'the stdout was dropped entirely, so "no key body survived" proves nothing')
      .toContain('xxxx');
  }, 30_000);

  it('a non-string stdout neither throws nor persists the raw object', async () => {
    const id = await terminalTask();
    const status = await postLateResult(id, { nested: `token=${SENTINEL}` });
    expect([200, 400, 409]).toContain(status);
    const stored = await storedStdout(id);
    expect(stored, `a credential inside a non-string payload reached the database: ${stored}`)
      .not.toContain(SENTINEL);
  }, 30_000);

  it('the byte cap still holds, so the fix did not silently uncap what is stored', async () => {
    // A cap nobody checks is not a cap. Without this, "redact first" could have been
    // satisfied by removing the 2000-byte bound entirely, and the stored column would grow
    // without limit - a different absence for the same call site.
    const id = await terminalTask();
    const payload = 'y'.repeat(200_000);
    const status = await postLateResult(id, payload);
    expect(status).toBe(409);
    const row: any = await prisma.remediationTask.findUnique({ where: { id } });
    let parsed: any = {};
    try { parsed = typeof row?.resultJson === 'string' ? JSON.parse(row.resultJson) : (row?.resultJson ?? {}); } catch { /* fall through */ }
    const kept = String(parsed?.lateResult?.stdout ?? '');
    expect(Buffer.byteLength(kept, 'utf8'), 'the 2000-byte cap was not applied').toBeLessThanOrEqual(2000);
  }, 30_000);
});
