/**
 * The trivy engine "update available" badge must describe the mirror that is
 * THERE, not one an operator has already acted on.
 *
 * THE DEFECT. `GET /settings/trivy` answered `updateAvailable: !!updateInfo`,
 * where `updateInfo` is the persisted `trivy_update_available` row. That row was
 * write-only: `checkTrivyRelease()` wrote it when an update WAS available and
 * never retracted it. So it was a latch, not a fact, and it latched on forever.
 * Measured on 2026-10-04, with staged and latest BOTH 0.75.0, the console
 * rendered `0.75.0 - 0.75.0` under an "update available" chip: an arrow from a
 * version to itself, which is the tell. The row still read
 * `{"latest":"0.75.0","staged":"0.74.0"}` from two days earlier.
 *
 * WHY A TEST WAS MISSING. `checkTrivyRelease` computes the flag CORRECTLY
 * (`compareSemver(latest, staged) > 0`) and always did. The bug was entirely in
 * how the read derived its answer, and no test covered that derivation - so the
 * one piece of logic nobody reviewed was the one that was wrong.
 *
 * WHAT IS ASSERTED. The comparison is made against the LIVE mirror (the staged
 * `trivy-meta.json` the console actually serves), through the one canonical
 * `compareVersions(..., 'npm')`. Comparing the row's own `staged` would not be
 * safe: that field is a snapshot of a mirror that has since moved, which is
 * exactly how this shipped broken.
 *
 * THE STALE ROW IS STAGED, NOT ASSUMED. Every case below writes the row that was
 * really in the database when this was found, so the test reproduces the report
 * rather than a shape that resembles it.
 *
 * A positive control disarms nothing and, more importantly, proves the route CAN
 * answer `true`: without it, "expect false" would also pass against a route that
 * always says false, and against a route that had stopped reading the row at all
 * for the wrong reason.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import request from 'supertest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer, ensureTestUser, defaultTenantId } from '../../../tests/jwt-test-helper.js';
import { AGENT_MIRROR_TEST_ROOT_ENV, trivyDir } from '../../lib/agent-mirror.js';

// A per-run mirror through the ONE seam, so nothing is staged into the
// operator's agent/dist and the route reads exactly where this file writes.
let mirrorRoot = '';
const previousSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
let auth = '';
beforeAll(async () => {
  mirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-trivy-badge-'));
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = mirrorRoot;
  // The SHARED helper, not a per-file jwt.sign with a defaulted JWT_SECRET: that
  // only ever worked by accident of the gitignored backend/.env, and this file's
  // subject would not exist in the catalogue. ensureTestUser makes the subject
  // real, so a 200 here is a 200 and a 401 is the auth gate rather than a
  // fixture that quietly authenticated nobody.
  const tenantId = await defaultTenantId();
  await ensureTestUser('test-trivy-badge', 'SuperAdmin', { tenantId });
  auth = testBearer('SuperAdmin', tenantId, 'test-trivy-badge');
});
afterAll(() => {
  if (previousSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = previousSeam;
  try { fs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
});

const bearer = () => auth;

const ROW_KEY = 'trivy_update_available';

/** Stage the engine version the console will serve. */
function stageStaged(version: string | null): void {
  fs.mkdirSync(trivyDir(), { recursive: true });
  const p = path.join(trivyDir(), 'trivy-meta.json');
  if (version === null) { fs.rmSync(p, { force: true }); return; }
  fs.writeFileSync(p, JSON.stringify({ version, syncedAt: '2026-10-02T00:00:00.000Z' }));
}

/** Stage the persisted row exactly as it was found in the database. */
async function stageRow(value: unknown): Promise<void> {
  try { await prisma.platformSetting.delete({ where: { key: ROW_KEY } }); } catch { /* absent */ }
  if (value === null) return;
  await prisma.platformSetting.create({ data: { key: ROW_KEY, value: JSON.stringify(value) } });
}

const get = () => request(app).get('/api/v1/settings/trivy').set('Authorization', bearer());

// The payload that was really in the database when this was found: latest 0.75.0,
// staged 0.74.0, seen 2026-10-02 - i.e. an update that was real and has since
// been acted on.
const STALE_ROW = { latest: '0.75.0', staged: '0.74.0', seenAt: '2026-10-02T22:45:41.988Z' };

afterEach(async () => {
  try { await prisma.platformSetting.delete({ where: { key: ROW_KEY } }); } catch { /* absent */ }
  try { fs.rmSync(path.join(trivyDir(), 'trivy-meta.json'), { force: true }); } catch { /* nothing staged */ }
});

describe('the trivy engine update badge follows the mirror, not a latch', () => {
  it('says NO update when the staged engine already IS the latest, despite the stale row', async () => {
    await requireDb('trivy-badge');
    await stageRow(STALE_ROW);
    stageStaged('0.75.0'); // the operator synced; the row was never retracted
    const res = await get();
    expect(res.status).toBe(200);
    // The reported failure, verbatim: staged and latest are the SAME version.
    expect(res.body.stagedVersion).toBe('0.75.0');
    expect(res.body.latest).toBe('0.75.0');
    expect(res.body.updateAvailable).toBe(false);
  });

  it('says update available when latest IS newer than what is staged (positive control)', async () => {
    await requireDb('trivy-badge');
    await stageRow(STALE_ROW);
    stageStaged('0.74.0'); // the row's snapshot is the truth again
    const res = await get();
    expect(res.status).toBe(200);
    expect(res.body.stagedVersion).toBe('0.74.0');
    expect(res.body.latest).toBe('0.75.0');
    // Without this, every "expect false" above would also pass against a route
    // that can only ever answer false.
    expect(res.body.updateAvailable).toBe(true);
  });

  it('never claims an update from a row alone, and orders versions numerically', async () => {
    await requireDb('trivy-badge');
    // 0.9.0 vs 0.10.0 is the ordering a string compare gets wrong.
    await stageRow({ latest: '0.10.0', staged: '0.9.0', seenAt: '2026-10-02T00:00:00.000Z' });
    stageStaged('0.9.0');
    expect((await get()).body.updateAvailable).toBe(true);

    stageStaged('0.10.0');
    const res = await get();
    expect(res.body.updateAvailable).toBe(false);

    // And DOWNGRADE direction: staged newer than latest is not an update.
    await stageRow({ latest: '0.9.0', staged: '0.9.0', seenAt: '2026-10-02T00:00:00.000Z' });
    stageStaged('0.10.0');
    expect((await get()).body.updateAvailable).toBe(false);
  });

  it('reports no update, and names no latest, when no check has ever run', async () => {
    await requireDb('trivy-badge');
    await stageRow(null);
    stageStaged('0.75.0');
    const res = await get();
    expect(res.status).toBe(200);
    expect(res.body.latest).toBeNull();
    expect(res.body.updateAvailable).toBe(false);
    // Still honest about what IS installed.
    expect(res.body.stagedVersion).toBe('0.75.0');
  });

  it('does not claim an update when the mirror has no engine staged at all', async () => {
    await requireDb('trivy-badge');
    // A row whose latest is real, but nothing staged to compare it against:
    // "an update exists" would be unverifiable, so the claim must not be made.
    await stageRow({ latest: '0.75.0', staged: '0.74.0', seenAt: '2026-10-02T00:00:00.000Z' });
    stageStaged(null);
    const res = await get();
    expect(res.status).toBe(200);
    expect(res.body.stagedVersion).toBeNull();
    expect(res.body.updateAvailable).toBe(false);
  });
});