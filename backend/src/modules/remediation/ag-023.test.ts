/**
 * AG-023, RESULT half: a self_update result is a STAGING receipt, and this
 * route must not turn it into a rollout receipt.
 *
 * WHAT WAS ACTUALLY WRONG HERE. `modules/remediation/routes.ts` answered a
 * self_update result with `audit(exitCode === 0 ? 'agent.self_update_succeeded'
 * : 'agent.self_update_failed', ...)`. The exit code is not a rollout verdict:
 * `agent/supervisor/main.go` calls `reportCommandResult` BEFORE
 * `performStagedSwap` and the result payload carries no binary digest, so an
 * agent that downloaded, hash-checked and staged the artifact - and then failed
 * to swap, failed the `-h` health check, or was restored from the backup - still
 * reports exit 0. The platform therefore wrote a GREEN for a host that never
 * swapped, which is the exact operator-facing half of the row.
 *
 * The rule the fix makes the route obey is the one the inventory half already
 * ships: `verified` is the ONLY terminal state and the ONLY one that emits a
 * success event, and it is established by the heartbeat that OBSERVES the
 * expected `agentSha256` (`agent.self_update_verified`). So this route writes the
 * staging receipt it can actually attest, names the receipt that is still
 * outstanding, and reports the rollout state from the SAME exported derivation
 * the heartbeat and the device read use.
 *
 * THE POSITIVE CONTROLS ARE IN HERE, and they are the reason this file exists.
 * Every "no success event" claim below is satisfied just as well by a broken
 * audit path, a dead route, or a platform on which success is simply extinct -
 * so this file first establishes that (a) the route really writes to the chain,
 * in BOTH exit branches, and (b) `agent.self_update_verified` is reachable and
 * IS emitted, by the heartbeat. Only then does it claim the result route never
 * writes a success.
 *
 * WHY THE FIXTURE USES AN arm64 ARTIFACT. `distBinarySha` caches per artifact
 * NAME for 60 seconds, and `backend/src/modules/inventory/ag-023.test.ts` -
 * which the remediation run collects in the same vitest process - stages
 * `vmr-agent-linux-amd64` with different bytes under its own probe root. A
 * shared artifact name would make one file's digest the other file's answer
 * (the "constant fixture value plus a process-global store" trap). arm64 routes
 * to `vmr-agent-linux-arm64`, so the two files cannot collide even if module
 * state were ever shared.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { agentBinaryDir } from '../../lib/agent-mirror.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

const op = testBearer('Operator');
const uid = () => Math.random().toString(36).slice(2, 10);

const STAGED_BYTES = 'vmr-agent-023-staged-bytes';
const EXPECTED_SHA = crypto.createHash('sha256').update(STAGED_BYTES).digest('hex');
const WRONG_SHA = crypto.createHash('sha256').update('some-other-binary').digest('hex');

/** The success event the row reserves for the OBSERVED hash. Nothing else. */
const SUCCESS_EVENT = 'agent.self_update_verified';
/** The event the pre-fix route wrote on a non-terminal receipt. */
const PRE_FIX_SUCCESS_EVENT = 'agent.self_update_succeeded';

let probeRoot = '';
const savedProbeRoot = process.env.VMR_P0_PROBE_ROOT;
const deviceIds: string[] = [];

beforeAll(() => {
  probeRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ag023-rem-'));
  fs.writeFileSync(path.join(probeRoot, 'vmr-agent-linux-arm64'), STAGED_BYTES);
  process.env.VMR_P0_PROBE_ROOT = probeRoot;
  // POSITIVE CONTROL for the whole file: the seam really did move the ONE
  // resolver the rollout derivation reads its expected digest from. If it did
  // not, `expectedSha256` below would be null and `verified` unreachable.
  expect(path.resolve(agentBinaryDir())).toBe(path.resolve(probeRoot));
  expect(fs.existsSync(path.join(agentBinaryDir(), 'vmr-agent-linux-arm64'))).toBe(true);
});

afterAll(async () => {
  if (savedProbeRoot === undefined) delete process.env.VMR_P0_PROBE_ROOT;
  else process.env.VMR_P0_PROBE_ROOT = savedProbeRoot;
  for (const id of deviceIds) {
    try { await prisma.remediationTask.deleteMany({ where: { deviceId: id } }); } catch { /* unique fixture */ }
    try { await prisma.commandNonce.deleteMany({ where: { deviceId: id } }); } catch { /* unique fixture */ }
    try { await prisma.agent.deleteMany({ where: { deviceId: id } }); } catch { /* unique fixture */ }
    try { await prisma.device.deleteMany({ where: { id } }); } catch { /* unique fixture */ }
  }
  try { fs.rmSync(probeRoot, { recursive: true, force: true }); } catch { /* best effort */ }
});

async function makeDevice() {
  await requireDb('AG-023 self_update result receipt');
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) throw new Error('no default tenant - the seed did not run');
  const deviceId = 'dev_ag023r_' + uid();
  await prisma.device.create({
    data: {
      id: deviceId, tenantId: tenant.id, hostname: 'ag023r-' + uid(),
      os: 'Linux', osVersion: '22.04', arch: 'arm64', criticality: 2, group: 'default',
    } as any,
  });
  await prisma.agent.create({
    data: { deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date() } as any,
  });
  deviceIds.push(deviceId);
  return deviceId;
}

/** The id shape `buildSelfUpdateCommand` mints: the ms IS the push instant. */
async function postResult(deviceId: string, exitCode: number, stdout = '') {
  const taskId = `selfupdate-${deviceId}-${Date.now()}`;
  const res = await request(app)
    .post(`/api/v1/remediations/${taskId}/result`)
    .set('Authorization', op)
    .send({ exitCode, stdout });
  return { taskId, res };
}

/**
 * Audit actions recorded against `targetId`, waiting for the append to land.
 *
 * The route's `audit()` helper is deliberately fire-and-forget (`audit(...)` is
 * called without `await`, so a result post is not held open by the audit write),
 * so reading the table the instant the response lands races the writer. Polling
 * is correct here and a bare read is not - but the poll RETURNS EMPTY on
 * timeout rather than skipping, so every caller still has to assert that
 * something arrived, and an empty list fails the case instead of passing it.
 */
async function actionsFor(targetId: string, deadlineMs = 5000): Promise<string[]> {
  const started = Date.now();
  for (;;) {
    const rows = await prisma.auditEvent.findMany({ where: { targetId }, select: { action: true } });
    const actions = rows.map((r: any) => String(r.action));
    if (actions.length > 0) return actions;
    if (Date.now() - started > deadlineMs) return actions;
    await new Promise((r) => setTimeout(r, 25));
  }
}

const selfUpdateCommands = (res: any) =>
  ((res?.body?.commands || []) as any[]).filter((c) => String(c?.action || '').startsWith('self_update'));

describe('AG-023: a self_update RESULT is a staging receipt, never a rollout receipt', () => {
  it('exit 0 records the staging receipt and writes NO success event', async () => {
    const deviceId = await makeDevice();
    const { taskId, res } = await postResult(deviceId, 0, 'self_update staged ok');
    expect(res.status, `result post failed: ${JSON.stringify(res.body).slice(0, 300)}`).toBe(200);

    const actions = await actionsFor(taskId);
    // POSITIVE CONTROL, first: the route really did write to the chain. Without
    // it, every "no success event" below would be satisfied by a dead route.
    expect(
      actions.filter((a) => a.startsWith('agent.self_update_')),
      'the result route wrote nothing at all, so the absence below proves nothing',
    ).toEqual(['agent.self_update_staged']);
    // The pre-fix event is named explicitly: it is the green an operator could
    // read for a host that never swapped.
    expect(actions, 'a staging receipt must not be recorded as a rollout success').not.toContain(PRE_FIX_SUCCESS_EVENT);
    expect(actions, 'the only success event belongs to the observed hash').not.toContain(SUCCESS_EVENT);

    // The response is the second observable, and it says the same thing.
    expect(res.body.ok, 'the protocol ack is kept: a non-2xx makes the agent retry').toBe(true);
    expect(res.body.staged, 'exit 0 attests staging, and that is all it attests').toBe(true);
    expect(res.body.rolloutComplete, 'a staging receipt is never a completed rollout').toBe(false);
    expect(res.body.rolloutObserved, 'the post-restart hash was not observed here').toBe(false);
    expect(res.body.awaited, 'the receipt names the event that IS the success').toBe(SUCCESS_EVENT);
    // The state is the SHARED derivation's answer, not a constant: with a real
    // artifact staged, the route must be able to name the digest it is waiting
    // for. A null here would mean the derivation never ran.
    expect(res.body.expectedSha256, 'the route must derive the digest it awaits').toBe(EXPECTED_SHA);
    expect(String(res.body.note || '').length).toBeGreaterThan(0);

    // ONE derivation, two surfaces: the device read must not answer a different
    // question than the result route did. A platform with a second opinion here
    // is the defect the row is about.
    const read = await request(app).get(`/api/v1/devices/${deviceId}`).set('Authorization', op);
    expect(read.status).toBe(200);
    expect(
      read.body.device.selfUpdate.state,
      'the result route and the device read must report the same rollout state',
    ).toBe(res.body.rolloutState);
  }, 60000);

  it('a non-zero exit records the staging FAILURE, and still no success event', async () => {
    const deviceId = await makeDevice();
    const { taskId, res } = await postResult(deviceId, 1, 'download failed: 404');
    expect(res.status).toBe(200);

    const actions = await actionsFor(taskId);
    // POSITIVE CONTROL for the OTHER branch: the failure branch writes too, so
    // the "no success" claim is about the event name, not about a silent route.
    expect(actions).toContain('agent.self_update_failed');
    expect(actions).not.toContain('agent.self_update_staged');
    expect(actions).not.toContain(PRE_FIX_SUCCESS_EVENT);
    expect(actions).not.toContain(SUCCESS_EVENT);
    expect(res.body.staged).toBe(false);
    expect(res.body.rolloutComplete, 'a failed staging is not a completed rollout either').toBe(false);
  }, 60000);

  it('POSITIVE CONTROL: the success event is reachable, and the heartbeat is what emits it', async () => {
    // The claim under test is "the RESULT route never writes a success". That is
    // also what a platform on which success is extinct would produce, so prove
    // here - on a real device, through the real heartbeat - that the success
    // event exists, is written exactly once, and is written by the observation
    // of the expected digest rather than by any exit code.
    const deviceId = await makeDevice();

    // A diverging binary is pushed. POSITIVE CONTROL: the push really happened,
    // so the "no verified receipt yet" below is a decision and not a dead path.
    const first = await request(app)
      .post(`/api/v1/agents/${deviceId}/heartbeat`)
      .set('Authorization', op)
      .send({ status: 'online', agentSha256: WRONG_SHA });
    expect(first.status, `heartbeat failed: ${JSON.stringify(first.body).slice(0, 300)}`).toBe(200);
    expect(selfUpdateCommands(first).length, 'a diverging binary must be pushed a self_update').toBe(1);
    expect(first.body.selfUpdate.state).toBe('installing');
    expect(first.body.selfUpdate.observed, 'nothing has been observed yet').toBe(false);
    expect(
      await prisma.auditEvent.count({ where: { action: SUCCESS_EVENT, targetId: deviceId } }),
      'a staged download is not a completed rollout',
    ).toBe(0);

    // The process restarts and reports the EXPECTED hash.
    const second = await request(app)
      .post(`/api/v1/agents/${deviceId}/heartbeat`)
      .set('Authorization', op)
      .send({ status: 'online', agentSha256: EXPECTED_SHA });
    expect(second.status).toBe(200);
    expect(second.body.selfUpdate.state, 'the observed hash is the only terminal state').toBe('verified');
    expect(second.body.selfUpdate.observed).toBe(true);
    expect(
      await prisma.auditEvent.count({ where: { action: SUCCESS_EVENT, targetId: deviceId } }),
      'the success event is reachable and IS emitted, so its absence on the result path is a decision',
    ).toBe(1);

    // And the receipt written once per (device, digest), not once per beat.
    await request(app)
      .post(`/api/v1/agents/${deviceId}/heartbeat`)
      .set('Authorization', op)
      .send({ status: 'online', agentSha256: EXPECTED_SHA });
    expect(await prisma.auditEvent.count({ where: { action: SUCCESS_EVENT, targetId: deviceId } })).toBe(1);
  }, 60000);
});
