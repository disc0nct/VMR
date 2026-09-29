/**
 * AG-023, server half: the self-update ROLLOUT PROTOCOL, and the refusal to
 * call a fleet update finished before the expected hash is OBSERVED.
 *
 * WHAT WAS ACTUALLY WRONG ON THIS SIDE, and it is an ABSENCE rather than a
 * partial implementation. The agent reports its own running binary's sha256 on
 * every heartbeat (`agentSha256`, `main.go`). The heartbeat compared it against
 * the artifact this platform would serve and then THREW IT AWAY: the return
 * value of that comparison was a boolean that said "push or don't", and the two
 * states the row names - "the bytes are on the device" and "the new process is
 * running" - were never separated. The platform recorded `self_update_pushed`
 * and, on the result route, an exit code. Nothing anywhere recorded that a host
 * had actually finished. A device that downloaded, failed the swap and kept
 * running the old binary looked, on this platform, exactly like one that had
 * succeeded.
 *
 * So this test drives the REAL heartbeat with a REAL `agentSha256` and asserts
 * the state the row asks for, the terminal `verified` receipt, and - the part
 * that matters most - that no receipt exists before the hash is observed. The
 * negative claims carry their positive controls in the same case, because
 * "no verified audit row" is also what a heartbeat that delivered nothing at
 * all would produce.
 *
 * WHAT IS DELIBERATELY NOT HERE: the agent half. `performStagedSwap` still
 * returns nothing and `execute` still reports BEFORE the swap, so the platform
 * still records a result derived from a staging receipt. That is
 * `agent/supervisor/main.go` and `modules/remediation/routes.ts`, neither of
 * which this lane owns, and the row is NOT closed on the strength of this file.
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

let probeRoot = '';
const savedProbeRoot = process.env.VMR_P0_PROBE_ROOT;
const deviceIds: string[] = [];

/**
 * One probe root and one artifact for the whole file on purpose: `distBinarySha`
 * caches per artifact NAME for 60 seconds, so a second root with different bytes
 * under the same name would read the first one's digest and every assertion
 * below would be measuring the cache.
 */
beforeAll(async () => {
  probeRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ag023-'));
  fs.writeFileSync(path.join(probeRoot, 'vmr-agent-linux-amd64'), STAGED_BYTES);
  process.env.VMR_P0_PROBE_ROOT = probeRoot;
  // POSITIVE CONTROL for the whole file: the seam really did move the ONE
  // resolver the heartbeat pins its digest from. If it did not, every
  // "expected" digest below would be a digest of nothing and `verified` would
  // be unreachable.
  expect(path.resolve(agentBinaryDir())).toBe(path.resolve(probeRoot));
  expect(fs.existsSync(path.join(agentBinaryDir(), 'vmr-agent-linux-amd64'))).toBe(true);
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
  await requireDb('AG-023 rollout state');
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) throw new Error('no default tenant - the seed did not run');
  const deviceId = 'dev_ag023_' + uid();
  await prisma.device.create({
    data: {
      id: deviceId, tenantId: tenant.id, hostname: 'ag023-' + uid(),
      os: 'Linux', osVersion: '22.04', arch: 'x86_64', criticality: 2, group: 'default',
    } as any,
  });
  await prisma.agent.create({
    data: { deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date() } as any,
  });
  deviceIds.push(deviceId);
  return deviceId;
}

function beat(deviceId: string, agentSha256: string | null) {
  return request(app)
    .post(`/api/v1/agents/${deviceId}/heartbeat`)
    .set('Authorization', op)
    .send(agentSha256 ? { status: 'online', agentSha256 } : { status: 'online' });
}

const selfUpdateCommands = (res: any) =>
  ((res?.body?.commands || []) as any[]).filter((c) => String(c?.action || '').startsWith('self_update'));

describe('AG-023: a fleet rollout is not finished until the expected hash is OBSERVED', () => {
  it('a diverging binary is pushed, then only the observed hash marks it verified - and nothing claims it before', async () => {
    const deviceId = await makeDevice();

    // ---- beat 1: the device reports a binary this platform would NOT serve ----
    const first = await beat(deviceId, WRONG_SHA);
    expect(first.status, `heartbeat failed: ${JSON.stringify(first.body).slice(0, 300)}`).toBe(200);
    // The state must be ON THE WIRE before any of it is asserted, so that a
    // heartbeat with no state at all fails as an assertion rather than as a
    // TypeError three lines later.
    expect(first.body.selfUpdate, 'the rollout state must travel on the heartbeat response').toBeTruthy();
    // POSITIVE CONTROL: the push really happened. Without it, "no verified
    // receipt" below would be satisfied by a heartbeat that never did anything.
    const pushed = selfUpdateCommands(first);
    expect(pushed.length, 'a diverging binary must be pushed a self_update').toBe(1);
    expect(String(pushed[0].params.binarySha256)).toBe(EXPECTED_SHA);
    // The state on the wire is the state the PUSH created, not the state the
    // decision was made from.
    expect(first.body.selfUpdate.state, 'the push moved the rollout out of `staged`').toBe('installing');
    expect(first.body.selfUpdate.observed, 'nothing has been observed yet').toBe(false);
    expect(first.body.selfUpdate.expectedSha256).toBe(EXPECTED_SHA);
    expect(String(first.body.selfUpdate.note).length).toBeGreaterThan(0);
    // The re-push bound is REPORTED while it is being applied.
    expect(Number(first.body.selfUpdate.cooldownRemainingMs)).toBeGreaterThan(0);

    // THE CENTRAL NEGATIVE CLAIM, and it needs the control above to mean
    // anything: a device that has been handed the bytes is NOT verified.
    expect(
      await prisma.auditEvent.count({ where: { action: 'agent.self_update_verified', targetId: deviceId } }),
      'a staged download is not a completed rollout',
    ).toBe(0);

    // ---- beat 2: the device comes back still running the OLD binary ----------
    const second = await beat(deviceId, WRONG_SHA);
    expect(second.status).toBe(200);
    // The cooldown is doing its job, and it says so rather than being silent.
    expect(selfUpdateCommands(second).length, 'the re-push bound must hold').toBe(0);
    expect(second.body.selfUpdate.state, 'still short of the expected hash').toBe('installing');
    expect(second.body.selfUpdate.observed).toBe(false);
    expect(await prisma.auditEvent.count({ where: { action: 'agent.self_update_verified', targetId: deviceId } })).toBe(0);

    // ---- beat 3: the process restarts and reports the EXPECTED hash -----------
    const third = await beat(deviceId, EXPECTED_SHA);
    expect(third.status).toBe(200);
    expect(third.body.selfUpdate.state, 'the observed hash is the only terminal state').toBe('verified');
    expect(third.body.selfUpdate.observed).toBe(true);
    expect(selfUpdateCommands(third).length, 'a verified host is not pushed another update').toBe(0);
    const verified = await prisma.auditEvent.count({ where: { action: 'agent.self_update_verified', targetId: deviceId } });
    expect(verified, 'the post-restart liveness step is recorded, which it never was before').toBe(1);

    // ---- beat 4: the receipt is written ONCE, not once per heartbeat ---------
    const fourth = await beat(deviceId, EXPECTED_SHA);
    expect(fourth.status).toBe(200);
    expect(fourth.body.selfUpdate.state).toBe('verified');
    expect(
      await prisma.auditEvent.count({ where: { action: 'agent.self_update_verified', targetId: deviceId } }),
      'a per-beat duplicate receipt is noise, and a missing one is the defect',
    ).toBe(1);
  }, 60000);

  it('a host that reports NO binary hash is claimed in neither direction', async () => {
    // The `unknown` state. It is here because "no evidence" and "negative
    // evidence" are different, and a rollout protocol that treats a pre-AG-001
    // agent as up to date is the same absence this row is about.
    const deviceId = await makeDevice();
    const res = await beat(deviceId, null);
    expect(res.status).toBe(200);
    expect(res.body.selfUpdate.state).toBe('unknown');
    expect(res.body.selfUpdate.observed).toBe(false);
    expect(selfUpdateCommands(res).length).toBe(0);
    expect(await prisma.auditEvent.count({ where: { action: 'agent.self_update_verified', targetId: deviceId } })).toBe(0);
    // POSITIVE CONTROL for this case: the same device, on the same probe root,
    // IS pushed the moment it reports a hash. So "nothing was pushed" above is
    // a decision about the missing hash, not about a route that never pushes.
    const withHash = await beat(deviceId, WRONG_SHA);
    expect(selfUpdateCommands(withHash).length).toBe(1);
  }, 60000);

  it('restart_pending is visible on the device read: an outstanding push plus no contact since', async () => {
    // `performStagedSwap` leaves the agent's process, so the silence after a
    // push is the swap/restart in progress - and it is the ONLY moment that
    // step is observable, because there is no heartbeat to carry it. Without
    // this, `staged` / `installing` / `verified` would be exposed and
    // `restart_pending` would be a state in a comment.
    const deviceId = await makeDevice();
    const first = await beat(deviceId, WRONG_SHA);
    expect(first.status).toBe(200);
    expect(selfUpdateCommands(first).length, 'positive control: the push is outstanding').toBe(1);
    const afterPush = await prisma.agent.findUnique({ where: { deviceId } });
    expect(afterPush?.lastHeartbeat).toBeTruthy();

    // Still in contact since the push. The device READ cannot say `installing`:
    // it has no hash to compare, because the platform does not persist the
    // agent's reported one, and calling it `installing` would be inferring a
    // state from the ABSENCE of evidence - the exact defect this row is about.
    // It says `unknown`, and `restart_pending` - the one state liveness alone is
    // enough to establish - stays out of reach while the device is talking.
    const live = await request(app).get(`/api/v1/devices/${deviceId}`).set('Authorization', op);
    expect(live.status).toBe(200);
    expect(live.body.device.selfUpdate.state, 'no evidence from a read is `unknown`, never a claim').toBe('unknown');
    expect(live.body.device.selfUpdate.observed, 'a read never observes the post-restart hash').toBe(false);
    // And the heartbeat, which DOES have the evidence, is the positive control:
    // the same device on the same push reports `installing` from its hash.
    const withHash = await beat(deviceId, WRONG_SHA);
    expect(withHash.body.selfUpdate.state).toBe('installing');

    // The device went quiet AFTER it was handed the command - the swap window.
    await prisma.agent.update({
      where: { deviceId },
      data: { lastHeartbeat: new Date(Date.now() - 120_000) },
    });
    const quiet = await request(app).get(`/api/v1/devices/${deviceId}`).set('Authorization', op);
    expect(quiet.status).toBe(200);
    expect(quiet.body.device.selfUpdate.state).toBe('restart_pending');
    expect(quiet.body.device.selfUpdate.observed, 'restart_pending is never a completion').toBe(false);
    expect(quiet.body.device.selfUpdate.pushedAt, 'the read names when the push went out').toBeTruthy();
    expect(Number(quiet.body.device.selfUpdate.cooldownRemainingMs)).toBeGreaterThan(0);
  }, 60000);
});
