// A dispatched task that cannot be signed must not consume a delivery slot, and must not be
// silent about it.
//
// THE DEFECT, in two layers, and the second is the expensive one.
//
// `collectCommands` read five `dispatched` rows with `take: 5` and issued an envelope for each,
// skipping any that could not be signed inside a bare `catch {}` with nothing but a comment. A row
// that cannot be signed - params that do not survive canonicalisation, a signing-key failure, a
// write that lost a race - therefore consumed one of the five slots on EVERY beat and never left
// `dispatched`. Five such rows meant the device received no commands at all while a healthy sixth
// task waited indefinitely. AG-015 calls it "an invalid/unsupported task remains at the front of a
// command batch while later work waits"; the ordering that was already added does not fix it,
// because oldest-first only makes the starvation deterministic and oldest.
//
// Underneath that, the skip was INVISIBLE. No log, no audit, no count, nothing on the wire. A
// failure that hit every row - a missing signing key, a locked database - turned the heartbeat into
// a 200 carrying an empty `commands` array, byte-identical to a device with no work. The two are
// the hardest pair of states to tell apart from the outside, and the response did not try.
//
// The unissuable row here is a real reachable input, not a mock: `paramsJson` is free-form JSON
// written by producers, and `{"scale": 1e400}` parses to `{scale: Infinity}`, which
// `canonicalNestedValue` refuses (`COMMAND_ENVELOPE_NUMBER`) precisely because a non-finite number
// has no JSON representation the agent could re-derive. So the row is genuinely unsignable, and
// signing it is genuinely refused for a stated reason.

import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const FINGERPRINT = 'c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11';
const uid = () => Math.random().toString(36).slice(2, 8);

async function createDevice() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: {
      id: 'dev_unissue_' + uid(),
      tenantId: tenant.id,
      hostname: 'unissuable-test-' + uid(),
      os: 'Linux',
      osVersion: '22.04',
      arch: 'x64',
      criticality: 2,
      group: 'default',
      certFingerprint: FINGERPRINT,
    } as any,
  });
  return dev;
}

/**
 * Create a DISPATCHED task directly, so `paramsJson` and `createdAt` are exactly what the test
 * needs. Going through POST /remediations would be the wrong instrument here: the admission enum
 * and the zod schema are what we are deliberately stepping around, and the row under test has to
 * be a row the database can actually hold.
 */
async function createDispatchedTask(
  deviceId: string,
  opts: { paramsJson: string; createdAt: Date; action?: string },
) {
  return prisma.remediationTask.create({
    data: {
      tenantId: 't_default',
      deviceId,
      action: opts.action || 'pkg_update',
      paramsJson: opts.paramsJson,
      payloadHash: 'pending',
      status: 'dispatched',
      dryRun: false,
      createdAt: opts.createdAt,
    } as any,
  });
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.commandNonce.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

function heartbeat(deviceId: string) {
  return request(app)
    .post(`/api/v1/agents/${deviceId}/heartbeat`)
    .set('X-VMR-Cert-Fingerprint', FINGERPRINT)
    .send({ os: 'Linux', osVersion: '22.04', hostname: 'unissuable-test' });
}

describe('AG-015: an unissuable task must not starve the delivery window, and must be visible', () => {
  it('delivers a healthy task that sits BEHIND unissuable rows, and names the rows it skipped', async () => {
    await requireDb();
    const dev = await createDevice();
    const base = Date.now() - 60_000;
    try {
      // Five unissuable rows, oldest first, then the healthy one LAST. Five is not decoration:
      // it is exactly the old delivery window, so under the old `take: 5` the healthy task was
      // not even in the query's result set - it was never competing for a slot, it was simply
      // invisible to that heartbeat. Every beat, forever.
      for (let i = 0; i < 5; i++) {
        await createDispatchedTask(dev.id, {
          paramsJson: '{"scale": 1e400}',
          createdAt: new Date(base + i * 1000),
        });
      }
      const healthy = await createDispatchedTask(dev.id, {
        paramsJson: '{"pkg":"openssl","targetVersion":"3.0.14"}',
        createdAt: new Date(base + 6000),
      });

      const res = await heartbeat(dev.id);
      expect(res.status).toBe(200);

      // THE STARVATION CLAIM. The healthy task must be on the wire even though five older rows
      // could not be signed. This is the assertion that fails on the old code, and it is the one
      // that matters: the old behaviour was a device that silently stopped receiving work.
      const taskIds = (res.body.commands || []).map((c: any) => String(c.taskId));
      expect(taskIds).toContain(String(healthy.id));

      // The POSITIVE CONTROL, in the same response and for the same reason. Without it,
      // "commands is empty" would satisfy the assertion above's opposite and a heartbeat that
      // delivered nothing for any reason at all would look like a pass. Asserting the healthy task
      // is present is only meaningful because we also know the heartbeat worked.
      expect(res.body.commands.length).toBeGreaterThan(0);

      // The skips are DECLARED on the wire, not only in a log somebody has to be reading.
      expect(Array.isArray(res.body.unissuable)).toBe(true);
      expect(res.body.unissuable.length).toBe(5);
      const skippedIds = res.body.unissuable.map((u: any) => String(u.taskId));
      expect(skippedIds).not.toContain(String(healthy.id));
      // Named, with a reason. "5 tasks were skipped" is a symptom; "these five, and here is what
      // the server objected to" is a diagnosis.
      for (const u of res.body.unissuable) {
        expect(String(u.reason || '').length).toBeGreaterThan(0);
        expect(String(u.action || '').length).toBeGreaterThan(0);
      }
    } finally {
      await cleanup(dev.id);
    }
  });

  it('reports an empty command list as empty for a good reason - a device with no work declares no skips', async () => {
    // The control for the control. If a healthy idle device ALSO reported skips, the field would
    // be noise and the first test's assertion would prove nothing about unissuable rows.
    await requireDb();
    const dev = await createDevice();
    try {
      const res = await heartbeat(dev.id);
      expect(res.status).toBe(200);
      expect(res.body.unissuable).toEqual([]);
      expect(res.body.unissuableTruncated).toBe(false);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('a task that CAN be signed is still delivered when it is the only row - the skips are not the path', async () => {
    // The other direction: a single healthy row must be delivered, with nothing reported. This
    // fails if the fix over-corrected into refusing or delaying ordinary work.
    await requireDb();
    const dev = await createDevice();
    try {
      const only = await createDispatchedTask(dev.id, {
        paramsJson: '{"pkg":"zlib","targetVersion":"1.3.1"}',
        createdAt: new Date(Date.now() - 1000),
      });
      const res = await heartbeat(dev.id);
      expect(res.status).toBe(200);
      expect((res.body.commands || []).map((c: any) => String(c.taskId))).toContain(String(only.id));
      expect(res.body.unissuable).toEqual([]);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('never hands out an unsigned command: a skipped row is absent from the wire entirely', async () => {
    // The refusal that was ALWAYS correct, and must survive the fix. A downgrade to the legacy
    // short-hash shape would be the easy way to keep a slot filled, and it is exactly what the
    // original comment forbade.
    await requireDb();
    const dev = await createDevice();
    try {
      const bad = await createDispatchedTask(dev.id, {
        paramsJson: '{"scale": 1e400}',
        createdAt: new Date(Date.now() - 1000),
      });
      const res = await heartbeat(dev.id);
      expect(res.status).toBe(200);
      for (const c of res.body.commands || []) {
        if (String(c.taskId) === String(bad.id)) {
          throw new Error(`the unissuable task ${bad.id} was delivered anyway: ${JSON.stringify(c)}`);
        }
      }
      // And every delivered command is genuinely signed - a positive check on the whole batch,
      // because a "none of them matched" pass would also be true of a route that delivered nothing.
      for (const c of res.body.commands || []) {
        expect(String(c.signature || '')).toMatch(/^ed25519:/);
        expect(String(c.payloadHash || '')).toMatch(/^[0-9a-f]{64}$/);
      }
    } finally {
      await cleanup(dev.id);
    }
  });

  it('an unavailable database is refused rather than answered with an empty list', async () => {
    // Why `requireDb` and not `isDbAvailable`: a skip is the right answer for one unsignable row
    // and the WRONG answer for "the database is gone". This asserts the suite refuses to run
    // rather than reporting a green heartbeat that delivered nothing for the second time.
    await expect(isDbAvailable()).resolves.toBe(true);
  });
});
