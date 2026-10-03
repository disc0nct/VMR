import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { testBearer } from "../../../tests/jwt-test-helper.js";
import { requireDb } from "../../../tests/require-db.js";

/**
 * AG-015, second claim: command collection has no fair claim/ack order.
 *
 * `collectCommands` (backend/src/modules/inventory/routes.ts) selects the agent's work with
 * `findMany({ where: { deviceId, status: 'dispatched' }, take: 5 })` and, before this change,
 * with NO `orderBy`.
 *
 * Why an unordered window is a defect and not a style question. `take: 5` is a WINDOW, and
 * without an ORDER BY the five rows that come back are whatever the query plan yields. Two
 * consequences follow, and both are invisible from the outside:
 *
 *  1. "Oldest first" is not a property the system has. A task created a minute ago can be served
 *     before one created an hour ago, and which happens can change between two heartbeats with no
 *     change in the data - the row order is not a function of the rows.
 *  2. The window is 5 wide, and a row whose command cannot be issued is SKIPPED rather than
 *     removed (see the `catch` in collectCommands), so it occupies one of the five slots on every
 *     beat while contributing nothing. That is the shape AG-015 describes: work at the front of
 *     the batch while later work waits. With no order there is not even a well-defined front.
 *
 * This test goes through the real HTTP heartbeat rather than calling `collectCommands`, which is
 * private, because "the oldest five are delivered" is only interesting as an end-to-end property.
 *
 * WHAT IT DELIBERATELY DOES NOT CLAIM: that a task which cannot be issued is removed from the
 * queue, or that the server learns why the agent refused it. Both are still true defects and both
 * are recorded against AG-015. The refusal cannot be reported from where the agent makes it - the
 * gate check happens BEFORE signature verification, so reporting it would let forged input mark a
 * real task failed - and the correct fix is to re-check after verification. That is a separate,
 * riskier change and it is filed rather than smuggled in here.
 */
const op = testBearer("Operator");
const uid = () => Math.random().toString(36).slice(2, 10);
// payloadHash is a required column on RemediationTask; the row is re-signed on delivery
// (AG-001), so the stored value here is a placeholder, not the thing under test.
const PLACEHOLDER_HASH = "sha256:" + "a".repeat(64);

let deviceId = "";

async function cleanup() {
  if (!deviceId) return;
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

async function beat() {
  const r = await request(app)
    .post(`/api/v1/agents/${deviceId}/heartbeat`)
    .set("Authorization", op)
    .send({ status: "online" });
  return r;
}

describe("AG-015: the command delivery window is oldest-first, deterministically", () => {
  beforeAll(async () => {
    await requireDb("AG-015 command ordering");
    const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
    if (!tenant) throw new Error("no default tenant - the seed did not run");
    deviceId = "dev_ag015ord_" + uid();
    await prisma.device.create({
      data: {
        id: deviceId, tenantId: tenant.id, hostname: "ag015-" + uid(),
        os: "Linux", osVersion: "12", arch: "x64", criticality: 2, group: "default",
      } as any,
    });
    // The Agent row is created explicitly rather than left to the heartbeat's upsert branch.
    // That branch answers 503 DB_UNAVAILABLE on this fixture, which is a separate question from
    // the one under test; creating the row the way every other heartbeat test does keeps this
    // file measuring the delivery window and nothing else.
    await prisma.agent.create({
      data: { deviceId, version: "0.1.0", status: "active", lastHeartbeat: new Date() } as any,
    });
  });

  afterAll(async () => { await cleanup(); });

  it("delivers the OLDEST dispatched tasks, not an arbitrary five", async () => {
    try {
      // Six rows, created oldest-to-newest with an explicit gap so the ordering cannot be an
      // accident of identical timestamps. The window is 5, so exactly one must be withheld -
      // and it must be the NEWEST, because a withheld older task is a task that can be starved
      // indefinitely by newer work arriving.
      const order: string[] = [];
      const base = Date.now() - 60_000;
      for (let i = 0; i < 6; i++) {
        const id = "cmt_ag015ord_" + uid() + "_" + i;
        order.push(id);
        await prisma.remediationTask.create({
          data: {
            id, tenantId: (await prisma.tenant.findFirst({ where: { name: "default" } }))!.id,
            deviceId, action: "system_reboot",
            paramsJson: JSON.stringify({ delaySeconds: 60, message: "ag015 order " + i }),
            status: "dispatched",
            payloadHash: PLACEHOLDER_HASH,
            createdAt: new Date(base + i * 1000),
            updatedAt: new Date(base + i * 1000),
          } as any,
        });
      }

      const r = await beat();
      expect(r.status, `heartbeat failed: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(200);
      const commands: any[] = Array.isArray(r.body.commands) ? r.body.commands : [];
      const remediation = commands.filter((c) => c && c.taskId && String(c.taskId).startsWith("cmt_ag015ord_"));
      const delivered = remediation.map((c) => String(c.taskId));

      // POSITIVE CONTROL: the commands must actually be there. Without this, "the newest was
      // withheld" would also be satisfied by an empty delivery.
      expect(delivered.length, `expected 5 remediation commands, got ${delivered.length}: ${JSON.stringify(commands.map((c) => c && c.taskId))}`).toBe(5);

      const expected = order.slice(0, 5); // the five OLDEST
      const withheld = order[5];          // the NEWEST
      expect(
        delivered.slice().sort(),
        `delivered set should be the five oldest tasks. delivered=${JSON.stringify(delivered)} oldestFive=${JSON.stringify(expected)}`,
      ).toEqual(expected.slice().sort());
      expect(delivered, `the withheld task must be the NEWEST, not an older one: ${withheld}`).not.toContain(withheld);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
    }
  });

  it("the same data delivers the same order on a REPEAT beat, and a leased task is withheld rather than re-signed", async () => {
    try {
      // A window with no ORDER BY is not a function of its rows: the plan can return them in a
      // different order on the next execution even though nothing changed. Two heartbeats over an
      // unchanged queue must agree, and this is the assertion that would have failed before.
      // AG-022 CHANGED WHAT "agree" MEANS, and this is an honest update rather than a loosened
      // assertion. The old test required the second beat to re-sign the same three commands; that
      // re-signing IS the defect AG-022 files - every `dispatched` row went back on the wire every
      // ~30s, and the only thing stopping a rebooted agent from re-running a reboot or a package
      // removal was its own process-local dedup set. The determinism property is now STRONGER: the
      // second beat is a function of the rows AND the durable attempt journal, and it says which
      // tasks it is holding and on which attempt.
      const base = Date.now() - 60_000;
      const ids: string[] = [];
      for (let i = 0; i < 3; i++) {
        const id = "cmt_ag015rep_" + uid() + "_" + i;
        ids.push(id);
        await prisma.remediationTask.create({
          data: {
            id, tenantId: (await prisma.tenant.findFirst({ where: { name: "default" } }))!.id,
            deviceId, action: "system_reboot",
            paramsJson: JSON.stringify({ delaySeconds: 60, message: "ag015 repeat " + i }),
            status: "dispatched",
            payloadHash: PLACEHOLDER_HASH,
            createdAt: new Date(base + i * 1000),
            updatedAt: new Date(base + i * 1000),
          } as any,
        });
      }
      const firstRes = await beat();
      const first = firstRes.body.commands.map((c: any) => String(c && c.taskId)).filter((x: string) => x.startsWith("cmt_ag015rep_"));
      expect(first.length, "positive control: the repeat fixture must deliver commands").toBe(3);
      expect(first, "and the first beat delivers oldest-first").toEqual(ids);

      const secondRes = await beat();
      const second = secondRes.body.commands.map((c: any) => String(c && c.taskId)).filter((x: string) => x.startsWith("cmt_ag015rep_"));
      expect(second, "a task whose attempt is still open must NOT be re-signed on the next beat").toEqual([]);
      // ...and the decision is DECLARED, not silent: a withheld command and an
      // empty queue are otherwise the same 200 with the same empty array.
      const held = (secondRes.body.suppressed || []).filter((s: any) => String(s.taskId).startsWith("cmt_ag015rep_"));
      expect(held.map((s: any) => String(s.taskId)).sort(), "every held task must be named on the wire").toEqual(ids.slice().sort());
      for (const s of held) {
        expect(Number(s.attempt), "the report names WHICH attempt is open").toBe(1);
        expect(String(s.reason)).toBe("attempt_open");
      }
      // And the lease is a WAIT, not a freeze: once the attempts are resolved the
      // queue drains again, in the same oldest-first order.
      await prisma.commandNonce.updateMany({ where: { taskId: { in: ids } }, data: { consumedAt: new Date() } });
      const third = (await beat()).body.commands.map((c: any) => String(c && c.taskId)).filter((x: string) => x.startsWith("cmt_ag015rep_"));
      expect(third, "a resolved attempt must release the task, and oldest-first still holds").toEqual(ids);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
      try { await prisma.commandNonce.deleteMany({ where: { deviceId } }); } catch {}
    }
  });
});
