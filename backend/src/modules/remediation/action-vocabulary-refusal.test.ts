import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { testBearer } from "../../../tests/jwt-test-helper.js";
import { requireDb } from "../../../tests/require-db.js";

/**
 * AG-038: the server's createSchema accepted an action no agent could execute.
 *
 * `reboot` was a member of the /remediations createSchema enum and appeared in EXACTLY ONE place
 * in the whole repository - that enum. The agent's real gate (`commandAllowedActions` in
 * command_envelope.go) has `system_reboot` and never had `reboot`, and the device page's Reboot
 * button posts `system_reboot`. So nothing dispatched the value and nothing could execute it,
 * which is precisely the condition for a task to be created, dispatched, and then never run.
 *
 * The defect class is the one this repository is worst at: an action whose ABSENCE of outcome is
 * indistinguishable from a slow host. A task that sits in `dispatched` forever tells an operator
 * nothing - not that the spelling was wrong, not that the agent refused it, not that the request
 * should never have been accepted.
 *
 * The fix refuses it at CREATION with a 400. That is the whole point: a loud refusal at the door
 * is strictly better than a silent task that never completes, and it moves the failure from
 * "unbounded" to "immediately visible".
 *
 * `agent/supervisor/action_vocabulary_contract_test.go` is the cross-language guard that FOUND
 * this and now prevents the next spelling. It has to be Go, because a vitest process cannot
 * execute Go - the precedent is `redaction_contract_test.go`.
 *
 * This file is the BACKEND half: it asserts the observable HTTP behaviour, because "the enum does
 * not contain the string" is a claim about source text, and a grep is not evidence.
 */
const op = testBearer("Operator");
const uid = () => Math.random().toString(36).slice(2, 8);

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

async function createDevice() {
  const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  if (!tenant) throw new Error("no default tenant - the seed did not run");
  return prisma.device.create({
    data: {
      id: "dev_ag038_" + uid(), tenantId: tenant.id, hostname: "ag038-" + uid(),
      os: "Windows", osVersion: "11", arch: "x64", criticality: 2, group: "default",
    } as any,
  });
}

function post(deviceId: string, action: string, params: Record<string, unknown> = {}) {
  return request(app)
    .post("/api/v1/remediations")
    .set("Authorization", op)
    .send({ deviceId, action, params });
}

describe("AG-038: an action the agent cannot execute is refused at creation", () => {
  beforeAll(async () => {
    // requireDb, not `if (!(await isDbAvailable())) return;`. A silent skip here would report
    // success having asserted nothing - and the POSITIVE CONTROL below exists precisely so a
    // broken environment cannot masquerade as a correct refusal.
    await requireDb("AG-038 action-vocabulary refusal");
  });

  it("POSITIVE CONTROL: the endpoint accepts an action the agent CAN execute", async () => {
    const dev = await createDevice();
    try {
      const r = await post(dev.id, "system_reboot", { delaySeconds: 60, message: "AG-038 control" });
      // Whatever the downstream policy decides, this must not be a 400 for a bad ENUM. A 4xx here
      // would mean the endpoint is refusing everything, and the refusal assertions below would
      // then pass for entirely the wrong reason.
      expect(r.status, `system_reboot must not be a schema rejection: ${JSON.stringify(r.body)}`).not.toBe(400);
      expect(r.status).toBeLessThan(500);
    } finally {
      await cleanup(dev.id);
    }
  });

  it("refuses action 'reboot' with 400 - the same status class a malformed body gets", async () => {
    const dev = await createDevice();
    try {
      const r = await post(dev.id, "reboot", { delaySeconds: 60 });
      // 400, not 500. A 500 would mean the rejection is an accident of the error funnel rather
      // than a decision, and the operator would see "internal error" for a typo.
      expect(r.status, `expected 400 for an undispatchable action, got ${r.status}: ${JSON.stringify(r.body)}`).toBe(400);
    } finally {
      await cleanup(dev.id);
    }
  });

  it("POSITIVE CONTROL for the negative: the refused action stores NO task", async () => {
    // A 400 from the schema and a 400 from a later policy check are different things, and only
    // one of them means nothing was written. If a task existed, the original silent-hang defect
    // would still be present behind a nicer status code.
    const dev = await createDevice();
    try {
      const r = await post(dev.id, "reboot", { delaySeconds: 60 });
      expect(r.status).toBe(400);
      const count = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      expect(count, 'a refused action must not leave a task behind - the whole defect is the task that exists and never runs').toBe(0);
    } finally {
      await cleanup(dev.id);
    }
  });

  it("the refusal is an ENUM rejection, and it names the action that DOES work", async () => {
    // The discriminator between "this spelling is not an action" and "these parameters are wrong"
    // is the message, not the status: both are 400. `params.*` failures carry code VALIDATION and
    // name a PARAMETER; an enum failure names the ACTION. Without that distinction a test here
    // would pass whenever the endpoint 400'd for any reason at all.
    const dev = await createDevice();
    try {
      const r = await post(dev.id, "reboot", { delaySeconds: 60 });
      expect(r.status).toBe(400);
      const msg = String(r.body.error);
      expect(msg, `expected an enum rejection, got: ${msg}`).toMatch(/Invalid enum value/);
      expect(msg, `the rejection must name the value it refused: ${msg}`).toMatch(/reboot/);
      // Self-explanatory refusal: someone who typed 'reboot' is TOLD that system_reboot exists.
      // A bare "invalid value" would leave them guessing, which is how the spelling appeared in
      // the first place.
      expect(msg, `the refusal should point at the working spelling: ${msg}`).toMatch(/system_reboot/);
    } finally {
      await cleanup(dev.id);
    }
  });

  it("'offline_pkg_install' is enum-valid - it is a PARAM problem at worst, never a spelling one", async () => {
    // The other half of AG-034: this action was executable by the agent and absent from
    // shared/types.ts. If it were not in the enum, the agent's gate would again hold something the
    // server will not accept - the same stranded-task shape, reversed. The probe showed this
    // action demands a pinned targetVersion, so a 400 here is CORRECT; what must not happen is
    // the enum rejection.
    const dev = await createDevice();
    try {
      const r = await post(dev.id, "offline_pkg_install", { pkg: "openssl" });
      const msg = String(r.body.error);
      expect(
        msg,
        `offline_pkg_install must not be an enum rejection: ${r.status} ${msg}`,
      ).not.toMatch(/Invalid enum value/);
    } finally {
      await cleanup(dev.id);
    }
  });
});
