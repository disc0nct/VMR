import { afterEach, describe, expect, it, vi } from "vitest";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { simulateEnvelope, isSignedDryRun, MAX_SIMULATION_PLAN_STEPS } from "../../lib/command-envelope.js";
import { triggerAwxJob } from "./awx.js";
import { requireDb } from '../../../tests/require-db.js';

/**
 * AG-002 - signed dry-run semantics.
 *
 * `dryRun` is an OUTER SIGNED field on the command envelope. It is the only
 * thing that can select simulation, and it is selected BEFORE any package
 * manager, downloader, filesystem mutator, service call, process creation, or
 * AWX request happens. A `params` key literally named "dryRun" is ordinary
 * untrusted data: it can neither re-enable execution inside a signed dry run nor
 * manufacture one for a real command.
 *
 * The same value must survive every producer hop: retry, rollback inverse
 * creation, timeout, and result receipt. Otherwise "dry run" is a per-hop
 * accident rather than a signed invariant.
 */

const FAMILIES = [
  "patch_install",
  "pkg_update",
  "software_remove",
  "service_disable",
  "registry_set",
  "firewall_rule",
  "config_hardening",
  "script_run_sandboxed",
  "wua_update",
  "system_reboot",
  "snapshot_create",
  "uninstall_agent",
  "self_update",
];

function envelope(overrides: Record<string, unknown> = {}): any {
  return { version: 1, action: "pkg_update", dryRun: true, params: { name: "fixture" }, artifacts: [], ...overrides };
}

describe("signed dry run: every action family simulates and calls nothing", () => {
  it.each(FAMILIES)("does not execute %s", (action) => {
    const calls: string[] = [];
    const result = simulateEnvelope(envelope({ action }), (name: string) => calls.push(name));
    expect(result).toMatchObject({ resultKind: "dry_run", simulated: true, exitCode: 0 });
    expect(calls).toEqual([]);
  });

  it("cannot be overridden by params.dryRun", () => {
    const result = simulateEnvelope(envelope({ action: "pkg_update", params: { dryRun: false } }), () => {
      throw new Error("executor called");
    });
    expect(result.simulated).toBe(true);
    expect(result.resultKind).toBe("dry_run");
  });

  it("cannot be turned into a dry run by a params key on a real command", () => {
    expect(() => simulateEnvelope(envelope({ dryRun: false, params: { dryRun: true } }), () => undefined)).toThrow();
  });

  it("reads the outer field only, whatever a params key claims", () => {
    expect(isSignedDryRun(envelope({ dryRun: true, params: { dryRun: false } }))).toBe(true);
    expect(isSignedDryRun(envelope({ dryRun: false, params: { dryRun: true } }))).toBe(false);
    expect(isSignedDryRun(envelope({ dryRun: "true", params: {} }))).toBe(false);
    // No outer field at all: a params key is not a substitute for it.
    expect(isSignedDryRun({ version: 1, action: "pkg_update", params: { dryRun: true }, artifacts: [] })).toBe(false);
    expect(isSignedDryRun(null)).toBe(false);
  });

  it("returns a bounded allow-listed plan that echoes no untrusted param", () => {
    const result = simulateEnvelope(
      envelope({ action: "patch_install", params: { pkg: "attacker-package-<script>", dryRun: false } }),
      () => undefined,
    );
    expect(result.plan.length).toBeGreaterThan(0);
    expect(result.plan.length).toBeLessThanOrEqual(MAX_SIMULATION_PLAN_STEPS);
    expect(JSON.stringify(result.plan)).not.toContain("attacker-package");
    expect(JSON.stringify(result.plan)).not.toContain("<script>");
    for (const step of result.plan) expect(typeof step).toBe("string");
  });

  it("still verifies: simulation never runs for an envelope that does not verify", () => {
    // simulateEnvelope is the dry-run branch of an ALREADY-verified envelope, so
    // a structurally impossible envelope (unlisted action) is refused outright
    // rather than being handed a confident "would have succeeded" plan.
    expect(() => simulateEnvelope(envelope({ action: "definitely_not_an_action" }), () => undefined)).toThrow();
  });
});

describe("signed dry run: AWX launch", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    delete process.env.AWX_URL;
    delete process.env.AWX_TOKEN;
    delete process.env.AWX_TEMPLATE_ID;
  });

  it("returns a local dry-run result with no network request and no job id", async () => {
    process.env.AWX_URL = "https://awx.example";
    process.env.AWX_TOKEN = "test-token";
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ job: 77 }), { status: 201 }));
    vi.stubGlobal("fetch", fetchMock);
    const r: any = await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: { pkg: "fixture-package" }, templateId: 42, dryRun: true });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r).toMatchObject({ resultKind: "dry_run", simulated: true, exitCode: 0, dryRun: true });
    expect(r.jobId).toBe("");
    expect(r.jobIdNumber).toBeNull();
    expect(JSON.stringify(r)).not.toContain("awx.example/api");
  });

  it("does not fall back to the air-gapped stub job id either", async () => {
    delete process.env.AWX_URL;
    const r: any = await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: {}, templateId: 42, dryRun: true });
    expect(r.jobId).toBe("");
    expect(r.jobIdNumber).toBeNull();
    expect(String(r.warning || "")).toMatch(/dry run/i);
  });

  it("refuses to launch when a param claims dryRun:false over a signed dry run", async () => {
    process.env.AWX_URL = "https://awx.example";
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ job: 77 }), { status: 201 }));
    vi.stubGlobal("fetch", fetchMock);
    const r: any = await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: { pkg: "fixture-package", dryRun: false }, templateId: 42, dryRun: true });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.simulated).toBe(true);
  });

  it("still launches a real job when the signed value is not a dry run", async () => {
    process.env.AWX_URL = "https://awx.example";
    process.env.AWX_TOKEN = "test-token";
    let capturedBody: any = {};
    vi.stubGlobal("fetch", vi.fn(async (_input: string | URL, init?: RequestInit) => {
      capturedBody = JSON.parse(String(init?.body || "{}"));
      return new Response(JSON.stringify({ job: 77 }), { status: 201, headers: { "content-type": "application/json" } });
    }));
    const r: any = await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: { pkg: "fixture-package", dryRun: true }, templateId: 42, dryRun: false });
    expect(r.simulated).toBe(false);
    expect(r.jobIdNumber).toBe(77);
    // A params key cannot make the playbook think it is in check mode when the
    // server decided this is a real run.
    expect(capturedBody.extra_vars.dryRun).toBe(false);
  });

  // BE-047: this case used to drive `dispatchToAWX`, the SECOND AWX launch path
  // in `integration/dispatcher.ts`, to show the signed dry run survived "every
  // hop". That function was deleted, so the hop it exercised is gone — and with
  // it the possibility of a launch that ignores the signed value. What is left
  // is asserted instead, on the module's real runtime surface rather than on its
  // text: the integration dispatcher still exports the functions its callers
  // use (so the assertions below cannot pass because the module failed to load),
  // the ONE launch path is still exported and still honours the signed value
  // (the control immediately below re-asserts the dry-run arm of the same
  // function), and the dispatcher no longer offers a launch of its own.
  it("keeps exactly ONE AWX launch path, and the integration dispatcher is not it", async () => {
    process.env.AWX_URL = "https://awx.example";
    process.env.AWX_TOKEN = "test-token";
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ job: 77 }), { status: 201 }));
    vi.stubGlobal("fetch", fetchMock);

    // POSITIVE CONTROL 1 — the dispatcher's live surface is intact. Without these
    // three the absence assertion at the end would be satisfied by a module that
    // simply did not load.
    const mod = (await import("../integration/dispatcher.js")) as Record<string, unknown>;
    expect(typeof mod.dispatch).toBe("function");
    expect(typeof mod.createJiraTicket).toBe("function");
    expect(typeof mod.getDispatchLogs).toBe("function");

    // POSITIVE CONTROL 2 — the surviving launch path still launches, and still
    // refuses to launch for a signed dry run. This is the same function the
    // three AWX doors call, so the capability is not lost with the duplicate.
    const dry: any = await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: { pkg: "fixture-package" }, templateId: 42, dryRun: true });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(dry).toMatchObject({ simulated: true, dryRun: true, resultKind: "dry_run", jobId: "", jobIdNumber: null });
    const real: any = await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: {}, templateId: 42, dryRun: false });
    expect(fetchMock).toHaveBeenCalled();
    expect(real.jobIdNumber).toBe(77);
    expect(real.simulated).toBe(false);

    // The claim. A dispatcher export whose name mentions AWX is a second launch
    // path by definition, and it was the one that answered a not-configured or
    // unreachable launch with a hub log row, a `remediation.awx_dispatched`
    // event and an `awx-error-<timestamp>` job id. There must be none.
    expect(Object.keys(mod).filter((name) => /awx/i.test(name))).toEqual([]);
  });
});

/**
 * Every producer hop must carry the same signed value. A hop that hardcodes
 * `dryRun: false` turns "simulate this" into "do this for real" one step later.
 */
describe("signed dry run: producer hops preserve the value", () => {
  const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
  const uid = () => Math.random().toString(36).slice(2, 8);
  const op = () => `Bearer ${jwt.sign({ sub: "p0-dryrun-user", email: "dryrun@test.local", role: "Operator", tenantId: "t_default" , ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;

  async function makeDevice(tenantId: string) {
    const tag = uid();
    return prisma.device.create({
      data: { id: `dev_dry_${tag}`, tenantId, hostname: `dry-${tag}`, os: "Linux", osVersion: "22.04", arch: "x64", criticality: 2, group: "lab" } as any,
    });
  }

  async function makeTask(deviceId: string, tenantId: string, status: string, dryRun: boolean, params: any) {
    const isSqlite = (process.env.DATABASE_URL || "").startsWith("file:");
    const { signCommand } = await import("../../lib/pki.js");
    const payloadHash = "sha256:" + crypto.createHash("sha256").update(JSON.stringify(params)).digest("hex").slice(0, 16);
    return prisma.remediationTask.create({
      data: {
        tenantId, deviceId, action: "pkg_update",
        paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
        payloadHash, signature: signCommand(payloadHash), status, dryRun,
        resultJson: (isSqlite ? JSON.stringify({ exitCode: 1 }) : { exitCode: 1 }) as any,
        // AG-018: a rollback inverts an OBSERVED pre-execution version, so the
        // fixture carries one (`version`, read from the host's inventory at
        // dispatch). It used to carry `targetVersion: "0.0.1"` instead, which
        // is the REQUESTED target, not a baseline - and the inverse derivation
        // would have read that field as "the version we had before". This
        // fixture change is what makes the row a state the platform can
        // actually produce; the dry-run contract under test is untouched.
        rollbackJson: (isSqlite
          ? JSON.stringify({ preState: { pkg: params.pkg, version: "0.0.1", observed: { source: "device-inventory", observedAt: new Date().toISOString(), pkg: params.pkg, version: "0.0.1", present: true } } })
          : { preState: { pkg: params.pkg, version: "0.0.1", observed: { source: "device-inventory", observedAt: new Date().toISOString(), pkg: params.pkg, version: "0.0.1", present: true } } }) as any,
      } as any,
    });
  }

  it("a retry of a signed dry-run task stays a dry run", async () => {
        await requireDb('dry-run-contract');
    let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } } as any);
    const dev: any = await makeDevice(tenant.id);
    try {
      const failed = await makeTask(dev.id, tenant.id, "failed", true, { pkg: "dry-retry-pkg" });
      const r = await request(app).post(`/api/v1/remediations/${failed.id}/retry`).set("Authorization", op()).send({});
      expect(r.status).toBe(201);
      expect(r.body.task.dryRun).toBe(true);
      const clone: any = await prisma.remediationTask.findUnique({ where: { id: r.body.task.id } });
      expect(clone.dryRun).toBe(true);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });

  it("a rollback inverse of a signed dry-run task stays a dry run", async () => {
        await requireDb('dry-run-contract');
    let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } } as any);
    const dev: any = await makeDevice(tenant.id);
    try {
      const done = await makeTask(dev.id, tenant.id, "success", true, { pkg: "dry-rollback-pkg" });
      const r = await request(app).post(`/api/v1/remediations/${done.id}/rollback`).set("Authorization", op()).send({ reason: "p0 dry run" });
      expect(r.status).toBe(200);
      expect(r.body.rollbackTask.dryRun).toBe(true);
      const inverse: any = await prisma.remediationTask.findUnique({ where: { id: r.body.rollbackTask.id } });
      expect(inverse.dryRun).toBe(true);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });
});
