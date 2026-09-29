/**
 * Task 2 — worker timeout/result race (TDD RED first).
 *
 * 1. An agent success committed after the sweep's snapshot but before its
 *    update must WIN (stale sweep write must not overwrite it as failed).
 * 2. Concurrent sweeps must create at most one retry for the same task.
 *
 * Fixtures use ttr-* ids in the isolated test.db copy (never dev.db).
 */
import { describe, it, expect } from "vitest";
import { prisma } from "../src/lib/prisma.js";
import { isSqliteUrl } from "../src/lib/db.js";
import { requireDb } from "./require-db.js";
import { runTimeoutSweepOnce, __setTaskTimeoutClaimHookForTests, __setTaskTimeoutSweepGuardForTests } from "../src/worker/task-timeouts.js";

const H = 60 * 60 * 1000;
const uid = () => Math.random().toString(36).slice(2, 8);

async function setupRace() {
  let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } as any });
  const tag = uid();
  const dev: any = await prisma.device.create({
    data: { id: "dev_ttr_" + tag, tenantId: tenant.id, hostname: "ttr-" + tag, os: "Linux", osVersion: "22.04", arch: "x64", criticality: 2, group: "default" } as any,
  });
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: `CVE-2099-TTR-${tag}`, cvss: 7.5, kev: false, description: "timeout race probe" } as any,
  });
  const finding: any = await prisma.finding.create({
    data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: "open", riskScore: 50, slaDue: new Date(Date.now() + H), evidenceJson: JSON.stringify({ probe: true }) } as any,
  });
  return { dev, finding, vuln, tag };
}

async function mkOverdueDispatched(dev: any, finding: any, tag: string, agoMs = 2 * H) {
  const t: any = await prisma.remediationTask.create({
    data: { tenantId: dev.tenantId, deviceId: dev.id, findingId: finding.id, action: "pkg_update", paramsJson: JSON.stringify({ pkg: "openssl" }), payloadHash: "ph-" + tag, signature: "sig-" + tag, status: "dispatched" } as any,
  });
  // Backdate past the pkg_update budget (15 min) so the sweep treats it as timed out.
  await prisma.remediationTask.update({ where: { id: t.id }, data: { updatedAt: new Date(Date.now() - agoMs) } as any });
  return t;
}

async function cleanup(dev: any, finding: any, vuln: any) {
  await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
}

describe("task-timeouts race (Task 2)", () => {
  it("intervening agent success wins over timeout sweep", async () => {
    await requireDb("task-timeouts race: agent success");
    const { dev, finding, vuln, tag } = await setupRace();
    try {
      const task = await mkOverdueDispatched(dev, finding, tag);

      // Reproduce the production interleaving deterministically:
      // sweep snapshot (T0) -> agent success commits (T1) -> sweep claim (T2).
      // The delay sits on the sweep's real claim path: the pre-transaction
      // seam fires per snapshotted row after the snapshot and before the
      // tx.remediationTask.updateMany conditional claim opens (the previous
      // revision patched prisma.remediationTask.update, which the sweep never
      // calls, so the ordering was unenforced — false-positive green).
      // Hook entry strictly implies the snapshot already happened (the seam
      // runs per snapshotted row after it), so waiting for it enforces T0.
      let claimEntered = false;
      __setTaskTimeoutClaimHookForTests(async (id: string) => {
        if (id !== task.id) return;
        claimEntered = true;
        await new Promise((r) => setTimeout(r, 500));
      });
      try {
        const sweepP = runTimeoutSweepOnce(Date.now());
        const deadline = Date.now() + 10000;
        while (!claimEntered && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
        expect(claimEntered).toBe(true);
        // Agent success commits after the sweep snapshot, before its claim.
        const okJson: any = { exitCode: 0, stdout: "agent ok", receivedAt: new Date().toISOString() };
        await prisma.remediationTask.update({
          where: { id: task.id },
          data: { status: "success", resultJson: (isSqliteUrl() ? JSON.stringify(okJson) : okJson) as any },
        });
        await sweepP;
      } finally {
        __setTaskTimeoutClaimHookForTests(null);
      }

      const after: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(after?.status).toBe("success");
      // An unclaimed row must produce no retry and no side effects.
      const strays = await prisma.remediationTask.count({ where: { deviceId: dev.id, id: { not: task.id } } });
      expect(strays).toBe(0);
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);

  it("concurrent sweeps create at most one retry", async () => {
    await requireDb("task-timeouts race: concurrent claim");
    const { dev, finding, vuln, tag } = await setupRace();
    try {
      const task = await mkOverdueDispatched(dev, finding, tag);
      // Force a TRUE claim race: guard OFF so both sweeps snapshot and claim
      // in parallel (guard ON would collapse them before any claim runs and
      // the test could not discriminate a plain by-ID update). The pre-claim
      // delay widens the overlap window; exactly one sweep must win.
      __setTaskTimeoutSweepGuardForTests(false);
      __setTaskTimeoutClaimHookForTests(async (id: string) => {
        if (id === task.id) await new Promise((r) => setTimeout(r, 300));
      });
      let a = { timedOut: 0, retried: 0, parked: 0 };
      let b = { timedOut: 0, retried: 0, parked: 0 };
      try {
        [a, b] = await Promise.all([runTimeoutSweepOnce(Date.now()), runTimeoutSweepOnce(Date.now())]);
      } finally {
        __setTaskTimeoutClaimHookForTests(null);
        __setTaskTimeoutSweepGuardForTests(true);
      }
      expect(a.timedOut + b.timedOut).toBe(1);
      const retries = await prisma.remediationTask.count({
        where: { deviceId: dev.id, action: "pkg_update", status: "scheduled", id: { not: task.id } },
      });
      expect(retries).toBe(1);
      const after: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(after?.status).toBe("failed");
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);
});
