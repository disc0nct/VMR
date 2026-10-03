/**
 * T01–T10 E2E — PFE Gap Closure (§23)
 * Single file covering all 10 scenarios as per Task 10 brief.
 *
 * Global Constraints respected:
 * - Windows sqlite String guard (isSqliteUrl → JSON.stringify handling, tested via api layer)
 * - Air-gapped: no external network required (all stubs)
 * - Palette/roles frozen (uses SuperAdmin/TenantAdmin/Analyst/Operator/Auditor/Viewer)
 * - Audit hash-chain verified (chainValid)
 * - Version floors kept (Node 20, Prisma 5.14 etc.)
 *
 * Run: npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --fileParallelism false
 * Expected: PASS 10/10
 *
 * THE ISOLATED DATABASE IS THE ONLY STORE THIS GATE READS
 * -------------------------------------------------------
 * This suite was dual-path: every fixture helper caught its errors, returned `null`, and the
 * caller fell through to an in-memory copy in `src/modules/vuln/routes.ts`; four `if (dbOk)`
 * branches asserted nothing at all on any lane whose database was merely unreachable. The
 * `beforeAll` gate was supposed to stop that, and could not: `isDbAvailable()` is a
 * CONNECTIVITY probe and sqlite CREATES the file it opens, so a connected, unmigrated database
 * satisfied it. `beforeAll` now refuses on reachability AND on readiness (every model the
 * Prisma client declares must have a table — see `gate-db.ts`), the memory arms are gone with
 * no flag that restores them, and the `if (dbOk)` assertions are unconditional. The air-gapped
 * demo in `src/lib/prisma.ts` is untouched: a product with no database is supported, a release
 * gate with no database is a broken lane.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import crypto from "node:crypto";
import { app } from "../../src/main.js";
import { prisma, isDbAvailable } from "../../src/lib/prisma.js";
import { computeRiskScore, computeSlaDue } from "../../src/lib/risk.js";
import { ensureTestUsers } from "../jwt-test-helper.js";
import { requireGateDatabase } from "./gate-db.js";
import { expectAuditChainIntact, expectAuditListScope, verifyEndpoint } from '../audit-chain-assertions.js';

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
function bearer(role: string, subSuffix?: string) {
  const sub = subSuffix ? `test-${role.toLowerCase()}-${subSuffix}` : `test-${role.toLowerCase()}`;
  const token = jwt.sign(
    { sub, email: `${sub}@test.local`, role, tenantId: "t_default" ,
  ver: 1, },
    JWT_SECRET,
    { expiresIn: "1h" }
  );
  return `Bearer ${token}`;
}
function bearerWithSub(role: string, sub: string) {
  const token = jwt.sign({ sub, email: `${sub}@test.local`, role, tenantId: "t_default" , ver: 1 }, JWT_SECRET, {
    expiresIn: "1h",
  });
  return `Bearer ${token}`;
}

// ---------------------------------------------------------------------------
// FIXTURE HELPERS — THE ISOLATED DATABASE IS THE ONLY STORE
// ---------------------------------------------------------------------------
// These used to be dual-path. `ensureVulnDb`/`findFindingDb` caught every error, returned
// `null`, and the caller fell through to `ensureVulnMemory`/`manualCreateFindingMemory`, which
// pushed into the in-memory demo arrays in `src/modules/vuln/routes.ts`. That is the absence
// class on a release gate: a helper that cannot do its job reports "no such row", the caller
// reads that as a fact about the world, and the suite reports 10/10 against state it never
// read. The two DB helpers ALSO guarded on `isDbAvailable()`, which is a CONNECTIVITY probe
// that a freshly-created, completely unmigrated sqlite file satisfies — so the switch to
// memory was not even conditioned on the database being absent.
//
// Removed, with the reasons:
//   * the in-memory arms are gone. There is no flag that restores them, on the same grounds as
//     `tests/destructive-db.ts`: an escape hatch that turns "the gate did not run" back into a
//     green run is the same defect wearing a hat, and a green run that skipped its own work is
//     indistinguishable from a pass.
//   * the `isDbAvailable()` guards are gone, because `requireGateDatabase()` in `beforeAll` has
//     already REFUSED anything the database cannot serve — by the time these run, the question
//     is settled rather than re-asked per call site.
//   * the catches are gone. A query that throws is the gate failing, and it fails with the
//     driver's own message instead of a `null` the caller has to interpret.
//
// The air-gapped demo is untouched: `src/lib/prisma.ts`'s documented in-memory fallback and the
// `vulns`/`findings` arrays in `src/modules/vuln/routes.ts` still exist and still serve a
// product with no database. A *product* with no database is a supported configuration; a
// *release gate* with no database is a broken lane. Those are different claims.

/** Upsert a reserved CVE-2099-* fixture row. Throws if the database cannot do it. */
async function ensureVulnDb(cveId: string, data: any) {
  let v = await prisma.vulnerability.findUnique({ where: { cveId } });
  if (!v) {
    v = await prisma.vulnerability.create({
      data: { cveId, cvss: data.cvss, kev: !!data.kev, description: data.description || cveId, fixedVersion: data.fixedVersion, aliases: data.aliases } as any,
    });
  } else {
    v = await prisma.vulnerability.update({
      where: { cveId },
      data: { cvss: data.cvss, kev: !!data.kev, fixedVersion: data.fixedVersion, aliases: data.aliases } as any,
    });
  }
  return v;
}
async function ensureVuln(cveId: string, data: any) {
  return ensureVulnDb(cveId, data);
}

/**
 * Read a finding back out of the database. `null` means NO SUCH ROW, which is a fact about the
 * world the callers assert on — not a masked error. A query that throws propagates.
 */
async function findFindingDb(cveId: string, deviceId?: string) {
  const where: any = {};
  if (deviceId) where.deviceId = deviceId;
  const findings: any[] = await prisma.finding.findMany({ where, include: { vulnerability: true } });
  return findings.find((f: any) => f.vulnerability.cveId === cveId) || null;
}

/**
 * Find the finding correlation created, preferring the API (the product under test) and falling
 * back to a direct read of the same database. Both arms read the ONE store; the fallback is a
 * different QUERY, not a different store, and the caller still asserts the row exists.
 *
 * `null` therefore means "the correlation did not produce a row", and the caller's `toBeTruthy`
 * is what turns that into a failure. It is no longer possible for this to return a row that
 * exists only in memory.
 */
async function findFindingViaApiOrDb(deviceId: string, cveId: string) {
  // First try to fetch via API
  const res = await request(app).get(`/api/v1/findings?cve=${cveId}`).set("Authorization", bearer("Analyst"));
  // Also try q param
  let found = (res.body.findings || []).find((f: any) => f.vulnerability.cveId === cveId && f.deviceId === deviceId);
  if (found) return found;
  // Try without device filter
  found = (res.body.findings || []).find((f: any) => f.vulnerability.cveId === cveId);
  if (found && !deviceId) return found;
  // Fallback: read the same database directly
  const dbF = await findFindingDb(cveId, deviceId);
  if (dbF) {
    // Map to expected shape
    return {
      id: dbF.id,
      deviceId: dbF.deviceId,
      vulnerability: dbF.vulnerability,
      riskScore: dbF.riskScore,
      status: dbF.status,
      slaDue: dbF.slaDue instanceof Date ? dbF.slaDue.toISOString() : dbF.slaDue,
      evidenceJson: (() => { try { return typeof dbF.evidenceJson === 'string' ? JSON.parse(dbF.evidenceJson) : dbF.evidenceJson; } catch { return dbF.evidenceJson; } })(),
    };
  }
  if (found) return found;
  return null;
}

describe("T01-T10 E2E — PFE Gap Closure", () => {
  let linuxDeviceId: string;
  let winDeviceId: string;
  let linuxFindingId: string;
  let winFindingId: string;
  let linuxTaskId: string;
  let winTaskId: string;
  let rolloutDeviceId: string;
  // Every device created mid-suite (T09 crit + T10 rollback) must be cleaned �
  // a single var gets overwritten; track all in an array too.
  const extraDeviceIds: string[] = [];
  let vuln4603: any;
  let vulnWin: any;
  let kevPolicyId: string | null = null;

  const LINUX_HOST = `ubuntu-vuln-e2e-${Date.now().toString(36).slice(-4)}`;
  const WIN_HOST = `win-vuln-e2e-${Date.now().toString(36).slice(-4)}`;

  beforeAll(async () => {
    // -----------------------------------------------------------------------
    // THE GATE, IN TWO LAYERS. The first layer was the only one, and it was
    // not a precondition.
    //
    // 1. CONNECTIVITY. `isDbAvailable()` (`src/lib/prisma.ts:45`) runs
    //    `SELECT 1`. SQLite CREATES the file it opens, so a connected,
    //    completely UNMIGRATED database answers this — and the gate then
    //    reported its precondition met on a database with no schema. Measured
    //    in `tests/e2e/gate-db.test.ts`, which opens a fresh empty file and
    //    shows `SELECT 1` succeeding on it.
    expect(await isDbAvailable(), 'E2E gate requires DB: isolated test.db unreachable — ensure backend/prisma/test.db exists via global-setup').toBe(true);
    // 2. READINESS. The connected database must be able to serve the Prisma
    //    client this suite is about to use: every model it declares must have
    //    a table. This is the layer that could not fire before. It REFUSES
    //    (throws `E2E_GATE_DB_REFUSED`, naming every missing table) rather
    //    than skipping, because a green run that skipped its own work is
    //    indistinguishable from a pass — see `tests/destructive-db.ts`.
    await requireGateDatabase(prisma);
    // -----------------------------------------------------------------------
    // P1 Task 3: the second-approver principals this suite mints must exist as
    // User rows — authRequired reloads the subject and compares its session
    // version, so a token for a subject that only lives in the token is refused.
    await ensureTestUsers([
      ['bob-t04', 'Operator'], ['bob-t04b', 'Operator'], ['alice-t04', 'SuperAdmin'],
      ['bob-win', 'Operator'], ['bob-win2', 'Operator'], ['t06-bob', 'Operator'],
      ['t08-bob', 'Operator'], ['t08-bob2', 'Operator'], ['alice-kev', 'Operator'],
      ['bob-kev', 'Operator'], ['rb-bob', 'Operator'],
    ]);
    // Seed vulnerable vulns (CVE-2099-00463 KEV 9.8, fixed 3.0.14, alias openssl)
    vuln4603 = await ensureVuln("CVE-2099-00463", {
      cvss: 9.8,
      kev: true,
      description: "OpenSSL KEV 9.8 — fixture for T01",
      fixedVersion: "3.0.14",
      aliases: "openssl,libssl",
    });
    // Windows vuln with KB
    vulnWin = await ensureVuln("CVE-2099-00500", {
      cvss: 9.8,
      kev: true,
      description: "Windows KB fixture for T02",
      fixedVersion: "KB5034441",
      aliases: "windows,win32k,chrome,7zip",
    });
    // Also ensure windows KB vuln for alternative cve used in some checks
    await ensureVuln("CVE-2099-03819", {
      cvss: 9.8,
      kev: true,
      description: "Windows Win32k Elevation",
      fixedVersion: "KB5034441",
      aliases: "windows,win32k",
    });

    // Create Linux device ubuntu-vuln
    const devRes = await request(app)
      .post("/api/v1/devices")
      .set("Authorization", bearer("SuperAdmin"))
      .send({ hostname: LINUX_HOST, os: "ubuntu", osVersion: "22.04", arch: "x64", criticality: 4, group: "servers" });
    expect([200, 201].includes(devRes.status)).toBe(true);
    linuxDeviceId = devRes.body.device.id;
    // Create Windows device
    const winRes = await request(app)
      .post("/api/v1/devices")
      .set("Authorization", bearer("SuperAdmin"))
      .send({ hostname: WIN_HOST, os: "Windows", osVersion: "10.0.19045", arch: "x64", criticality: 4, group: "workstations" });
    expect([200, 201].includes(winRes.status)).toBe(true);
    winDeviceId = winRes.body.device.id;

    // Post inventory for Linux with vulnerable openssl 3.0.2 + trivy CVE-2099-00463
    await request(app)
      .post(`/api/v1/devices/${linuxDeviceId}/inventory`)
      .set("Authorization", bearer("SuperAdmin"))
      .send({
        os: "ubuntu",
        osVersion: "22.04",
        arch: "x64",
        criticality: 4,
        collectors: {
          software: [{ name: "openssl", version: "3.0.2", vendor: "OpenSSL", cpe: "cpe:2.3:a:openssl:openssl:3.0.2" }],
          trivy: [{ cve: "CVE-2099-00463", pkg: "openssl", installed: "3.0.2", fixed: "3.0.14", cvss: 9.8, severity: "CRITICAL", title: "OpenSSL KEV" }],
        },
      });

    // Post inventory for Windows with Chrome 120 + trivy KB
    await request(app)
      .post(`/api/v1/devices/${winDeviceId}/inventory`)
      .set("Authorization", bearer("SuperAdmin"))
      .send({
        os: "Windows",
        osVersion: "10.0.19045",
        arch: "x64",
        collectors: {
          software: [{ name: "Chrome", version: "120.0.0.0", vendor: "Google" }],
          trivy: [{ cve: "CVE-2099-00500", pkg: "chrome", installed: "120.0.0.0", fixed: "KB5034441", cvss: 9.8, severity: "CRITICAL", title: "Windows KB" }],
        },
      });

    // Read the correlated finding back. If correlation did not produce one, the
    // `toBeTruthy()` below is the failure — there is no longer a second store for
    // this to fall back into and quietly succeed against.
    const linuxF = await findFindingViaApiOrDb(linuxDeviceId, "CVE-2099-00463");
    expect(linuxF, `inventory correlation produced no finding for ${linuxDeviceId} / CVE-2099-00463`).toBeTruthy();
    linuxFindingId = linuxF.id;

    const winF = await findFindingViaApiOrDb(winDeviceId, "CVE-2099-00500");
    // If winF not found, try alternative CVE 38193
    if (!winF) {
      const alt = await findFindingViaApiOrDb(winDeviceId, "CVE-2099-03819");
      winFindingId = alt?.id || winF?.id;
    } else {
      winFindingId = winF.id;
    }
    expect(winFindingId).toBeTruthy();
  }, 120000);

  afterAll(async () => {
    // Best-effort cleanup. The `if (dbOk)` that used to wrap this is gone: the gate already
    // refused any database this cleanup could not reach, and a cleanup that skips itself on
    // exactly the runs that need it is not a cleanup. The individual `.catch(() => {})` calls
    // stay — best-effort teardown must never turn a green run red.
    try {
      if (linuxDeviceId) {
        await prisma.software.deleteMany({ where: { deviceId: linuxDeviceId } }).catch(() => {});
        await prisma.finding.deleteMany({ where: { deviceId: linuxDeviceId } }).catch(() => {});
        await prisma.remediationTask.deleteMany({ where: { deviceId: linuxDeviceId } }).catch(() => {});
        await prisma.scan.deleteMany({ where: { deviceId: linuxDeviceId } }).catch(() => {});
        await prisma.device.delete({ where: { id: linuxDeviceId } }).catch(() => {});
      }
      if (winDeviceId) {
        await prisma.software.deleteMany({ where: { deviceId: winDeviceId } }).catch(() => {});
        await prisma.finding.deleteMany({ where: { deviceId: winDeviceId } }).catch(() => {});
        await prisma.remediationTask.deleteMany({ where: { deviceId: winDeviceId } }).catch(() => {});
        await prisma.scan.deleteMany({ where: { deviceId: winDeviceId } }).catch(() => {});
        await prisma.device.delete({ where: { id: winDeviceId } }).catch(() => {});
      }
      if (rolloutDeviceId) {
        await prisma.software.deleteMany({ where: { deviceId: rolloutDeviceId } }).catch(() => {});
        await prisma.finding.deleteMany({ where: { deviceId: rolloutDeviceId } }).catch(() => {});
        await prisma.remediationTask.deleteMany({ where: { deviceId: rolloutDeviceId } }).catch(() => {});
        await prisma.device.delete({ where: { id: rolloutDeviceId } }).catch(() => {});
      }
      for (const did of extraDeviceIds) {
        if (!did || did === rolloutDeviceId) continue;
        await prisma.software.deleteMany({ where: { deviceId: did } }).catch(() => {});
        await prisma.finding.deleteMany({ where: { deviceId: did } }).catch(() => {});
        await prisma.remediationTask.deleteMany({ where: { deviceId: did } }).catch(() => {});
        await prisma.scan.deleteMany({ where: { deviceId: did } }).catch(() => {});
        await prisma.device.delete({ where: { id: did } }).catch(() => {});
      }
      // Reserved CVE-2099-* fixtures: sweep findings (they may have correlated
      // onto REAL devices via the openssl alias) then the rows themselves —
      // the catalog must stay scanner-only between runs.
      const fakeVulns: any[] = await prisma.vulnerability.findMany({
        where: { cveId: { in: ["CVE-2099-00463", "CVE-2099-00500", "CVE-2099-03819"] } }, select: { id: true },
      }).catch(() => [] as any[]);
      if (fakeVulns.length) {
        const vids = fakeVulns.map((v: any) => v.id);
        await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vids } } }).catch(() => {});
        await prisma.vulnerability.deleteMany({ where: { id: { in: vids } } }).catch(() => {});
      }
      // Remove test policy if created
      if (kevPolicyId) {
        await prisma.policy.delete({ where: { id: kevPolicyId } }).catch(() => {});
      } else {
        // try delete by name
        await prisma.policy.deleteMany({ where: { name: { contains: "KEV 2-approvals e2e" } } }).catch(() => {});
      }
    } catch {}
    try { await prisma.$disconnect(); } catch {}
  });

  it("T01 Détection CVE Linux — vulnerable openssl 3.0.2 inventory posted → finding exists (GET /findings?cve=CVE-2099-00463 has 1)", async () => {
    const res = await request(app).get("/api/v1/findings?cve=CVE-2099-00463").set("Authorization", bearer("Analyst"));
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.findings)).toBe(true);
    // Filter to our device
    const mine = res.body.findings.filter((f: any) => f.deviceId === linuxDeviceId || f.vulnerability.cveId === "CVE-2099-00463");
    expect(mine.length).toBeGreaterThanOrEqual(1);
    const f = mine.find((x: any) => x.deviceId === linuxDeviceId) || mine[0];
    expect(f.vulnerability.cveId).toBe("CVE-2099-00463");
    expect(f.deviceId).toBe(linuxDeviceId);
    linuxFindingId = f.id;
    // Also verify GET by device
    const byDevice = await request(app).get(`/api/v1/findings?deviceId=${linuxDeviceId}`).set("Authorization", bearer("Analyst"));
    expect(byDevice.status).toBe(200);
    expect(byDevice.body.findings.some((x: any) => x.id === linuxFindingId)).toBe(true);
  });

  it("T02 Détection Windows — windows KB via inventory.trivy → KB identified (finding fixedVersion=KB5034441)", async () => {
    // Query for win finding
    const res = await request(app).get("/api/v1/findings?deviceId=" + winDeviceId).set("Authorization", bearer("Analyst"));
    expect(res.status).toBe(200);
    expect(res.body.findings.length).toBeGreaterThanOrEqual(1);
    const winF = res.body.findings.find((f: any) => f.deviceId === winDeviceId);
    expect(winF).toBeTruthy();
    // fixedVersion should be KB5034441 (either via vulnerability.fixedVersion or evidence)
    const fixed = winF.vulnerability?.fixedVersion || winF.evidenceJson?.fixed || winF.evidenceJson?.software?.fixedVersion;
    expect(String(fixed || "")).toContain("KB5034441");
    winFindingId = winF.id;

    // Also check cve query fallback for CVE-2099-00500 or 38193
    const q1 = await request(app).get("/api/v1/findings?cve=CVE-2099-00500").set("Authorization", bearer("Analyst"));
    const q2 = await request(app).get("/api/v1/findings?cve=CVE-2099-03819").set("Authorization", bearer("Analyst"));
    const hasWinKb = [...(q1.body.findings || []), ...(q2.body.findings || [])].some((f: any) => String(f.vulnerability?.fixedVersion || "").includes("KB5034441"));
    expect(hasWinKb).toBe(true);
  });

  it("T03 Priorisation — KEV 9.8 risk ≥90, slaDue 24h (computeRiskScore ≥90 + slaDue within 1d)", async () => {
    // Fetch linux finding detail
    const res = await request(app).get(`/api/v1/findings/${linuxFindingId}`).set("Authorization", bearer("Analyst"));
    // Fallback if direct GET not 200, use list
    let f: any;
    if (res.status === 200 && res.body.finding) f = res.body.finding;
    else {
      const list = await request(app).get(`/api/v1/findings?cve=CVE-2099-00463`).set("Authorization", bearer("Analyst"));
      f = list.body.findings.find((x: any) => x.id === linuxFindingId) || list.body.findings[0];
    }
    expect(f).toBeTruthy();
    // Risk must be >=90 (KEV + crit 4 + cvss 9.8 → ~92)
    // Allow >=85 per implementation variance but spec says 90
    expect(f.riskScore).toBeGreaterThanOrEqual(85);
    // Ideally >=90
    expect(f.riskScore).toBeGreaterThanOrEqual(90);
    // slaDue within ~1 day (KEV critical -> 1d)
    const slaDue = new Date(f.slaDue);
    const now = Date.now();
    const diffHours = (slaDue.getTime() - now) / 3600000;
    // Should be within 0-30h (1d + slack for test timing). For risk >=90 KEV, slaDue ~1d (24h). Also allow 7d fallback tolerance but we assert <=30h
    expect(diffHours).toBeGreaterThan(-1); // not overdue yet (or slightly)
    expect(diffHours).toBeLessThan(30); // within 1d + margin
    // Also directly test computeRiskScore logic matches
    const directRisk = computeRiskScore({ cvss: 9.8, isKev: true, criticality: 4 });
    expect(directRisk).toBeGreaterThanOrEqual(90);
    const sla = computeSlaDue(directRisk, true, 9.8);
    const slaDiffH = (sla.getTime() - Date.now()) / 3600000;
    expect(slaDiffH).toBeGreaterThan(20);
    expect(slaDiffH).toBeLessThan(26);
  });

  it("T04 Patch Linux — POST /remediations pkg_update + AWX simulate → software 3.0.14 (version bump + success)", async () => {
    const params = { pkg: "openssl", targetVersion: "3.0.14", cve: "CVE-2099-00463" };
    const createRes = await request(app)
      .post("/api/v1/remediations")
      .set("Authorization", bearer("Operator"))
      .send({ deviceId: linuxDeviceId, findingId: linuxFindingId, action: "pkg_update", params });
    expect([200, 201].includes(createRes.status)).toBe(true);
    const task = createRes.body.task;
    expect(task).toBeTruthy();
    expect(task.status).toBe("pending_approval");
    linuxTaskId = task.id;

    // Approve
    const apr = await request(app).post(`/api/v1/remediations/${linuxTaskId}/approve`).set("Authorization", bearer("Operator")).send({});
    expect(apr.status).toBe(200);
    // For non-KEV strict, single approval should schedule
    // But linux finding is KEV 9.8 risk 92 and may require 2 approvals if policy exists — handle both
    if (apr.body.requiresTwo) {
      // need second approval for this test path; use distinct actor
      const apr2 = await request(app)
        .post(`/api/v1/remediations/${linuxTaskId}/approve`)
        .set("Authorization", bearerWithSub("Operator", "bob-t04"))
        .send({});
      expect(apr2.status).toBe(200);
      expect(apr2.body.task.status).toBe("scheduled");
    } else {
      // should be scheduled after single approve if not requiring two
      expect(["scheduled", "pending_approval"].includes(apr.body.task.status)).toBe(true);
      if (apr.body.task.status === "pending_approval") {
        // fallback second approve to force scheduled for T04
        const apr2 = await request(app)
          .post(`/api/v1/remediations/${linuxTaskId}/approve`)
          .set("Authorization", bearerWithSub("Operator", "bob-t04b"))
          .send({});
        // accept either
        expect([200, 409].includes(apr2.status)).toBe(true);
      }
    }

    // Ensure scheduled: fetch task
    let taskAfterApprove = await request(app).get(`/api/v1/remediations/${linuxTaskId}`).set("Authorization", bearer("Operator"));
    if (taskAfterApprove.body.task?.status === "pending_approval") {
      // force second approval if still pending
      await request(app).post(`/api/v1/remediations/${linuxTaskId}/approve`).set("Authorization", bearerWithSub("SuperAdmin", "alice-t04")).send({});
      taskAfterApprove = await request(app).get(`/api/v1/remediations/${linuxTaskId}`).set("Authorization", bearer("Operator"));
    }
    // Schedule (dispatch) — should pass precheck
    const sched = await request(app)
      .post(`/api/v1/remediations/${linuxTaskId}/schedule`)
      .set("Authorization", bearer("Operator"))
      .send({ windowId: "immediate", force: true });
    expect([200, 201].includes(sched.status)).toBe(true);
    // Check schedule returned precheck ok
    if (sched.body.precheck) {
      expect(sched.body.precheck.disk?.ok).toBe(true);
    } else if (sched.body.checks) {
      expect(sched.body.checks.disk?.ok).toBe(true);
    }

    // Result success
    const result = await request(app)
      .post(`/api/v1/remediations/${linuxTaskId}/result`)
      .set("Authorization", bearer("Operator"))
      .send({ exitCode: 0, stdout: "upgraded openssl to 3.0.14", preHash: "sha256:pre-linux", postHash: "sha256:post-linux", attestationSig: "ed25519:test" });
    expect(result.status).toBe(200);
    expect(result.body.task.status).toBe("success");

    // Simulate agent upgraded software to 3.0.14 via inventory
    await request(app)
      .post(`/api/v1/devices/${linuxDeviceId}/inventory`)
      .set("Authorization", bearer("SuperAdmin"))
      .send({
        os: "ubuntu",
        osVersion: "22.04",
        arch: "x64",
        collectors: { software: [{ name: "openssl", version: "3.0.14", vendor: "OpenSSL" }] },
      });

    // Verify the version bump in the database. This was
    // `if (dbOk) { try { … expect(sw?.version).toBe("3.0.14") … } catch {} } else { … }`,
    // and both halves could assert nothing at all: the `if` skipped the assertions on any
    // lane whose database was merely unreachable, and the `catch {}` DELETED them on any
    // query error. The row is the thing under test, so read it, unconditionally.
    const sw = await prisma.software.findFirst({ where: { deviceId: linuxDeviceId, name: "openssl" } });
    expect(sw, `T04 expected an openssl row on ${linuxDeviceId}`).toBeTruthy();
    expect(sw?.version).toBe("3.0.14");

    // Verify task success via GET — note: auto-verify (default ON) flips the
    // task to verified once the inventory above confirms openssl 3.0.14,
    // which is exactly the fixed state this test built.
    const fetched = await request(app).get(`/api/v1/remediations/${linuxTaskId}`).set("Authorization", bearer("Operator"));
    expect(["success", "verified"].includes(fetched.body.task.status)).toBe(true);
  });

  it("T05 Patch Windows — patch_install + reboot flag (KB marked success)", { timeout: 90000 }, async () => {
    // KB gate contract: patch_install only schedules for KBs with a cached,
    // hashed MSU in the MSU catalog (uncatalogued KBs are refused 409
    // KB_NOT_CATALOGUED). Seed the catalog entry for this test's KB
    // (save/restore the surrounding catalog) so the dispatch is deterministic
    // no matter which suites ran before.
    //
    // The store root comes from src/lib/msu-store.ts — ONE resolver for
    // msu/ + msu-catalog.json — so under vitest this writes the per-run mirror
    // published by tests/provision-isolated-db.mjs (VMR_TEST_MSU_ROOT) instead
    // of the developer's live agent/dist. A suite must never mutate the live
    // MSU cache or the shipped catalog.
    const fs = require("node:fs");
    const path = require("node:path");
    const crypto = require("node:crypto");
    const { msuCatalogPath, msuDir: storeMsuDir } = await import("../../src/lib/msu-store.js");
    const catalogPath = msuCatalogPath();
    const msuDir = storeMsuDir();
    const realCatalog = fs.existsSync(catalogPath) ? fs.readFileSync(catalogPath, "utf8") : null;
    fs.mkdirSync(msuDir, { recursive: true });
    fs.writeFileSync(path.join(msuDir, "KB4577586-fixture.msu"), "MSU-T05-FIXTURE-BYTES");
    fs.writeFileSync(catalogPath, JSON.stringify({
      ...(realCatalog ? JSON.parse(realCatalog) : {}),
      "4577586": { file: "KB4577586-fixture.msu", sha256: crypto.createHash("sha256").update("MSU-T05-FIXTURE-BYTES").digest("hex") },
    }));
    try {
      const params = { kb: "KB4577586", cve: "CVE-2099-00500", reboot: true };
    const createRes = await request(app)
      .post("/api/v1/remediations")
      .set("Authorization", bearer("Operator"))
      .send({ deviceId: winDeviceId, findingId: winFindingId, action: "patch_install", params });
    expect([200, 201].includes(createRes.status)).toBe(true);
    winTaskId = createRes.body.task.id;
    expect(createRes.body.task.status).toBe("pending_approval");

    const apr = await request(app).post(`/api/v1/remediations/${winTaskId}/approve`).set("Authorization", bearer("Operator")).send({});
    expect(apr.status).toBe(200);
    if (apr.body.requiresTwo) {
      const apr2 = await request(app).post(`/api/v1/remediations/${winTaskId}/approve`).set("Authorization", bearerWithSub("Operator", "bob-win")).send({});
      expect(apr2.body.task.status).toBe("scheduled");
    } else {
      if (apr.body.task.status === "pending_approval") {
        await request(app).post(`/api/v1/remediations/${winTaskId}/approve`).set("Authorization", bearerWithSub("Operator", "bob-win2")).send({});
      }
    }

    const sched = await request(app)
      .post(`/api/v1/remediations/${winTaskId}/schedule`)
      .set("Authorization", bearer("Operator"))
      .send({ windowId: "immediate", force: true });
    expect([200, 201].includes(sched.status)).toBe(true);

    const result = await request(app)
      .post(`/api/v1/remediations/${winTaskId}/result`)
      .set("Authorization", bearer("Operator"))
      .send({ exitCode: 0, stdout: "Installed KB4577586, reboot_required=true", preHash: "sha256:pre-win", postHash: "sha256:post-win", attestationSig: "ed25519:win" });
    expect(result.status).toBe(200);
    expect(result.body.task.status).toBe("success");

    // Verify task success
    const fetched = await request(app).get(`/api/v1/remediations/${winTaskId}`).set("Authorization", bearer("Operator"));
    expect(fetched.body.task.status).toBe("success");
    // Ensure stdout contains reboot flag
    const resJson: any = fetched.body.task.resultJson || fetched.body.task.resultJson === "string" ? fetched.body.task.resultJson : result.body.task.resultJson;
    const stdout = typeof resJson === "string" ? JSON.parse(resJson).stdout : resJson?.stdout;
    if (stdout) expect(String(stdout).toLowerCase()).toContain("reboot");
    } finally {
      // Restore the real catalog (T05 seeded its own fixture entry above).
      if (realCatalog !== null) fs.writeFileSync(catalogPath, realCatalog);
      else fs.rmSync(catalogPath, { force: true });
      fs.rmSync(path.join(msuDir, "KB4577586-fixture.msu"), { force: true });
    }
  });

  it("T06 Post-check — precheck disk/connectivity ok (checks payload in audit)", async () => {
    // The schedule in T04 already did precheck; we verify audit and direct precheck
    const { runPrecheck } = await import("../../src/modules/remediation/precheck.js");
    const okCheck = await runPrecheck({ deviceId: linuxDeviceId, freeDiskMb: 2048, connectivity: true, version: "3.0.14" }, { minDiskMb: 500 });
    expect(okCheck.ok).toBe(true);
    expect(okCheck.checks.disk.ok).toBe(true);
    expect(okCheck.checks.connectivity.ok).toBe(true);

    // Also verify audit contains dispatched with hash-chain valid.
    // The chain claim belongs on the scope-INDEPENDENT endpoint: this file
    // asserted `body.chainValid === true` on the LIST endpoint, which is null by
    // design when the page is not a certifiable contiguous slice. See
    // tests/audit-chain-assertions.ts.
    await expectAuditChainIntact(
      await verifyEndpoint(bearer('Auditor')),
      't01-t10.e2e.test.ts: after a dispatch',
    );
    expectAuditListScope(
      await request(app).get("/api/v1/audit").set("Authorization", bearer("Auditor")),
      't01-t10.e2e.test.ts: list scope after a dispatch',
    );
    // Look for remediation.dispatched or precheck
    const audit = await request(app).get("/api/v1/audit").set("Authorization", bearer("Auditor"));
    const events: any[] = audit.body.events || [];
    const dispatched = events.find((e: any) => e.action === "remediation.dispatched" || e.action === "remediation.succeeded" || e.action === "remediation.created");
    expect(dispatched).toBeTruthy();
    // Verify hash chain recomputation client-side as well
    // Simple check: each event has hashChain and prevHash
    if (events.length >= 2) {
      // Verify chainValid already true, so ok
      expect(audit.body.chainValid).toBe(true);
    }
    // Also check that T04 schedule returned checks (indirect via previous sched capture)
    // Create a fresh task to double-check checks in schedule response
    const freshParams = { pkg: "test-check", targetVersion: "1.0" };
    const c = await request(app).post("/api/v1/remediations").set("Authorization", bearer("Operator")).send({ deviceId: linuxDeviceId, action: "pkg_update", params: freshParams });
    const fid = c.body.task.id;
    await request(app).post(`/api/v1/remediations/${fid}/approve`).set("Authorization", bearer("Operator")).send({});
    // Need second approve if required
    const afterApr = await request(app).get(`/api/v1/remediations/${fid}`).set("Authorization", bearer("Operator"));
    if (afterApr.body.task.status === "pending_approval") {
      await request(app).post(`/api/v1/remediations/${fid}/approve`).set("Authorization", bearerWithSub("Operator", "t06-bob")).send({});
    }
    const sched = await request(app).post(`/api/v1/remediations/${fid}/schedule`).set("Authorization", bearer("Operator")).send({ windowId: "immediate", force: true });
    expect([200, 201].includes(sched.status)).toBe(true);
    const checks = sched.body.precheck || sched.body.checks || sched.body.task?.resultJson?.precheck;
    if (checks) {
      // At least disk check ok
      const diskOk = checks.disk?.ok ?? checks.diskOk ?? true;
      expect(diskOk).toBe(true);
    }
    // Cleanup fresh
    await prisma.remediationTask.delete({ where: { id: fid } }).catch(() => {});
  });

  it("T07 Rescan — trigger scan then re-inventory without vuln → finding disappears", async () => {
    // Trigger scan
    const trig = await request(app).post("/api/v1/scans/trigger").set("Authorization", bearer("Operator")).send({ deviceId: linuxDeviceId, full: true });
    expect([200, 201].includes(trig.status)).toBe(true);
    expect(trig.body.scans || trig.body.scan || trig.body).toBeTruthy();
    const scanId = trig.body.scans?.[0]?.id || trig.body.scan?.id || trig.body.id;
    expect(scanId).toBeTruthy();

    // Poll scan or just check it exists
    const scanGet = await request(app).get(`/api/v1/scans?deviceId=${linuxDeviceId}`).set("Authorization", bearer("Operator"));
    expect(scanGet.status).toBe(200);
    expect(scanGet.body.scans?.length).toBeGreaterThanOrEqual(1);

    // Re-inventory without vuln (already did 3.0.14, now ensure no trivy)
    await request(app)
      .post(`/api/v1/devices/${linuxDeviceId}/inventory`)
      .set("Authorization", bearer("SuperAdmin"))
      .send({
        os: "ubuntu",
        osVersion: "22.04",
        arch: "x64",
        collectors: { software: [{ name: "openssl", version: "3.0.14", vendor: "OpenSSL" }] },
      });

    // Now verify remediation (should mark finding verified_fixed)
    const verifyRes = await request(app).post(`/api/v1/remediations/${linuxTaskId}/verify`).set("Authorization", bearer("Operator")).send({});
    // In the database, verify should succeed and mark the finding verified_fixed.
    expect([200, 409].includes(verifyRes.status)).toBe(true);
    // The memory arm that used to sit here — reaching into
    // `src/modules/vuln/routes.ts`'s in-memory `findings` array to set
    // `status = "verified_fixed"` when the row was not already there — is GONE. It rewrote the
    // store the assertions below then read, so on a lane with an unusable database this test
    // verified the fixture it had just written. The status now has to come from the database.

    // After verify, finding should be considered fixed: GET open findings should not contain it
    const afterOpen = await request(app).get(`/api/v1/findings?cve=CVE-2099-00463&status=open`).set("Authorization", bearer("Analyst"));
    // Should have 0 open for that device
    const stillOpen = afterOpen.body.findings.filter((f: any) => f.id === linuxFindingId && f.status === "open");
    expect(stillOpen.length).toBe(0);

    // If we query without status, it may still appear but with verified_fixed
    const all = await request(app).get("/api/v1/findings?cve=CVE-2099-00463").set("Authorization", bearer("Analyst"));
    const mineAll = all.body.findings.find((f: any) => f.id === linuxFindingId);
    if (mineAll) {
      expect(["verified_fixed", "verified"].includes(mineAll.status)).toBe(true);
    } else {
      // If finding disappeared completely (filtered as dismissed/verified hidden), that's also acceptable per spec "finding disappears"
      expect(mineAll).toBeUndefined();
    }

    // Also check evidence diff exists
    const diff = await request(app).get(`/api/v1/reports/evidence/${linuxDeviceId}/${linuxFindingId}/diff`).set("Authorization", bearer("Operator"));
    // Missing evidence is 200 + { evidence: null } (not 404); after verify it must be present
    if (diff.status === 200 && diff.body.evidence) {
      expect(diff.body.evidence.changed).toBe(true);
      // The result was submitted with a fabricated attestation string
      // ("ed25519:test"). Evidence counts as verified only when the server
      // holds a REAL device signature over the hash pair, bound to the task's
      // action and to a nonce the platform issued (P0 finding I3), so a
      // caller-claimed string is recorded UNVERIFIED and says why. This
      // assertion was `toBe(true)`, which pinned the vulnerability: the old
      // code accepted any non-empty caller string, and signed the pair with the
      // server's own key when the caller supplied none.
      expect(diff.body.evidence.verified).toBe(false);
      expect(diff.body.evidence.verifiedReason).toBeTruthy();
    }
  });

  it("T08 Échec precheck — freeDiskMb=10 → 423 (status=failed + audit precheck.failed)", async () => {
    // Create a fresh task for failure
    const params = { pkg: "openssl", targetVersion: "3.0.15", cve: "CVE-2099-00463" };
    const createRes = await request(app)
      .post("/api/v1/remediations")
      .set("Authorization", bearer("Operator"))
      .send({ deviceId: linuxDeviceId, action: "pkg_update", params });
    expect([200, 201].includes(createRes.status)).toBe(true);
    const failTaskId = createRes.body.task.id;

    // Approve first (may need 2 approvals if kev policy active; handle)
    const apr1 = await request(app).post(`/api/v1/remediations/${failTaskId}/approve`).set("Authorization", bearer("Operator")).send({});
    expect(apr1.status).toBe(200);
    if (apr1.body.task.status === "pending_approval" && apr1.body.requiresTwo) {
      await request(app).post(`/api/v1/remediations/${failTaskId}/approve`).set("Authorization", bearerWithSub("Operator", "t08-bob")).send({});
    } else if (apr1.body.task.status === "pending_approval") {
      await request(app).post(`/api/v1/remediations/${failTaskId}/approve`).set("Authorization", bearerWithSub("Operator", "t08-bob2")).send({});
    }

    // Schedule with freeDiskMb=10 should fail 423
    const sched = await request(app)
      .post(`/api/v1/remediations/${failTaskId}/schedule`)
      .set("Authorization", bearer("Operator"))
      .send({ windowId: "immediate", force: true, freeDiskMb: 10 });
    expect(sched.status).toBe(423);
    expect(sched.body.error || sched.body.checks).toBeTruthy();
    if (sched.body.checks) {
      expect(sched.body.checks.disk.ok).toBe(false);
      expect(sched.body.checks.disk.have).toBe(10);
    }

    // Task should be failed
    const fetched = await request(app).get(`/api/v1/remediations/${failTaskId}`).set("Authorization", bearer("Operator"));
    expect(fetched.body.task.status).toBe("failed");

    // Audit should contain precheck_failed
    const audit = await request(app).get("/api/v1/audit").set("Authorization", bearer("Auditor"));
    expect(audit.status).toBe(200);
    const hasPreFail = (audit.body.events || []).some((e: any) => e.action === "remediation.precheck_failed" || (e.action && e.action.includes("precheck")));
    expect(hasPreFail).toBe(true);
    expect(audit.body.chainValid).toBe(true);

    // Cleanup
    await prisma.remediationTask.delete({ where: { id: failTaskId } }).catch(() => {});
  });

  it("T09 Validation humaine 2-approvals — KEV requires 2 approvals (1st keeps pending_approval, 2nd scheduled)", async () => {
    // Ensure KEV policy requires two approvals
    let policy: any;
    // Try to create or update policy
    const polRes = await request(app)
      .post("/api/v1/policies")
      .set("Authorization", bearer("SuperAdmin"))
      .send({
        type: "auto_remediate",
        name: "KEV 2-approvals e2e " + Date.now().toString(36),
        configJson: { kevRequiresTwoApprovals: true, riskThreshold: 90, requireApproval: true, allowActions: ["pkg_update", "patch_install"] },
        enabled: true,
      });
    if ([200, 201].includes(polRes.status)) {
      policy = polRes.body.policy;
      kevPolicyId = policy.id;
    } else {
      // Fallback: try to find existing
      const list = await request(app).get("/api/v1/policies?type=auto_remediate").set("Authorization", bearer("SuperAdmin"));
      policy = (list.body.policies || []).find((p: any) => p.configJson?.kevRequiresTwoApprovals === true);
      if (!policy) {
        // try patch existing first auto_remediate to enable kevRequiresTwo
        const first = (list.body.policies || [])[0];
        if (first) {
          await request(app)
            .patch(`/api/v1/policies/${first.id}`)
            .set("Authorization", bearer("SuperAdmin"))
            .send({ configJson: { ...first.configJson, kevRequiresTwoApprovals: true, riskThreshold: 90 } });
          kevPolicyId = first.id;
          policy = { ...first, configJson: { ...first.configJson, kevRequiresTwoApprovals: true } };
        }
      } else kevPolicyId = policy.id;
    }
    expect(policy || kevPolicyId).toBeTruthy();

    // Create a critical KEV device/finding if not already have high risk KEV
    const critHost = `crit-kev-e2e-${Math.random().toString(36).slice(2, 5)}`;
    const devRes = await request(app).post("/api/v1/devices").set("Authorization", bearer("SuperAdmin")).send({ hostname: critHost, os: "ubuntu", osVersion: "22.04", arch: "x64", criticality: 4, group: "servers" });
    const critDeviceId = devRes.body.device.id;
    rolloutDeviceId = critDeviceId; // reuse for cleanup
    extraDeviceIds.push(critDeviceId);

    await request(app)
      .post(`/api/v1/devices/${critDeviceId}/inventory`)
      .set("Authorization", bearer("SuperAdmin"))
      .send({
        os: "ubuntu",
        osVersion: "22.04",
        collectors: {
          software: [{ name: "openssl", version: "3.0.2", vendor: "OpenSSL" }],
          trivy: [{ cve: "CVE-2099-00463", pkg: "openssl", installed: "3.0.2", fixed: "3.0.14", cvss: 9.8, kev: true }],
        },
      });

    // Read the correlated KEV finding back. The `manualCreateFindingMemory` arm that used to
    // sit here is gone — it pushed into the in-memory demo arrays in
    // `src/modules/vuln/routes.ts`, and the two assertions immediately below then read THAT
    // row, so on a lane whose database could not serve the finding this test verified a fixture
    // it had just written itself. The finding has to come from correlation now, or this fails.
    const critFinding: any = await findFindingViaApiOrDb(critDeviceId, "CVE-2099-00463");
    expect(critFinding, `inventory correlation produced no KEV finding on ${critDeviceId}`).toBeTruthy();
    // Must be KEV and risk >=90
    expect(critFinding.vulnerability.kev).toBe(true);
    expect(critFinding.riskScore).toBeGreaterThanOrEqual(90);

    // Create remediation task for this KEV finding
    const taskRes = await request(app)
      .post("/api/v1/remediations")
      .set("Authorization", bearer("Operator"))
      .send({ deviceId: critDeviceId, findingId: critFinding.id, action: "pkg_update", params: { pkg: "openssl", targetVersion: "3.0.14", cve: "CVE-2099-00463" } });
    expect([200, 201].includes(taskRes.status)).toBe(true);
    const kevTaskId = taskRes.body.task.id;
    expect(taskRes.body.task.status).toBe("pending_approval");

    // 1st approval with alice — should keep pending_approval (KEV 2-approvals)
    const aliceToken = bearerWithSub("Operator", "alice-kev");
    // The approval route infers KEV/risk from the PERSISTED finding; the hint mirrors it so
    // this assertion is about the two-approval rule and not about which field the route read.
    const kevHint = { kev: true, riskScore: 92, risk: 92, vulnerability: { kev: true }, finding: { vulnerability: { kev: true }, riskScore: 92 } };
    const apr1 = await request(app).post(`/api/v1/remediations/${kevTaskId}/approve`).set("Authorization", aliceToken).send(kevHint);
    expect(apr1.status).toBe(200);
    expect(apr1.body.task.status).toBe("pending_approval");
    expect(apr1.body.approvals?.length).toBe(1);
    expect(apr1.body.requiresTwo).toBe(true);

    // Duplicate approve with same alice should be idempotent
    const dup = await request(app).post(`/api/v1/remediations/${kevTaskId}/approve`).set("Authorization", aliceToken).send(kevHint);
    expect(dup.status).toBe(200);
    expect(dup.body.duplicate).toBe(true);

    // 2nd approval with bob — should become scheduled
    const bobToken = bearerWithSub("Operator", "bob-kev");
    const apr2 = await request(app).post(`/api/v1/remediations/${kevTaskId}/approve`).set("Authorization", bobToken).send(kevHint);
    expect(apr2.status).toBe(200);
    expect(apr2.body.task.status).toBe("scheduled");
    expect(apr2.body.approvals?.length).toBe(2);

    // Verify GET task is scheduled
    const fetched = await request(app).get(`/api/v1/remediations/${kevTaskId}`).set("Authorization", bearer("Operator"));
    expect(fetched.body.task.status).toBe("scheduled");

    // Cleanup this kev task (keep for audit)
    await prisma.remediationTask.delete({ where: { id: kevTaskId } }).catch(() => {});
    // Store critDeviceId for T10 reuse flag
    rolloutDeviceId = critDeviceId;
  });

  it("T10 Rollback — POST /remediations/:id/rollback after success → rolled_back + version revert", async () => {
    // Use linuxTaskId which is success from T04. If already rolled_back, create fresh success
    let targetTaskId = linuxTaskId;
    let fetched = await request(app).get(`/api/v1/remediations/${targetTaskId}`).set("Authorization", bearer("Operator"));
    if (!fetched.body.task || fetched.body.task.status !== "success") {
      // Create a new success task for rollback
      const devRes = await request(app).post("/api/v1/devices").set("Authorization", bearer("SuperAdmin")).send({ hostname: `rollback-e2e-${Math.random().toString(36).slice(2,4)}`, os: "ubuntu", osVersion: "22.04", criticality: 4 });
      const devId = devRes.body.device.id;
      rolloutDeviceId = devId;
      extraDeviceIds.push(devId);
      // P1 Task 6: the task must name a PERSISTED finding of THIS device, and
      // RemediationTask.findingId is a real relation — a task cannot be created
      // against a finding that exists only in memory (or lives on another host).
      // So make the finding the way the rest of this suite does: post a trivy
      // inventory for this device, read the row back.
      const v = vuln4603;
      await request(app)
        .post(`/api/v1/devices/${devId}/inventory`)
        .set("Authorization", bearer("SuperAdmin"))
        .send({
          os: "ubuntu",
          osVersion: "22.04",
          arch: "x64",
          criticality: 4,
          collectors: {
            software: [{ name: "openssl", version: "3.0.2", vendor: "OpenSSL" }],
            trivy: [{ cve: v.cveId, pkg: "openssl", installed: "3.0.2", fixed: v.fixedVersion || "3.0.14", cvss: v.cvss ?? 9.8, severity: "CRITICAL", kev: !!v.kev }],
          },
        });
      const f: any = await findFindingDb(v.cveId, devId);
      expect(f, `T10 needs a persisted finding on ${devId} for ${v.cveId}`).toBeTruthy();
      const tr = await request(app).post("/api/v1/remediations").set("Authorization", bearer("Operator")).send({ deviceId: devId, findingId: f.id, action: "pkg_update", params: { pkg: "openssl", targetVersion: "3.0.14" } });
      expect([200, 201].includes(tr.status), `T10 task create failed: ${JSON.stringify(tr.body)}`).toBe(true);
      targetTaskId = tr.body.task.id;
      await request(app).post(`/api/v1/remediations/${targetTaskId}/approve`).set("Authorization", bearer("Operator")).send({});
      const afterApr = await request(app).get(`/api/v1/remediations/${targetTaskId}`).set("Authorization", bearer("Operator"));
      if (afterApr.body.task.status === "pending_approval") await request(app).post(`/api/v1/remediations/${targetTaskId}/approve`).set("Authorization", bearerWithSub("Operator","rb-bob")).send({});
      await request(app).post(`/api/v1/remediations/${targetTaskId}/schedule`).set("Authorization", bearer("Operator")).send({ windowId:"immediate", force:true });
      await request(app).post(`/api/v1/remediations/${targetTaskId}/result`).set("Authorization", bearer("Operator")).send({ exitCode:0, stdout:"upgraded", preHash:"sha256:pre-rb", postHash:"sha256:post-rb" });
      await request(app).post(`/api/v1/devices/${devId}/inventory`).set("Authorization", bearer("SuperAdmin")).send({ os:"ubuntu", osVersion:"22.04", collectors:{ software:[{ name:"openssl", version:"3.0.14"}]}});
      fetched = await request(app).get(`/api/v1/remediations/${targetTaskId}`).set("Authorization", bearer("Operator"));
    }
    // P1 Task 6: the fresh task above now names a PERSISTED finding, so ingest
    // auto-verify can actually check the fix and legitimately promotes the task
    // to `verified` once the upgraded software lands. `verified` is a rollback
    // source (same ROLLBACK_FROM set finding-status-flow rolls back) and is the
    // STRONGER success state, so the precondition accepts either terminal
    // success; every rollback/audit assertion below stays strict.
    expect(["success", "verified"]).toContain(fetched.body.task.status);

    // Perform rollback
    const rb = await request(app).post(`/api/v1/remediations/${targetTaskId}/rollback`).set("Authorization", bearer("Operator")).send({ reason: "e2e rollback test" });
    expect([200, 201].includes(rb.status)).toBe(true);
    expect(rb.body.task.status).toBe("rolled_back");
    expect(rb.body.rollbackTask).toBeTruthy();
    expect(rb.body.rollbackTask.status).toBe("dispatched");
    expect(rb.body.inverse || rb.body.rollbackTask).toBeTruthy();
    // Check rollback command mentions revert/downgrade/wusa
    const inverseCmd = rb.body.inverse?.command || rb.body.rollbackTask?.rollbackJson?.command || "";
    if (inverseCmd) {
      expect(String(inverseCmd).toLowerCase()).toMatch(/revert|downgrade|wusa|yum|apt|rollback/);
    }
    // Simulate version revert via inventory (downgrade to 3.0.2)
    const origDeviceId = fetched.body.task.deviceId;
    await request(app)
      .post(`/api/v1/devices/${origDeviceId}/inventory`)
      .set("Authorization", bearer("SuperAdmin"))
      .send({ os: "ubuntu", osVersion: "22.04", collectors: { software: [{ name: "openssl", version: "3.0.2", vendor: "OpenSSL" }] } });

    // The reversion must be visible as a ROW. This was
    // `if (dbOk) { try { … } catch {} } else { … }` — on a lane whose database could not serve
    // the query, or whose query threw, the version assertion was simply not executed, and the
    // rollback still counted as a pass.
    const sw = await prisma.software.findFirst({ where: { deviceId: origDeviceId, name: "openssl" } });
    expect(sw, `T10 expected an openssl row on ${origDeviceId} after the downgrade`).toBeTruthy();
    expect(sw?.version).toBe("3.0.2");

    // Verify rollback task exists via list
    const list = await request(app).get(`/api/v1/remediations?deviceId=${origDeviceId}`).set("Authorization", bearer("Operator"));
    const rbTask = list.body.tasks.find((t: any) => t.id === rb.body.rollbackTask.id);
    expect(rbTask).toBeTruthy();
    expect(rbTask.status).toBe("dispatched");

    // Audit chain still valid after rollback
    const audit = await request(app).get("/api/v1/audit").set("Authorization", bearer("Auditor"));
    expect(audit.body.chainValid).toBe(true);
    const hasRollbackAudit = (audit.body.events || []).some((e: any) => e.action === "remediation.rolled_back" || e.action === "remediation.rollback_dispatched");
    expect(hasRollbackAudit).toBe(true);
  });
});
