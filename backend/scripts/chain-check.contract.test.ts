/**
 * Contract: the operator audit-chain gate is FAIL-CLOSED (P1 Task 36, OP-014).
 *
 * The gate (scripts/chain-check.ts) is what a disaster-recovery decision rests
 * on: after a restore, an operator is told to run it and is expected to believe
 * its exit code. Two defects made that belief unfounded:
 *
 *   1. it printed `mismatches: N` and ALWAYS exited 0, so a broken chain was
 *      indistinguishable from a clean one in any automation;
 *   2. it recomputed hashes from a LOCAL COPY of the payload logic and never
 *      compared the row's PERSISTED `prevHash` field, so an edit that rewrote
 *      only the link column (payload and hashChain untouched) was invisible:
 *      the recompute feeds the *previous row's hash* into the payload, so the
 *      edited column was never read.
 *
 * These tests drive the real `runChainCheck` against a REAL SQLite database
 * built by the repo's own provisioner (backend/tests/provision-isolated-db.mjs,
 * the same entry point CI runs) in a disposable temp directory. dev.db is
 * never opened — the provisioner only ever hashes it. The fixture rows are
 * hashed here with an explicitly written payload builder, NOT with the
 * implementation under test, so a "valid chain passes" result cannot be
 * tautological.
 */
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { provisionIsolatedTestDb } from "../tests/provision-isolated-db.mjs";
import { runChainCheck, formatChainCheckResult } from "./chain-check.js";
import { verifyChainReport } from "../src/lib/audit-chain.js";

const EPOCH = Date.parse("2021-03-04T05:06:07.000Z");

/**
 * The canonical chain payload, written out independently of the code under
 * test. Mirrors src/lib/audit-chain.ts `chainPayload` — if that shape ever
 * changes, the valid-chain case below fails loudly instead of silently
 * agreeing with itself.
 */
function chainHash(e: Record<string, unknown>, prev: string): string {
  const payload = JSON.stringify({
    id: e.id,
    tenantId: e.tenantId,
    actorId: e.actorId,
    action: e.action,
    targetType: e.targetType,
    targetId: e.targetId,
    beforeJson: e.beforeJson ?? null,
    afterJson: e.afterJson ?? null,
    createdAt: e.createdAt,
    prevHash: prev,
  });
  return createHash("sha256").update(payload).digest("hex");
}

let prisma: any;
let root = "";
let dbPath = "";

/** Replace the audit table with a freshly built chain. */
async function seedChain(rows: Array<Record<string, unknown>>): Promise<void> {
  await prisma.auditEvent.deleteMany({});
  // Deliberately inserted out of chain order: chain order is createdAt asc, so
  // a verifier that trusted insertion order would disagree with the writer.
  for (const r of [...rows].reverse()) {
    // Dialect parity: on sqlite the JSON columns are TEXT (lib/db.ts
    // isSqliteUrl() + JSON.stringify at every writer), on postgres they are
    // native Json. The throwaway database here is always file:, but going
    // through the shared helper keeps the fixture honest on both.
    const data: any = { ...r };
    for (const k of ["beforeJson", "afterJson"]) {
      if (typeof data[k] === "object" && data[k] !== null) data[k] = JSON.stringify(data[k]);
    }
    await prisma.auditEvent.create({ data });
  }
}

type Row = Record<string, unknown>;

function chain(rows: Array<Omit<Row, "prevHash" | "hashChain">>): Row[] {
  const out: Row[] = [];
  let prev = "genesis";
  for (const [i, r] of rows.entries()) {
    const e: Row = {
      tenantId: "t_default",
      actorId: null,
      beforeJson: null,
      ...r,
      createdAt: new Date(EPOCH + i * 1000).toISOString(),
      prevHash: prev,
    };
    e.hashChain = chainHash(e, prev);
    prev = String(e.hashChain);
    out.push(e);
  }
  return out;
}

const THREE: Array<Omit<Row, "prevHash" | "hashChain">> = [
  { id: "t36link1", action: "t36.one", targetType: "test", targetId: "1", afterJson: { n: 1 } },
  { id: "t36link2", action: "t36.two", targetType: "test", targetId: "2", afterJson: { n: 2 } },
  { id: "t36link3", action: "t36.three", targetType: "test", targetId: "3", afterJson: { n: 3 } },
];

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), "vmr-chain-contract-"));
  const provisioned = await provisionIsolatedTestDb({ root, mode: "ci", stageMsu: false });
  dbPath = provisioned.databasePath;
  const { PrismaClient } = await import("@prisma/client");
  prisma = new PrismaClient({ datasources: { db: { url: provisioned.databaseUrl } } });
}, 300000);

afterAll(async () => {
  if (prisma) await prisma.$disconnect().catch(() => {});
  if (root) await rm(root, { recursive: true, force: true });
});

describe("chain-check exit contract", () => {
  it("exits 0 on an intact chain, in chain order not insertion order", async () => {
    await seedChain(chain(THREE));
    const r = await runChainCheck(dbPath, { quiet: true });
    expect(r.rows).toBe(3);
    expect(r.exitCode).toBe(0);
    expect(r.ok).toBe(true);
    expect(r.mismatches).toEqual([]);
    expect(r.linkBreaks).toEqual([]);
    expect(formatChainCheckResult(r)).toMatch(/CHAIN INTACT/);
  });

  it("exits nonzero for a CONTENT mutation (rewritten payload)", async () => {
    const rows = chain(THREE);
    await seedChain(rows);
    const good = await runChainCheck(dbPath, { quiet: true });
    expect(good.exitCode).toBe(0);
    // Tamper the middle row's payload only; hashChain and links are left alone,
    // exactly what an in-place row edit looks like.
    await prisma.auditEvent.update({
      where: { id: "t36link2" },
      data: { afterJson: JSON.stringify({ n: 999 }) },
    });
    const bad = await runChainCheck(dbPath, { quiet: true });
    expect(bad.exitCode).not.toBe(0);
    expect(bad.ok).toBe(false);
    expect(bad.mismatches.map((m: any) => m.id)).toContain("t36link2");
    // Discrimination: a CONTENT edit leaves every link intact, so the gate must
    // report exactly this class and not a blanket "everything after it broke".
    expect(bad.linkBreaks).toEqual([]);
    expect(formatChainCheckResult(bad)).toMatch(/CHAIN BROKEN/);
    expect(formatChainCheckResult(bad)).toMatch(/recomputed hash/);
  });

  it("exits nonzero for a STORED-LINK-ONLY mutation (hashes all intact)", async () => {
    // THE regression. Only the `prevHash` COLUMN of the middle row is
    // rewritten. Its own hashChain still reproduces (it was computed with the
    // real preceding hash, and the verifier feeds the preceding row's hash into
    // the payload), so a recompute-only checker reports a clean chain.
    await seedChain(chain(THREE));
    expect((await runChainCheck(dbPath, { quiet: true })).exitCode).toBe(0);
    const realLink = String(chain(THREE)[1].prevHash);
    await prisma.auditEvent.update({
      where: { id: "t36link2" },
      data: { prevHash: "f".repeat(64) },
    });
    const r = await runChainCheck(dbPath, { quiet: true });
    expect(r.mismatches).toEqual([]); // content is untouched: only the link moved
    expect(r.exitCode).not.toBe(0);
    expect(r.ok).toBe(false);
    expect(r.linkBreaks.map((l: any) => l.id)).toContain("t36link2");
    expect(r.reasons.join(" ")).toMatch(/prevHash/i);
    expect(r.linkBreaks.find((l: any) => l.id === "t36link2")!.expected).toBe(realLink.slice(0, 12));
    expect(formatChainCheckResult(r)).toMatch(/CHAIN BROKEN/);
  });

  it("exits nonzero when a link is NULLed out entirely", async () => {
    await seedChain(chain(THREE));
    await prisma.auditEvent.update({ where: { id: "t36link3" }, data: { prevHash: null } });
    const r = await runChainCheck(dbPath, { quiet: true });
    expect(r.exitCode).not.toBe(0);
    expect(r.linkBreaks.map((l: any) => l.id)).toContain("t36link3");
  });

  it("exits nonzero when a row is DELETED from the middle of the chain", async () => {
    await seedChain(chain(THREE));
    await prisma.auditEvent.delete({ where: { id: "t36link2" } });
    const r = await runChainCheck(dbPath, { quiet: true });
    expect(r.exitCode).not.toBe(0);
    expect(r.linkBreaks.map((l: any) => l.id)).toContain("t36link3");
  });

  it("fails closed (nonzero, not a crash) when the database cannot be read", async () => {
    // An unverifiable chain is not a passing chain: a missing path, a directory
    // and a garbage file must each produce a verdict, not a rejection the
    // launcher can ignore.
    const missing = await runChainCheck(join(root, "does-not-exist.db"), { quiet: true });
    expect(missing.ok).toBe(false);
    expect(missing.exitCode).not.toBe(0);
    expect(missing.reasons.join(" ")).toMatch(/not found/i);
    // Refused WITHOUT creating it: SQLite creates an empty database for a path
    // that does not exist, so a typo'd argument would otherwise litter the tree
    // and then "verify" a chain of zero rows.
    expect(existsSync(join(root, "does-not-exist.db"))).toBe(false);

    const asDir = await runChainCheck(root, { quiet: true });
    expect(asDir.ok).toBe(false);
    expect(asDir.exitCode).not.toBe(0);
    expect(asDir.reasons.join(" ")).toMatch(/not a database file/i);

    const garbagePath = join(root, "garbage.db");
    await writeFile(garbagePath, "this is not a sqlite database at all");
    const garbage = await runChainCheck(garbagePath, { quiet: true });
    expect(garbage.ok).toBe(false);
    expect(garbage.exitCode).not.toBe(0);
    expect(garbage.reasons.join(" ")).toMatch(/unreadable database/i);
  });

  it("tolerates a pre-v2 row (legacy payload shape) as intact, not as tamper", async () => {
    // Guards against a fix that is too strict: a historical row hashed without
    // the null scalar IDENTITY keys (the pre-v2 undefined-drop shape) must
    // still verify, and must still exit 0. Key ORDER matters — the legacy
    // payload is the canonical object minus the dropped keys, in place.
    const createdAt = new Date(EPOCH).toISOString();
    const legacyPayload = JSON.stringify({
      id: "t36legacy", tenantId: "t_default",
      action: "t36.legacy", targetType: "test",
      beforeJson: null, afterJson: { n: 1 }, createdAt, prevHash: "genesis",
    });
    const legacyRow: Row = {
      id: "t36legacy", tenantId: "t_default", actorId: null, action: "t36.legacy",
      targetType: "test", targetId: null, beforeJson: null, afterJson: { n: 1 },
      createdAt, prevHash: "genesis",
      hashChain: createHash("sha256").update(legacyPayload).digest("hex"),
    };
    await seedChain([legacyRow]);
    const r = await runChainCheck(dbPath, { quiet: true });
    expect(r.exitCode).toBe(0);
    expect(r.legacyTolerated).toBe(1);
    expect(formatChainCheckResult(r)).toMatch(/1 pre-v2 row/);
  });

  it("agrees with the verifier the API serves (one derivation, not two)", async () => {
    // The gate must not be a subtly different implementation: same rows in,
    // same verdict out, including the link-break class the old script missed.
    for (const mutate of [false, true]) {
      await seedChain(chain(THREE));
      if (mutate) {
        await prisma.auditEvent.update({ where: { id: "t36link2" }, data: { prevHash: "f".repeat(64) } });
      }
      const rows: any[] = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: "asc" }, { id: "asc" }] });
      const mapped = rows.map((e: any) => ({
        ...e,
        beforeJson: JSON.parse(e.beforeJson ?? "null"),
        afterJson: JSON.parse(e.afterJson ?? "null"),
        createdAt: e.createdAt.toISOString(),
      }));
      const apiVerdict = verifyChainReport(mapped).valid;
      const gateVerdict = (await runChainCheck(dbPath, { quiet: true })).ok;
      expect(gateVerdict).toBe(apiVerdict);
    }
  });

  it("reads the database it is told to, not the ambient DATABASE_URL", async () => {
    // A typo'd/relative path silently verifying the wrong database is the
    // failure mode of an operator gate; the absolute file: URL is pinned.
    await seedChain(chain(THREE));
    const r = await runChainCheck(dbPath, { quiet: true });
    expect(r.database.replace(/\\/g, "/")).toContain("vmr-chain-contract-");
  });
});
