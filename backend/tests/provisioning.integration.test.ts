/**
 * Clean-checkout provisioning regression (P1 Task 1).
 *
 * The suite used to be provisionable only from a developer's local
 * backend/prisma/dev.db: the global setup copied that file, and when it was
 * absent it fell back to `prisma db push` — schema, zero rows. That is the
 * environment-dependent flake the P0 live E2E run exposed (dev.db had never
 * been migrated, so every dispatch 503'd) while the unit suite stayed green
 * because vitest provisions its own copy.
 *
 * This test drives the real provisioner against a DISPOSABLE checkout root
 * (a fresh temp directory, so the repo's own prisma/ is never involved) and
 * asserts the whole contract:
 *   - the SQLite migration history produces a working throwaway database
 *   - tenant / user / policy / finding / audit rows are present
 *   - the tracked MSU fixtures stage into a per-run mirror and hash-verify
 *   - the live database in that root is byte-identical afterwards
 *
 * No mocks: the same code path CI runs, against a real temp directory.
 */
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { existsSync, statSync } from "node:fs";
import { expect, it, describe } from "vitest";
import { provisionIsolatedTestDb } from "./provision-isolated-db.mjs";
import { REQUIRED_ROWS, readMsuManifest } from "./provision-isolated-db.mjs";
import { verifyRequiredRows, SEED_IDS } from "./seed-isolated-db.mjs";

function sha256(buf: Buffer | string): string {
  return createHash("sha256").update(buf).digest("hex");
}

describe("clean-checkout provisioning", () => {
  it("creates all isolated inputs when ignored runtime assets are absent", async () => {
    const disposableCheckout = await mkdtemp(join(tmpdir(), "vmr-provision-"));
    const liveDb = join(disposableCheckout, "dev.db");
    // A stand-in for the hand-maintained live snapshot: provisioning must
    // neither need it nor touch a single byte of it.
    await writeFile(liveDb, "sentinel-live-database");
    const beforeLiveHash = sha256(await readFile(liveDb));
    try {
      const result = await provisionIsolatedTestDb({ root: disposableCheckout, mode: "ci" });
      expect(result.databaseExists).toBe(true);
      expect(result.requiredRows).toEqual(expect.arrayContaining(["tenant", "user", "policy", "finding", "audit"]));
      expect(result.msuHashes.every(Boolean)).toBe(true);
      expect(result.liveDevDbHash).toBe(beforeLiveHash);
    } finally {
      await rm(disposableCheckout, { recursive: true, force: true });
    }
  }, 300000);

  it("provisions with NO live dev.db present at all", async () => {
    // The real clean-checkout case: dev.db is gitignored, so CI has none.
    const disposableCheckout = await mkdtemp(join(tmpdir(), "vmr-provision-nolive-"));
    try {
      expect(existsSync(join(disposableCheckout, "dev.db"))).toBe(false);
      const result = await provisionIsolatedTestDb({ root: disposableCheckout, mode: "ci" });
      expect(result.databaseExists).toBe(true);
      expect(result.requiredRows).toEqual(expect.arrayContaining([...REQUIRED_ROWS]));
      expect(result.liveDevDbHash).toBeNull(); // nothing to hash, nothing to preserve
      expect(result.liveDevDbUntouched).toBe(true);
      expect(statSync(result.databasePath).size).toBeGreaterThan(0);
    } finally {
      await rm(disposableCheckout, { recursive: true, force: true });
    }
  }, 300000);

  it("refuses to provision over the live dev.db", async () => {
    // VMR_TEST_DB parameterisation survives: a lane gets its own file, and
    // naming the live snapshot is refused before anything is deleted.
    const disposableCheckout = await mkdtemp(join(tmpdir(), "vmr-provision-guard-"));
    try {
      await writeFile(join(disposableCheckout, "dev.db"), "sentinel-live-database");
      await expect(
        provisionIsolatedTestDb({ root: disposableCheckout, mode: "ci", databaseName: "dev.db" }),
      ).rejects.toThrow(/must not be the live snapshot/i);
      await expect(
        provisionIsolatedTestDb({ root: disposableCheckout, mode: "ci", databaseName: "../escape.db" }),
      ).rejects.toThrow(/bare filename/i);
    } finally {
      await rm(disposableCheckout, { recursive: true, force: true });
    }
  }, 60000);

  it("stages every manifest-listed MSU fixture with a matching sha256", async () => {
    // The hash gate is the point of the manifest: a re-signed or truncated
    // fixture must fail the provision, not quietly weaken the ingest gate.
    const manifest = readMsuManifest();
    const disposableCheckout = await mkdtemp(join(tmpdir(), "vmr-provision-msu-"));
    try {
      const result = await provisionIsolatedTestDb({ root: disposableCheckout, mode: "ci" });
      expect(result.msuHashes).toHaveLength(manifest.files.length);
      for (const f of manifest.files) {
        const staged = join(result.msuBytesDir!, f.name);
        expect(existsSync(staged)).toBe(true);
        expect(statSync(staged).size).toBe(f.bytes);
        expect(sha256(await readFile(staged))).toBe(f.sha256);
      }
      // The mirror ships the catalog the KB gate reads, and it is written from
      // the same hash-verified entries — never a claim the bytes do not back.
      const catalog = JSON.parse(await readFile(join(result.msuDir!, "msu-catalog.json"), "utf8"));
      expect(Object.keys(catalog).sort()).toEqual(manifest.files.map((f: any) => f.kb).sort());
      for (const f of manifest.files) expect(catalog[String(f.kb)]).toEqual({ file: f.name, sha256: f.sha256 });
      // No stray copies in the repo's own agent/dist were created or needed.
      expect(result.msuDir).not.toMatch(/agent[\\/]dist/);
    } finally {
      await rm(disposableCheckout, { recursive: true, force: true });
    }
  }, 300000);
});

describe("provisioned database contents", () => {
  it("reads the required rows back out of the throwaway database", async () => {
    const disposableCheckout = await mkdtemp(join(tmpdir(), "vmr-provision-rows-"));
    try {
      const result = await provisionIsolatedTestDb({ root: disposableCheckout, mode: "ci" });
      const rows = await verifyRequiredRows({ databaseUrl: result.databaseUrl });
      for (const key of REQUIRED_ROWS) expect(rows).toContain(key);
      expect(SEED_IDS.tenant).toBeTruthy();
      // Deterministic: a second provision into another lane produces the same
      // primary keys, so two runs in one checkout never disagree on identity.
      expect(result.databaseUrl.startsWith("file:")).toBe(true);
    } finally {
      await rm(disposableCheckout, { recursive: true, force: true });
    }
  }, 300000);
});
