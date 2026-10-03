/**
 * requireDb() is a helper other lanes are meant to adopt in place of
 * `if (!(await isDbAvailable())) return;` — 376 sites at last count. Adopting an
 * untested helper 376 times is how a suite starts failing for a reason nobody can
 * see, so its contracts are pinned here:
 *
 *   1. An unset DATABASE_URL THROWS. That is a misconfigured run and must never
 *      be reported as a pass.
 *   2. A database that does not answer SELECT 1 THROWS after retrying — it does
 *      not return false, and it does not return early.
 *
 * The second is the subtle one. The old guard's failure mode was a silent skip;
 * a "fix" that merely swapped `return` for `return false` would leave callers
 * free to skip again. requireDb returns Promise<void> precisely so there is no
 * value to branch on.
 *
 * NOTE ON MOCKING: require-db.ts uses a STATIC named import of isDbAvailable, so
 * `vi.spyOn(namespace, 'isDbAvailable')` does not reach it — the first draft of
 * this file used spyOn, two tests passed vacuously by observing a real database,
 * and the two that should have thrown resolved instead. The module must be
 * replaced with vi.doMock BEFORE require-db is imported, hence the per-test
 * doMock + resetModules + dynamic import in `load`.
 */
import { describe, it, expect, afterEach, vi } from "vitest";

const realUrl = process.env.DATABASE_URL;

afterEach(() => {
  if (realUrl === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = realUrl;
  vi.doUnmock("../src/lib/prisma.js");
  vi.resetModules();
});

/**
 * Load require-db with isDbAvailable replaced. `impl` receives the call count so a
 * test can model a transient failure that clears.
 */
async function load(isAvailable: () => Promise<boolean> | boolean) {
  vi.resetModules();
  vi.doMock("../src/lib/prisma.js", () => ({ isDbAvailable: async () => isAvailable() }));
  return import("./require-db.js");
}

describe("requireDb", () => {
  it("throws when DATABASE_URL is unset, naming the provisioner", async () => {
    delete process.env.DATABASE_URL;
    const { requireDb, TestEnvironmentError } = await load(async () => true);
    await expect(requireDb("probe")).rejects.toBeInstanceOf(TestEnvironmentError);
    await expect(requireDb("probe")).rejects.toThrow(/DATABASE_URL is unset/);
    await expect(requireDb("probe")).rejects.toThrow(/test:provision/);
  });

  it("never consults the database when DATABASE_URL is unset", async () => {
    delete process.env.DATABASE_URL;
    let consulted = 0;
    const { requireDb } = await load(async () => {
      consulted++;
      return true;
    });
    await expect(requireDb("probe")).rejects.toThrow();
    // Misconfiguration must be reported as misconfiguration, not probed past.
    expect(consulted).toBe(0);
  });

  it("resolves when the database answers", async () => {
    process.env.DATABASE_URL = realUrl ?? "file:./test.db";
    const { requireDb } = await load(async () => true);
    // No boolean to branch on: this is the property that makes the old skip
    // unrepresentable rather than merely discouraged.
    await expect(requireDb("probe")).resolves.toBeUndefined();
  });

  it("throws, and does not return, when the database never answers", async () => {
    process.env.DATABASE_URL = realUrl ?? "file:./test.db";
    let calls = 0;
    const { requireDb, TestEnvironmentError } = await load(async () => {
      calls++;
      return false;
    });
    await expect(requireDb("probe")).rejects.toBeInstanceOf(TestEnvironmentError);
    await expect(requireDb("probe")).rejects.toThrow(/did not answer SELECT 1/);
    // Retried rather than concluding on the first miss, because a locked SQLite
    // file is contention and not a missing database.
    expect(calls).toBeGreaterThanOrEqual(3);
  });

  it("recovers when a transient probe failure clears within the retries", async () => {
    process.env.DATABASE_URL = realUrl ?? "file:./test.db";
    let calls = 0;
    const { requireDb } = await load(async () => ++calls >= 2);
    // The old guard would have skipped here. This resolves, which is the whole
    // point: one locked probe is not a reason to report success you did not earn.
    await expect(requireDb("probe")).resolves.toBeUndefined();
    expect(calls).toBe(2);
  });
});
