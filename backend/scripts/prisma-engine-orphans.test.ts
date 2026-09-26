/**
 * Contract test for the orphaned Prisma engine temp sweep
 * (backend/scripts/prisma-engine-orphans.ts).
 *
 * The bug this guards against is real and was measured in this checkout:
 * `node_modules/.prisma/client` held 110 files named
 * `query_engine-windows.dll.node.tmpNNNN`, 19,261,952 bytes each, 1.97 GB, every
 * one written inside a single minute. There is ONE generated Prisma client per
 * checkout, `prisma generate` replaces it, and on Windows a loaded engine cannot
 * be overwritten (EPERM on the rename) - so a failed generate abandons a 19 MB
 * temp, and a test run that fires many generates leaves one per attempt.
 *
 * A sweep that deletes files in node_modules is one bad glob away from deleting
 * the only copy of the query engine, and that failure is not clean: the checkout
 * simply cannot open a database, later, in some lane, with no obvious cause.
 * This repo has already had a gate delete the file it was protecting (BE-037), so
 * the refusal cases below are the load-bearing half of this file. They are written
 * against REAL files in a real temp directory - a mock would only prove the mock
 * is called.
 */
import { describe, expect, it, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  sweepPrismaEngineOrphans,
  sweepEngineTempsIn,
  isEngineTempName,
  describeSweep,
} from "./prisma-engine-orphans.js";

const LIVE = "query_engine-windows.dll.node";

let root: string;

function clientDir(which: "prisma" | "prisma-pkg" = "prisma"): string {
  const rel = which === "prisma" ? "node_modules/.prisma/client" : "node_modules/@prisma/client";
  const dir = path.join(root, ...rel.split("/"));
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

/** A realistic orphan: Prisma's own temp naming, next to a live engine. */
function plantOrphan(dir: string, n: number, bytes = 1024): string {
  const p = path.join(dir, `query_engine-windows.dll.node.tmp${10000 + n}`);
  fs.writeFileSync(p, Buffer.alloc(bytes, 7));
  return p;
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-orphan-"));
});
afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe("isEngineTempName", () => {
  it("accepts only an engine name plus Prisma's .tmp<digits> suffix", () => {
    expect(isEngineTempName("query_engine-windows.dll.node.tmp10184")).toBe(true);
    expect(isEngineTempName("libquery_engine-linux-x64.so.tmp7")).toBe(true);
    expect(isEngineTempName("schema-engine-windows.exe.tmp42")).toBe(true);
  });

  it("rejects the live engine, and a suffix with no digits", () => {
    // THE property that makes the sweep safe: the file it must never remove.
    expect(isEngineTempName(LIVE)).toBe(false);
    expect(isEngineTempName("query_engine-windows.dll.node.tmp")).toBe(false);
    expect(isEngineTempName("query_engine-windows.dll.node.tmpabc")).toBe(false);
  });

  it("rejects an unrelated file that merely mentions a temp suffix", () => {
    expect(isEngineTempName("package.json.tmp1")).toBe(false);
    expect(isEngineTempName("index.js.tmp99")).toBe(false);
    expect(isEngineTempName("schema.prisma.tmp5")).toBe(false);
  });

  it("rejects a temp name whose engine half is only a prefix of a real engine", () => {
    expect(isEngineTempName("query_engine.tmp1")).toBe(false);
    expect(isEngineTempName("notquery_engine-windows.dll.node.tmp1")).toBe(false);
  });
});

describe("sweeping a real generated-client directory", () => {
  it("removes the orphans and keeps the live engine and everything else", () => {
    const dir = clientDir();
    const live = path.join(dir, LIVE);
    fs.writeFileSync(live, "engine");
    const a = plantOrphan(dir, 1);
    const b = plantOrphan(dir, 2);
    const index = path.join(dir, "index.js");
    fs.writeFileSync(index, "generated");

    const r = sweepEngineTempsIn(dir);

    expect(r.removed.sort()).toEqual([a, b].sort());
    expect(fs.existsSync(a)).toBe(false);
    expect(fs.existsSync(b)).toBe(false);
    // The two files that must survive.
    expect(fs.existsSync(live)).toBe(true);
    expect(fs.existsSync(index)).toBe(true);
  });

  it("reproduces the measured incident: 110 orphans in one directory all go", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const planted = Array.from({ length: 110 }, (_, i) => plantOrphan(dir, i, 8));

    const r = sweepEngineTempsIn(dir);

    expect(r.removed).toHaveLength(110);
    expect(r.retained).toHaveLength(0);
    expect(fs.readdirSync(dir).filter((n) => n.includes(".tmp"))).toEqual([]);
    for (const p of planted) expect(fs.existsSync(p)).toBe(false);
  });

  it("REFUSES and removes nothing when the directory holds no live engine", () => {
    // A broken checkout where the temps may be the only copies of anything.
    // Cleaning up here would destroy the evidence AND the repair material.
    const dir = clientDir();
    const orphan = plantOrphan(dir, 3);

    const r = sweepEngineTempsIn(dir);

    expect(r.refused).toMatch(/no live Prisma engine/);
    expect(r.refused).toMatch(/prisma generate/); // tells the operator how to repair
    expect(r.removed).toEqual([]);
    expect(fs.existsSync(orphan)).toBe(true);
  });

  it("leaves an ineligible file alone even beside a live engine", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const decoy = path.join(dir, "package.json.tmp1");
    fs.writeFileSync(decoy, "{}");
    const orphan = plantOrphan(dir, 4);

    const r = sweepEngineTempsIn(dir);

    expect(r.removed).toEqual([orphan]);
    expect(fs.existsSync(decoy)).toBe(true);
  });

  it("is idempotent: a second sweep finds nothing and removes nothing", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    plantOrphan(dir, 5);
    plantOrphan(dir, 6);

    const first = sweepEngineTempsIn(dir);
    const second = sweepEngineTempsIn(dir);

    expect(first.removed).toHaveLength(2);
    expect(second.removed).toHaveLength(0);
    expect(second.refused).toBeNull();
    expect(fs.existsSync(path.join(dir, LIVE))).toBe(true);
  });

  it("does not follow a symlink planted under an eligible name", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    // The thing a traversal bug would delete.
    const precious = path.join(root, "precious.txt");
    fs.writeFileSync(precious, "do not delete");
    const link = path.join(dir, "query_engine-windows.dll.node.tmp999");
    let linked = true;
    try {
      fs.symlinkSync(precious, link, "file");
    } catch {
      linked = false; // no symlink privilege on this box
    }
    if (!linked) return; // nothing to prove here; the isFile() guard is asserted above

    const r = sweepEngineTempsIn(dir);

    expect(r.removed).toEqual([]); // a link is not isFile()
    expect(fs.existsSync(link)).toBe(true);
    expect(fs.existsSync(precious)).toBe(true);
    expect(fs.readFileSync(precious, "utf8")).toBe("do not delete");
  });

  it("does not descend into a subdirectory named like an orphan", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const sub = path.join(dir, "query_engine-windows.dll.node.tmp123");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, "keep.txt"), "keep");

    const r = sweepEngineTempsIn(dir);

    expect(r.removed).toEqual([]);
    expect(fs.existsSync(path.join(sub, "keep.txt"))).toBe(true);
  });
});

describe("sweeping the whole checkout", () => {
  it("covers BOTH generated-client directories", () => {
    const a = clientDir("prisma");
    const b = clientDir("prisma-pkg");
    fs.writeFileSync(path.join(a, LIVE), "engine");
    fs.writeFileSync(path.join(b, LIVE), "engine");
    const oa = plantOrphan(a, 7);
    const ob = plantOrphan(b, 8);

    const r = sweepPrismaEngineOrphans(root);

    expect(r.removed.sort()).toEqual([oa, ob].sort());
    expect(r.missingDirs).toEqual([]);
  });

  it("is a no-op on a clean checkout: no removal, no refusal", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    fs.writeFileSync(path.join(dir, "index.js"), "generated");

    const r = sweepPrismaEngineOrphans(root);

    expect(r.removed).toEqual([]);
    expect(r.retained).toEqual([]);
    expect(r.refused).toBeNull();
    expect(describeSweep(r)).toBe("prisma engine orphan sweep: nothing to do");
  });

  it("does NOT fail when the client directories are absent", () => {
    // A fresh checkout that has not run `prisma generate` yet is normal, not an
    // error, and must not make a gate red.
    const r = sweepPrismaEngineOrphans(root);

    expect(r.removed).toEqual([]);
    expect(r.refused).toBeNull();
    expect(r.missingDirs).toHaveLength(2);
  });

  it("surfaces a refusal from either directory and removes nothing anywhere", () => {
    const broken = clientDir("prisma"); // no live engine planted
    const orphan = plantOrphan(broken, 9);
    const good = clientDir("prisma-pkg");
    fs.writeFileSync(path.join(good, LIVE), "engine");
    const orphanInGood = plantOrphan(good, 10);

    const r = sweepPrismaEngineOrphans(root);

    expect(r.refused).toMatch(/no live Prisma engine/);
    // Refusal is a statement about the whole sweep, not just the broken half:
    // if we cannot prove the engine is safe, we delete nothing at all.
    expect(r.removed).toEqual([]);
    expect(fs.existsSync(orphan)).toBe(true);
    expect(fs.existsSync(orphanInGood)).toBe(true);
  });

  it("says what it did, and names a refusal rather than claiming success", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    plantOrphan(dir, 11);
    const ok = sweepPrismaEngineOrphans(root);
    expect(describeSweep(ok)).toMatch(/removed 1 orphaned temp engine file/);

    const brokenRoot = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-orphan-bad-"));
    try {
      const b = path.join(brokenRoot, "node_modules", ".prisma", "client");
      fs.mkdirSync(b, { recursive: true });
      fs.writeFileSync(path.join(b, "query_engine-windows.dll.node.tmp1"), "x");
      const bad = sweepPrismaEngineOrphans(brokenRoot);
      expect(describeSweep(bad)).toMatch(/^prisma engine orphan sweep REFUSED:/);
      expect(describeSweep(bad)).not.toMatch(/removed/);
    } finally {
      fs.rmSync(brokenRoot, { recursive: true, force: true });
    }
  });
});
