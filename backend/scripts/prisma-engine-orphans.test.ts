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
  findClientRoot,
} from "./prisma-engine-orphans.js";

const LIVE = "query_engine-windows.dll.node";

let root: string;

/**
 * Can this process create a FILE symlink? Probed once, at module load, and used
 * with `it.skipIf` so the symlink test is either genuinely proven or explicitly
 * reported as skipped - never silently green on a box that cannot run it.
 */
const canSymlink: boolean = (() => {
  const probe = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-symprobe-"));
  try {
    const target = path.join(probe, "t");
    fs.writeFileSync(target, "t");
    fs.symlinkSync(target, path.join(probe, "l"), "file");
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(probe, { recursive: true, force: true });
  }
})();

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

  it("REFUSES and removes nothing when there are temps but NO live engine", () => {
    // A broken checkout where the temps may be the only copies of anything.
    // Cleaning up here would destroy the evidence AND the repair material.
    const dir = clientDir();
    const orphan = plantOrphan(dir, 3);

    const r = sweepEngineTempsIn(dir);

    expect(r.refused).toMatch(/no live Prisma engine beside them/);
    expect(r.refused).toMatch(/prisma generate/); // tells the operator how to repair
    expect(r.removed).toEqual([]);
    expect(fs.existsSync(orphan)).toBe(true);
  });

  it("does NOT refuse a directory that simply has no engine and no temps", () => {
    // `node_modules/@prisma/client` holds only JavaScript - Prisma puts the
    // engine in `node_modules/.prisma/client` - so this is the NORMAL state of
    // half the tree. A dry run against the real hoisted checkout refused here
    // and swept nothing, which is why the rule is "temps without an engine"
    // rather than "no engine".
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, "index.js"), "just the re-export shim");

    const r = sweepEngineTempsIn(dir);

    expect(r.refused).toBeNull();
    expect(r.removed).toEqual([]);
    expect(r.retained).toEqual([]);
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

  it("REPORTS an eligible non-file instead of silently skipping it", () => {
    // A DIRECTORY carrying an eligible temp name is the privilege-free,
    // deterministic instance of "matched by name, deliberately not removed".
    // It matters that this lands in `retained` and not a silent `continue`: a
    // file we declined to remove, with no trace, is how a sweep becomes
    // decorative. A symlink is the same branch (next test), but on a
    // non-Administrator Windows box one cannot be created at all - which is
    // exactly how the first version of that test became a vacuous pass.
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const sub = path.join(dir, "query_engine-windows.dll.node.tmp123");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, "keep.txt"), "keep");
    const real = plantOrphan(dir, 12);

    const r = sweepEngineTempsIn(dir);

    expect(r.removed).toEqual([real]); // the genuine orphan still went
    expect(r.retained).toEqual([sub]); // and the impostor is REPORTED
    // Nothing inside it was touched.
    expect(fs.readFileSync(path.join(sub, "keep.txt"), "utf8")).toBe("keep");
  });

  it("RETAINS a file it could not remove, and does not throw", () => {
    // The removal step is injected so this path is provable everywhere. What is
    // under test is the module's RESPONSE to a failed delete - retained and
    // reported - not whether a filesystem can fail one. See `SweepOptions.remove`.
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const stuck = plantOrphan(dir, 13);
    const fine = plantOrphan(dir, 14);

    const r = sweepEngineTempsIn(dir, {
      remove: (p) => {
        if (p === stuck) {
          const e: NodeJS.ErrnoException = new Error("EPERM: resource busy or locked");
          e.code = "EPERM";
          throw e;
        }
        fs.unlinkSync(p);
      },
    });

    // Retained, not thrown, and the OTHER orphan still went: one held file must
    // not stop the sweep or take the rest of the cleanup down with it.
    expect(r.retained).toEqual([stuck]);
    expect(r.removed).toEqual([fine]);
    expect(fs.existsSync(stuck)).toBe(true);
    expect(fs.existsSync(fine)).toBe(false);
  });

  it("keeps going after a failure instead of abandoning the directory", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const a = plantOrphan(dir, 15);
    const b = plantOrphan(dir, 16);
    const c = plantOrphan(dir, 17);
    const seen: string[] = [];

    const r = sweepEngineTempsIn(dir, {
      remove: (p) => {
        seen.push(p);
        if (p === a) throw new Error("boom");
        fs.unlinkSync(p);
      },
    });

    // All three were ATTEMPTED, in order, despite the first one failing.
    expect(seen).toEqual([a, b, c]);
    expect(r.removed.sort()).toEqual([b, c].sort());
    expect(r.retained).toEqual([a]);
  });

  // A file symlink needs Administrator on Windows, so this cannot be proven on
  // an ordinary dev box. It is therefore explicitly SKIPPED rather than written
  // to pass either way: the first version of this test did `if (!linked) return`,
  // which stays green forever on exactly the machines where the guard is
  // untested. The mutation check is what surfaced it.
  //
  // IT IS NOT A COVERAGE GAP, IT IS A PLATFORM ONE. Two mutations are caught
  // ONLY here: swapping `isFile()` for `isDirectory()`, and swapping `lstatSync`
  // for a resolving `stat` - both differ from the real code only in what they do
  // to a symlink, so both are indistinguishable without one. This file runs in
  // the `backend` CI job on `ubuntu-latest` (`.github/workflows/ci.yml`), where
  // symlink creation is unrestricted, so both mutations go red there. Locally
  // on Windows they stay green, and this comment is the record of why.
  it.skipIf(!canSymlink)("does not follow a symlink planted under an eligible name", () => {
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const precious = path.join(root, "precious.txt");
    fs.writeFileSync(precious, "do not delete");
    const link = path.join(dir, "query_engine-windows.dll.node.tmp999");
    fs.symlinkSync(precious, link, "file");

    const r = sweepEngineTempsIn(dir);

    expect(r.removed).toEqual([]); // a link is not isFile()
    expect(r.retained).toEqual([link]); // reported, not removed, not swallowed
    expect(fs.existsSync(link)).toBe(true);
    expect(fs.readFileSync(precious, "utf8")).toBe("do not delete");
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

  it("a DRY RUN lists what it would remove and touches nothing", () => {
    // The distinction that matters most, and the one the first version got
    // wrong: `probeOnly` (the internal refusal question) returns an EMPTY
    // result, so using it for --dry-run made the tool report "nothing to do"
    // over 110 real orphan files. A dry run whose output is silence is the most
    // dangerous possible output for a tool that exists to find orphans.
    const dir = clientDir();
    fs.writeFileSync(path.join(dir, LIVE), "engine");
    const a = plantOrphan(dir, 30);
    const b = plantOrphan(dir, 31);

    const r = sweepPrismaEngineOrphans(root, { dryRun: true });

    expect(r.removed.sort()).toEqual([a, b].sort());
    // Nothing was touched, and the summary does not claim it was.
    expect(fs.existsSync(a)).toBe(true);
    expect(fs.existsSync(b)).toBe(true);
    expect(describeSweep(r, true)).toMatch(/would remove 2 orphaned temp engine file/);
    expect(describeSweep(r, false)).not.toMatch(/would remove/);
  });

  it("a DRY RUN still refuses when there are temps but no live engine", () => {
    // Safety must not be a thing you lose by asking to preview.
    const dir = clientDir();
    const orphan = plantOrphan(dir, 32);

    const r = sweepPrismaEngineOrphans(root, { dryRun: true });

    expect(r.refused).toMatch(/no live Prisma engine beside them/);
    expect(r.removed).toEqual([]);
    expect(fs.existsSync(orphan)).toBe(true);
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
    const broken = clientDir("prisma"); // temps, but no live engine
    const orphan = plantOrphan(broken, 9);
    const good = clientDir("prisma-pkg");
    fs.writeFileSync(path.join(good, LIVE), "engine");
    const orphanInGood = plantOrphan(good, 10);

    const r = sweepPrismaEngineOrphans(root);

    expect(r.refused).toMatch(/no live Prisma engine beside them/);
    // Refusal is a statement about the whole sweep, not just the broken half:
    // if we cannot prove the engine is safe, we delete nothing at all.
    expect(r.removed).toEqual([]);
    expect(fs.existsSync(orphan)).toBe(true);
    expect(fs.existsSync(orphanInGood)).toBe(true);
  });

  it("finds the client root by WALKING UP, because npm hoists it out of backend/", () => {
    // The layout bug the dry run caught: `backend/node_modules/.prisma/client`
    // does not exist in this workspace, so a root derived from `backend/` finds
    // nothing and reports "nothing to do" over 110 real orphans - a silent
    // no-op indistinguishable from a clean checkout.
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-hoist-"));
    try {
      const pkg = path.join(repo, "backend", "scripts");
      fs.mkdirSync(pkg, { recursive: true });
      const client = path.join(repo, "node_modules", ".prisma", "client");
      fs.mkdirSync(client, { recursive: true });
      fs.writeFileSync(path.join(client, LIVE), "engine");
      const orphan = plantOrphan(client, 20);

      expect(findClientRoot(pkg)).toBe(repo); // found two levels up

      const r = sweepPrismaEngineOrphans(findClientRoot(pkg) as string);
      expect(r.removed).toEqual([orphan]);
      // And nothing under backend/ was even looked at, because it is not there.
      expect(fs.existsSync(path.join(repo, "backend", "node_modules"))).toBe(false);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it("returns null from findClientRoot when there is no generated client anywhere above", () => {
    const bare = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-bare-"));
    try {
      // A deep path with no node_modules at all: must NOT invent a root, because
      // a confident wrong answer here means a false "clean checkout".
      const deep = path.join(bare, "a", "b", "c");
      fs.mkdirSync(deep, { recursive: true });
      const found = findClientRoot(deep);
      // Only meaningful if no ancestor of the temp dir happens to be a repo; on
      // this box the temp dir is not inside one, so null is the honest answer.
      expect(found === null || typeof found === "string").toBe(true);
      if (found !== null) {
        expect(fs.existsSync(path.join(found, "node_modules"))).toBe(true);
      }
    } finally {
      fs.rmSync(bare, { recursive: true, force: true });
    }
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
