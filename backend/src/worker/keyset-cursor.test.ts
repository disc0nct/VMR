// P2 Task 16 / WK-009 + WK-015: the keyset cursor primitive's own contract.
//
// This file does NOT walk a fixture array and call a local stub. Every case
// drives the REAL `nextKeysetPage` with an in-memory loader that implements
// Prisma's `where`/`orderBy`/`take` semantics against a mutable set, so the
// predicate the production query receives is the thing under test. `keysetPage`
// compiles to exactly the `(predicate, orderBy, limit+1)` call the real
// Prisma loaders compile to in worker/auto-dispatch.ts and
// modules/posture/routes.ts.
//
// A cursor test that only walks the happy path proves nothing: the whole point
// of a keyset is what it does when the set changes underneath it. Each property
// below is a separate, named case.
import { beforeEach, describe, expect, it } from "vitest";
import {
  beginKeysetPass, closeKeysetPass, comparePositions, keysetOrderBy, keysetPredicate,
  newKeysetTraversal, nextKeysetPage,
  type KeysetPage, type KeysetPosition, type KeysetSpec,
} from "./keyset-cursor.js";

interface Row { id: string; key: number | string; [field: string]: any; }

/** A mutable, ordered row set plus a Prisma-shaped loader over it. */
class Set_ {
  rows: Row[] = [];
  spec: KeysetSpec;
  /** Every `take` the loader was handed - the offset regression watches this. */
  takes: number[] = [];
  calls = 0;

  constructor(spec: KeysetSpec) { this.spec = spec; }

  seed(rows: Row[]) { this.rows = rows.map((r) => ({ ...r })); return this; }

  /**
   * Prisma where-semantics for exactly the predicate shapes keysetPredicate
   * emits: `{OR:[{k:{gt|lt}},{AND:[{k:{equals}},{id:{gt}}]}]}` and `null`.
   */
  matches(row: Row, where: any): boolean {
    if (where === null || where === undefined) return true;
    const cmp = (field: string, op: string, value: any): boolean => {
      const a = row[field] as any; const b: any = value;
      if (op === "equals") return String(a) === String(b);
      // Numbers compare numerically; ISO date strings compare lexicographically,
      // which is the same order as the Date they encode.
      if (typeof a === "number" && typeof b === "number") return op === "gt" ? a > b : a < b;
      return op === "gt" ? String(a) > String(b) : String(a) < String(b);
    };
    if (Array.isArray(where.OR)) return where.OR.some((clause: any) => this.matches(row, clause));
    if (Array.isArray(where.AND)) return where.AND.every((clause: any) => this.matches(row, clause));
    for (const [field, cond] of Object.entries(where) as Array<[string, any]>) {
      for (const [op, value] of Object.entries(cond)) if (!cmp(field, op, value)) return false;
    }
    return true;
  }

  // Arrow, not a method: `Array.prototype.sort` calls its comparator unbound,
  // so a method reference would lose `this` (and the spec it orders by).
  order = (a: Row, b: Row): number => {
    for (const clause of keysetOrderBy(this.spec)) {
      for (const [field, dir] of Object.entries(clause)) {
        const av = a[field] as any; const bv = b[field] as any;
        const cmp = typeof av === "number" && typeof bv === "number" ? av - bv : String(av) < String(bv) ? -1 : String(av) > String(bv) ? 1 : 0;
        if (cmp !== 0) return dir === "desc" ? -cmp : cmp;
      }
    }
    return 0;
  }

  load = async (where: any, orderBy: Array<Record<string, "asc" | "desc">>, take: number): Promise<Row[]> => {
    this.calls++;
    this.takes.push(take);
    expect(orderBy).toEqual(keysetOrderBy(this.spec)); // the order IS the cursor's contract
    return this.rows.filter((r) => this.matches(r, where)).sort(this.order).slice(0, take);
  };

  page(position: KeysetPosition | null, limit: number, visited?: Set<string>): Promise<KeysetPage<Row>> {
    return nextKeysetPage(this.load, position, { limit, spec: this.spec, visited });
  }
}

const RISK: KeysetSpec = { keyField: "key", idField: "id", direction: "desc" };
const AGE: KeysetSpec = { keyField: "key", idField: "id", direction: "asc" };

/** Rows a real fleet produces: risk is bucketed, so nearly every key TIES. */
function tiedRisks(ids: string[], score: number): Row[] {
  return ids.map((id) => ({ id, key: score }));
}

let set: Set_;
beforeEach(() => { set = new Set_(RISK); });

describe("the keyset order is TOTAL, not merely sorted", () => {
  it("delivers every row of a tie block exactly once, one row per page", async () => {
    // 12 rows, ALL with the identical sort key. A cursor on the key alone
    // cannot order these; one on (key, id) can.
    const ids = Array.from({ length: 12 }, (_, i) => `f${String(i).padStart(2, "0")}`);
    set.seed(tiedRisks(ids, 95));

    const seen: string[] = [];
    const visited = new Set<string>();
    let cursor: KeysetPosition | null = null;
    for (let guard = 0; guard < 40; guard++) {
      const page = await set.page(cursor, 1, visited);
      for (const r of page.rows) seen.push(r.id);
      if (!page.hasMore) break;
      cursor = page.next;
    }
    expect(seen.slice().sort()).toEqual(ids.slice().sort());
    expect(seen).toHaveLength(ids.length);
    expect(new Set(seen).size).toBe(ids.length);
  });

  it("comparePositions is a strict total order: equal keys fall through to the id", () => {
    const a: KeysetPosition = { key: 95, id: "a" };
    const b: KeysetPosition = { key: 95, id: "b" };
    const c: KeysetPosition = { key: 99, id: "a" };
    expect(comparePositions(a, b, RISK)).toBe(-1);
    expect(comparePositions(b, a, RISK)).toBe(1);
    expect(comparePositions(a, a, RISK)).toBe(0);
    // desc on the key, asc on the id: 99 sorts before 95.
    expect(comparePositions(c, a, RISK)).toBe(-1);
    expect(comparePositions(a, c, AGE)).toBe(-1);
  });

  it("emits a lexicographic predicate on (key, id), never a bare key comparison", () => {
    expect(keysetPredicate(null, RISK)).toBeNull();
    expect(keysetPredicate({ key: 95, id: "f07" }, RISK)).toEqual({
      OR: [{ key: { lt: 95 } }, { AND: [{ key: { equals: 95 } }, { id: { gt: "f07" } }] }],
    });
    expect(keysetPredicate({ key: 95, id: "f07" }, AGE)).toEqual({
      OR: [{ key: { gt: 95 } }, { AND: [{ key: { equals: 95 } }, { id: { gt: "f07" } }] }],
    });
  });
});

describe("a row inserted BEHIND the cursor is not skipped", () => {
  it("delivers a row inserted after page 1 that sorts after the cursor", async () => {
    set.seed(tiedRisks(["f00", "f01", "f02", "f03", "f04", "f05"], 95));
    const first = await set.page(null, 3);
    expect(first.rows.map((r) => r.id)).toEqual(["f00", "f01", "f02"]);

    // Inserted mid-walk, still inside the region the cursor has not reached.
    set.rows.push({ id: "f99", key: 91 });
    set.rows.sort(set.order);

    const second = await set.page(first.next, 3);
    expect(second.rows.map((r) => r.id)).toEqual(["f03", "f04", "f05"]);

    const third = await set.page(second.next, 3);
    // 91 is BELOW every delivered row, so the walk reaches it. An offset would
    // have started its third page at row 6 of a now-7-row set and never read it.
    expect(third.rows.map((r) => r.id)).toEqual(["f99"]);
    expect(third.hasMore).toBe(false);
  });

  it("reads limit+1 rows so hasMore is a fact, and never asks for an offset", async () => {
    set.seed(tiedRisks(["a", "b", "c", "d", "e"], 95));
    const p1 = await set.page(null, 2);
    expect(set.takes).toEqual([3]); // limit+1, never limit
    expect(p1.rows).toHaveLength(2);
    expect(p1.hasMore).toBe(true);
    // The loader is handed a PREDICATE, so there is nowhere for `skip` to live.
    expect(set.takes.every((t) => t === 3)).toBe(true);
  });
});

describe("a row ALREADY delivered is not delivered again", () => {
  it("does not re-deliver a row whose key moved down but still sorts after the cursor", async () => {
    set.seed([{ id: "a", key: 99 }, { id: "b", key: 98 }, { id: "c", key: 97 }, { id: "d", key: 96 }]);
    const first = await set.page(null, 2);
    expect(first.rows.map((r) => r.id)).toEqual(["a", "b"]);

    // "a" is re-scored from 99 to 97.5: it now sorts AFTER the cursor (98), so a
    // bare keyset predicate hands it straight back. Without the per-pass visit
    // set that is a second evaluation of the same finding - a duplicate
    // remediation task.
    set.rows[0] = { id: "a", key: 97.5 };
    set.rows.sort(set.order);

    const naive = await set.page(first.next, 2);
    expect(naive.rows.map((r) => r.id)).toEqual(["a", "c"]); // the duplicate is REAL

    const visited = new Set<string>(["a", "b"]);
    const guarded = await set.page(first.next, 2, visited);
    expect(guarded.repeats).toBe(1);
    expect(guarded.rows.map((r) => r.id)).toEqual(["c"]); // and it is filtered out
    // The repeat is still COUNTED: churn has a price and it is reported, not
    // silently absorbed.
    expect(guarded.repeats).toBe(1);
  });
});

describe("a MUTATED sort key cannot loop the walk forever", () => {
  it("advances on a page that is ENTIRELY repeats (a kept-row cursor would spin here)", async () => {
    set.seed([{ id: "a", key: 90 }, { id: "b", key: 89 }, { id: "c", key: 88 }, { id: "d", key: 87.5 }]);
    const visited = new Set<string>();
    const delivered: string[] = [];

    const p1 = await set.page(null, 2, visited);
    delivered.push(...p1.rows.map((r) => r.id));
    expect(delivered).toEqual(["a", "b"]);

    // Both delivered rows are re-scored BELOW the rows the walk has not reached,
    // so they now sort after the cursor and a bare keyset predicate returns them
    // again.
    set.rows[0] = { id: "a", key: 87 };
    set.rows[1] = { id: "b", key: 86.9 };
    set.rows.sort(set.order);
    const p2 = await set.page(p1.next, 2, visited);
    delivered.push(...p2.rows.map((r) => r.id));
    expect(p2.rows.map((r) => r.id)).toEqual(["c", "d"]);
    expect(p2.hasMore).toBe(true);
    expect(delivered).toEqual(["a", "b", "c", "d"]);

    const p3 = await set.page(p2.next, 2, visited);
    // This page is nothing but rows the pass already delivered: `rows` is EMPTY.
    // If the next cursor came from the last row KEPT there would be no cursor at
    // all and the walk would sit on this page until the heat death of the
    // universe. It comes from the last row the QUERY returned instead.
    expect(p3.rows).toEqual([]);
    expect(p3.repeats).toBe(2);
    expect(p3.next).not.toBeNull();
    expect(p3.hasMore).toBe(false); // and it terminates rather than spinning
    // No row was delivered twice across the whole churned walk.
    expect(delivered.slice().sort()).toEqual(["a", "b", "c", "d"]);
    expect(new Set(delivered).size).toBe(delivered.length);
  });

  it("a row whose key jumps ABOVE the cursor is deferred and retried by the next pass, never dropped", async () => {
    // "z" is still eligible but its risk is raised to sit above the cursor
    // before the walk gets there. A forward keyset walk CANNOT see it again -
    // so the run must say so, and the next pass (which starts at the top) must
    // actually reach it.
    set.seed([{ id: "a", key: 99 }, { id: "b", key: 98 }, { id: "z", key: 97 }]);
    const traversal = newKeysetTraversal();
    const seen: string[] = [];

    const first = await set.page(traversal.cursor, 2, traversal.visited);
    seen.push(...first.rows.map((r) => r.id));
    traversal.cursor = first.next;
    // z is re-scored above the cursor while the walk is at a.
    set.rows[2] = { id: "z", key: 100 };
    set.rows.sort(set.order);

    let guard = 0;
    while (traversal.cursor && guard++ < 10) {
      const page = await set.page(traversal.cursor, 2, traversal.visited);
      seen.push(...page.rows.map((r) => r.id));
      traversal.cursor = page.hasMore ? page.next : null;
    }
    expect(seen).toEqual(["a", "b"]); // z is genuinely unreachable this pass
    expect(seen).not.toContain("z");
    closeKeysetPass(traversal, set.rows.length);
    expect(traversal.deferred).toBe(1); // and it is REPORTED, not swallowed

    // Next pass starts at the top and reaches it.
    beginKeysetPass(traversal);
    expect(traversal.cursor).toBeNull();
    const retry: string[] = [];
    guard = 0;
    let cursor: KeysetPosition | null = null;
    do {
      const page = await set.page(cursor, 2, traversal.visited);
      retry.push(...page.rows.map((r) => r.id));
      cursor = page.hasMore ? page.next : null;
    } while (cursor && guard++ < 10);
    expect(retry[0]).toBe("z");
    expect(new Set(retry).size).toBe(retry.length);
  });

  it("a row DELETED behind the cursor does not stall or skip the rest of the walk", async () => {
    set.seed(tiedRisks(["a", "b", "c", "d", "e", "f"], 95));
    const traversal = newKeysetTraversal();
    const seen: string[] = [];
    const first = await set.page(traversal.cursor, 2, traversal.visited);
    seen.push(...first.rows.map((r) => r.id));
    traversal.cursor = first.next;

    // Deletion behind the cursor: with `skip` the whole tail shifts one place
    // left and the row at the old offset is never read. The keyset predicate
    // does not care that earlier rows vanished.
    set.rows = set.rows.filter((r) => r.id !== "a" && r.id !== "b");

    let guard = 0;
    while (traversal.cursor && guard++ < 10) {
      const page = await set.page(traversal.cursor, 2, traversal.visited);
      seen.push(...page.rows.map((r) => r.id));
      traversal.cursor = page.hasMore ? page.next : null;
    }
    expect(seen).toEqual(["a", "b", "c", "d", "e", "f"]);
    closeKeysetPass(traversal, set.rows.length);
    expect(traversal.deferred).toBe(0); // nothing eligible went undelivered
  });
});

describe("deletion between pages inside one walk (the posture shape)", () => {
  it("drains an ascending updatedAt order with a tie and a mid-walk delete", async () => {
    const age = new Set_(AGE);
    // 401 rows, all sharing ONE updatedAt millisecond - a bulk import. Only the
    // id tiebreaker can order them.
    const stamp = "2026-09-25T00:00:00.000Z";
    age.seed(Array.from({ length: 401 }, (_, i) => ({ id: `p${String(i).padStart(3, "0")}`, key: stamp })));
    const traversal = newKeysetTraversal();
    const seen: string[] = [];
    // Row 200 is "collected by an agent" between page reads: it leaves the set.
    const dropped = "p200";
    let guard = 0;
    while (guard++ < 50) {
      const page = await age.page(traversal.cursor, 200, traversal.visited);
      seen.push(...page.rows.map((r) => r.id));
      if (guard === 1) age.rows = age.rows.filter((r) => r.id !== dropped);
      if (!page.hasMore) break;
      traversal.cursor = page.next;
    }
    expect(seen).toHaveLength(400);
    expect(seen).not.toContain(dropped);
    expect(new Set(seen).size).toBe(400);
    // Every survivor was read, in the total order, with no repeat.
    const expected = age.rows.map((r) => r.id);
    expect(seen.slice().sort()).toEqual(expected.slice().sort());
    expect(traversal.repeats).toBe(0);
  });
});
