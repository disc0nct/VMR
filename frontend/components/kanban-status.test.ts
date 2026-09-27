/**
 * The dashboard kanban's status coverage, asserted on what it PAINTS.
 *
 * R8 Win-B1: the kanban bucketed every unknown task status into
 * pending_approval, inflating "Pending 6" to "Pending 20" (13 rejected + 1
 * verify_failed mis-filed). Every backend task status gets its own column;
 * anything still-unknown is surfaced, never silently filed as pending.
 *
 * WHY THIS IS NOT A SOURCE SCAN. The previous version of this file read
 * `widgets.tsx` and `app/remediations/page.tsx` and asserted they contained the
 * strings "rejected" and "verify_failed". Both words appear in the file's own
 * comment explaining exactly this bug, so the assertion was satisfied by the
 * documentation of the defect. It could not fail if the columns were deleted:
 * revert the `ORDER` to the old `t.status === "rejected" ? ... : "pending_approval"`
 * fold and both greps stay green while the dashboard is wrong again.
 *
 * What decides the contract is where each task LANDS, so that is what is
 * asserted: for every status the backend can put on a task, a task carrying it
 * increments that status's column and NO OTHER column. The count is read out of
 * the painted header (`<HUMAN LABEL> • N`), through the column's own
 * `/remediations?status=<k>` link, so a column that disappeared, or a task that
 * landed in the wrong one, is visible as a number.
 *
 * The 11 statuses below are this file's own statement of the backend vocabulary,
 * in the shape `shell-nav-gates.test.tsx` uses for the per-role nav: restated as
 * the EXPECTED outcome, not read from the code, so they cannot drift with it and
 * a status the server adds turns this red until someone decides where it goes.
 */
import { describe, expect, it } from "vitest";
import { childrenOf, createHookHost, nodeText, walk } from "../lib/hook-host";
import { RemediationKanban } from "./widgets";

/** Every status the backend `TaskStatus` can carry, in the kanban's own order. */
const BACKEND_TASK_STATUSES = [
  "pending_approval",
  "scheduled",
  "dispatched",
  "executing",
  "success",
  "failed",
  "verified",
  "rolled_back",
  "rejected",
  "verify_failed",
  "cancelled",
];

/** The two the original bug mis-filed, named so a failure reads as the regression. */
const REGESSED = ["rejected", "verify_failed"];

const task = (status: string, id: string) => ({
  id: `t-${id}`,
  status,
  action: `act-${id}`,
  deviceId: `dev-${id}`,
  findingId: `f-${id}`,
});

/**
 * The count each column PAINTED, keyed by the status its link targets.
 *
 * A column is located by its own `href` rather than by its position, so a
 * reordered or dropped column moves the number instead of shifting the answer
 * onto a neighbouring status.
 */
function paintedColumnCounts(tree: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  walk(tree, (el: any) => {
    const href = typeof el.props?.href === "string" ? el.props.href : null;
    if (!href) return undefined;
    const m = /\/remediations\?status=([a-z_]+)$/.exec(href);
    if (!m) return undefined;
    // The header is the first `• N` in the column's own text.
    const c = /•\s*(\d+)/.exec(nodeText(el));
    if (!c) throw new Error(`kanban: the ${m[1]} column painted no count; text was ${JSON.stringify(nodeText(el))}`);
    out[m[1]] = Number(c[1]);
    return undefined;
  });
  return out;
}

const render = (tasks: any[]) => {
  const host = createHookHost(RemediationKanban as any, { tasks, hostById: {} });
  host.render();
  return host;
};

/**
 * The INNERMOST node whose own text carries the phrase.
 *
 * `findNode` returns the first hit in a depth-first walk, which is the OUTERMOST
 * one — for a note rendered inside a card, that is the card itself, whose text is
 * the whole board. That would let the assertion be satisfied by the phrase
 * appearing anywhere at all, which is the substring trap one level down. So the
 * match is narrowed to the node that has no matching descendant.
 */
function innermostWithText(tree: unknown, phrase: string): string {
  // Collected into an array rather than assigned to a `let`: TypeScript cannot
  // see an assignment made inside a callback, so it narrows a `let out: string |
  // null` to `null` and then reports `never` on the first method call. An array
  // has no such narrowing, and an empty result is still an explicit failure
  // below rather than a silent null.
  const found: string[] = [];
  const re = new RegExp(phrase);
  walk(tree, (el: any) => {
    if (!re.test(nodeText(el))) return undefined;
    const childAlsoMatches = childrenOf(el).some(
      (c: any) => c && typeof c === "object" && c.props && re.test(nodeText(c)),
    );
    if (!childAlsoMatches) found.push(nodeText(el));
    return undefined;
  });
  if (found.length === 0) throw new Error(`kanban: no node painted ${JSON.stringify(phrase)}`);
  return found[0].replace(/\s+/g, " ").trim();
}

describe("remediation kanban status coverage (R8 Win-B1)", () => {
  it("gives EVERY backend task status its own column", () => {
    // A non-vacuity floor first: an empty board must still paint every column,
    // or the per-status assertions below would be satisfied by a component that
    // renders nothing at all.
    const empty = paintedColumnCounts(render([]).tree());
    expect(Object.keys(empty).sort()).toEqual([...BACKEND_TASK_STATUSES].sort());
    for (const s of BACKEND_TASK_STATUSES) {
      expect(empty[s], `the ${s} column must exist and be empty on an empty board`).toBe(0);
    }
  });

  it.each(BACKEND_TASK_STATUSES)("files a %s task in its own column and nowhere else", (status) => {
    const host = render([task(status, status)]);
    const counts = paintedColumnCounts(host.tree());

    expect(counts[status], `the ${status} task must be counted in the ${status} column`).toBe(1);
    // The regression itself: no OTHER column moved. `rejected` and
    // `verify_failed` landing in pending_approval is precisely the bug, and
    // asserting the exact set of columns that changed is what catches it.
    const moved = Object.entries(counts).filter(([, n]) => n > 0).map(([k]) => k);
    expect(moved, `only the ${status} column may be non-empty, got ${JSON.stringify(moved)}`).toEqual([status]);
  });

  it.each(REGESSED)("never inflates Pending with %s work (the original defect)", (status) => {
    // The same claim as the row above, stated the way the bug was reported, so
    // the number an operator reads is the number under test: one rejected task
    // and one pending task must read as 1 and 1 — not 2 pending.
    const host = render([task("pending_approval", "p1"), task(status, "x1")]);
    const counts = paintedColumnCounts(host.tree());

    expect(counts.pending_approval, `a ${status} task must not be counted as pending work`).toBe(1);
    expect(counts[status]).toBe(1);
    expect(counts.pending_approval, "the Pending count must be the pending count").toBe(1);
  });

  it("surfaces an unknown status instead of filing it under pending_approval", () => {
    const host = render([task("pending_approval", "p1"), task("some_future_status", "u1")]);
    const tree = host.tree();
    const counts = paintedColumnCounts(tree);

    // The mis-filing, denied: the unknown task must not be pending work.
    expect(counts.pending_approval, "an unknown status must not be silently filed as pending").toBe(1);
    // ...and it must be VISIBLE, not merely not-pending. A column-per-status
    // scheme with no else branch would satisfy the assertion above while
    // dropping the task on the floor, which is its own invisible failure.
    expect(innermostWithText(tree, "unrecognized status")).toMatch(/^1 task with unrecognized status/);
  });

  it("counts several unknown statuses together", () => {
    const host = render([task("a_new_one", "u1"), task("another_new_one", "u2"), task("pending_approval", "p1")]);
    const tree = host.tree();
    expect(paintedColumnCounts(tree).pending_approval).toBe(1);
    expect(innermostWithText(tree, "unrecognized status")).toMatch(/^2 tasks with unrecognized status/);
  });
});
