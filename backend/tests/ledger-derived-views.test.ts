/**
 * The ledger's Remediation Queues table and its open-P1 id list are DERIVED
 * VIEWS that no gate reads.
 *
 * `scripts/documentation-contract.test.mjs` checks the prose total, the Severity
 * Summary by header index, and the reservation table's "First available ID". It
 * does NOT read these two, so between them a reader is shown a table of ids and
 * a list of open P1s that a merge can invalidate without anything going red.
 * That is the absence defect class: a number derived from something that did
 * not get checked. It has now been wrong after two merges and was re-derived by
 * hand both times.
 *
 * MEASURED BEFORE THIS FILE EXISTED, and recorded because "it was already right"
 * is not a reason a check is unnecessary - it is only a reason nobody noticed
 * yet. Re-deriving both views from the 193 canonical rows: the queue table's
 * Confirmed/Open/Fixed match on all four severities, its `Finding IDs` cell
 * matches the open rows of that severity exactly in both directions, and the
 * Follow-up Plan's open-P1 list is the same 20 ids. Both views are CORRECT today.
 * The defect is the missing gate, and a check that only ever has something to say
 * once the ledger moves is the wrong time to write it.
 *
 * WHY THIS FILE LIVES IN backend/tests/** AND NOT IN scripts/:
 * `scripts/**` belongs to another lane. Putting the derivation here is a
 * placement compromise, not a design choice, and it is stated here because a
 * reader who assumes "all documentation checks are in the documentation
 * contract" would not find this one. The row-parsing rules below are deliberately
 * IDENTICAL to that file's - same bounded five-field regex, same
 * `(?<!not )fixed` lookbehind - because two parsers of the same document with
 * different rules is the exact restatement-then-drift shape this repository has
 * been bitten by five times. If one of these rules has to change, BOTH files
 * have to change, and this comment is the reminder.
 *
 * WHAT IS CHECKED, and what is NOT:
 *   - every `Confirmed` / `Open` / `Fixed` number in the Remediation Queues
 *     table, read BY THE HEADER'S OWN COLUMN INDEX (never by position, which is
 *     how a transposed Open/Fixed header once passed a numbers-only check);
 *   - the `Finding IDs` cell of each queue, in BOTH directions - the ids it names
 *     are exactly the open rows of that severity, with none missing and none
 *     extra. This is the half that has never been checked at all: the numbers
 *     were derived by a lane, the ids were typed by a lane, and nothing ever
 *     compared them;
 *   - the open-P1 id list in the Follow-up Plan, both directions, against the
 *     same derived set.
 *
 * It does not check the Follow-up Plan's items 3-6, which are SEQUENCING lists
 * rather than open-queues: item 3 legitimately names fixed P1 rows because it
 * orders work, not because it is outstanding. Reading it as an open-queue would
 * be a different lie.
 *
 * A check that cannot fail is worse than none, so `queueMismatches` is a
 * FUNCTION returning a diff, and the last two cases drive it over perturbed
 * ledgers and assert the diff is NOT empty. If the comparison were replaced by
 * something that always agreed, those two go red.
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";

/** From THIS file, never from process.cwd() - the root config and the per-workspace
 *  config both collect this file, and a cwd-derived path has two answers. */
const LEDGER = path.resolve(
  import.meta.dirname,
  "..",
  "..",
  "docs",
  "audits",
  "2026-09-24-production-readiness-findings.md",
);

/**
 * A row counts as FIXED only when it claims to be. The lookbehind is load-bearing:
 * BE-036's status cell reads "**ratcheted, not fixed**", and a bare /fixed/
 * matches the substring inside "not fixed" - which would count the row the
 * ledger itself says is open as closed, and derive every open-queue number in
 * this file from it. It must also accept the BARE `fixed` spelling, so anchoring
 * on `**fixed**` is not the fix: that silently drops real rows instead.
 *
 * THE PREDICATE IS NOW IDENTICAL TO THE ONE IN
 * `scripts/documentation-contract.test.mjs`, and it did not used to be. This file
 * deliberately diverged: its own header calls out "two parsers of the same
 * document with different rules" as the hazard, and then this WAS a third rule.
 * Measured divergence, both directions real:
 *
 *   - it lacked `(?<!partially )`, so a row saying "partially fixed" counted as
 *     closed here while the contract counted it open;
 *   - it lacked the `i` flag, so WK-038's "measured and NOT fixed by that lane"
 *     counted as closed here too. The contract's identical-shaped predicate was
 *     corrected for exactly that on 2026-09-29, and this one was not - which is
 *     how a single ledger edit turned two green gates into one green and one
 *     red over the same row.
 *
 * A THIRD independent reading of the same column is a second answer to one
 * question, and the campaign has been bitten by a restated expression four
 * times. The rule that is worth keeping is the LOOKBEHIND, not the divergence:
 * one predicate, stated once per gate, and a test that fails when two copies
 * stop agreeing.
 */
const CLAIMS_FIXED = /(?<!not )(?<!partly \*?\*?)(?<!partially )fixed/i;

type Row = { id: string; sev: string; status: string };

/** Bounded on purpose: nine ledger cells contain a literal `|`, and only the
 *  first five pipe-delimited fields are taken, with Status the fourth - which no
 *  number of trailing pipes can shift. An unbounded split would make this check
 *  the next instance of the defect it exists to catch. */
export function parseRows(text: string): Row[] {
  const rows: Row[] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\|\s*`((?:FE|BE|WK|AG|OP)-\d{3})`\s*\|\s*(P[0-3])\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|/.exec(line);
    if (m) rows.push({ id: m[1], sev: m[2], status: m[4] });
  }
  return rows;
}

/** Open ids of one severity, sorted - the order the queue table writes them. */
export function openIdsOf(rows: Row[], sev: string): string[] {
  return rows.filter((r) => r.sev === sev && !CLAIMS_FIXED.test(r.status)).map((r) => r.id).sort();
}

/** Every `XX-NNN` token in a cell, sorted. */
function idsIn(cell: string): string[] {
  return (cell.match(/(?:FE|BE|WK|AG|OP)-\d{3}/g) || []).sort();
}

/** The `| <sev> | ... |` row inside the Remediation Queues table, or null. */
function findQueueRow(text: string, sev: string): string[] | null {
  const at = text.indexOf("## Remediation Queues");
  if (at < 0) return null;
  for (const line of text.slice(at).split(/\r?\n/)) {
    if (new RegExp(`^\\|\\s*${sev}\\s*\\|`).test(line)) return line.split("|").map((c) => c.trim());
  }
  return null;
}

/** The open-P1 list the Follow-up Plan states, or null. */
export function followUpOpenP1(text: string): string[] | null {
  const line = text
    .split(/\r?\n/)
    .find((l) => /^2\. \*\*P1 security and tenant foundations:\*\*/.test(l));
  return line ? idsIn(line) : null;
}

/**
 * Replace a queue row's `Finding IDs` cell, structurally.
 *
 * Deliberately NOT a regex over the markdown. The real cell holds TWENTY
 * separately-backticked ids, so a `[^`]*` pattern cannot span it - the first
 * draft's regex silently matched nothing and produced a "perturbed" ledger
 * byte-identical to the original, which is the same absence one level down: the
 * fixture reported having changed something it had not changed. The column index
 * comes from the header, so this cannot disagree with the reader either.
 */
function rewriteQueueIdCell(text: string, sev: string, newCell: string): string {
  const header = text.split(/\r?\n/).find((l) => /^\|\s*Queue\s*\|/.test(l));
  if (!header) throw new Error("queue header not found");
  const idxIds = header.split("|").map((c) => c.trim().toLowerCase()).indexOf("finding ids");
  if (idxIds < 0) throw new Error("queue header has no 'Finding IDs' column");
  const at = text.indexOf("## Remediation Queues");
  const lines = text.slice(at).split(/\r?\n/);
  const i = lines.findIndex((l) => new RegExp(`^\\|\\s*${sev}\\s*\\|`).test(l));
  if (i < 0) throw new Error(`no ${sev} row in the Remediation Queues table`);
  const cells = lines[i].split("|");
  cells[idxIds] = ` ${newCell} `;
  lines[i] = cells.join("|");
  return text.slice(0, at) + lines.join("\n");
}

/**
 * Everything wrong with one queue row, as a diff. A FUNCTION, not an assertion,
 * so the two cases at the bottom can drive it over a ledger that is wrong on
 * purpose and observe a non-empty answer. Returns null when the row is absent,
 * which the callers treat as a failure - a missing table is not agreement.
 */
export function queueMismatches(text: string, rows: Row[], sev: string) {
  const q = findQueueRow(text, sev);
  if (!q) return { sev, missing: true as const };
  const header = text.split(/\r?\n/).find((l) => /^\|\s*Queue\s*\|/.test(l));
  if (!header) return { sev, missing: true as const };
  const head = header.split("|").map((c) => c.trim().toLowerCase());
  const at = (name: string) => head.indexOf(name);

  const idxIds = at("finding ids");
  const idxConfirmed = at("confirmed");
  const idxOpen = at("open");
  const idxFixed = at("fixed");
  if (idxConfirmed < 0 || idxOpen < 0 || idxFixed < 0 || idxIds < 0) {
    return { sev, missing: true as const, headerCells: head.filter(Boolean) };
  }

  const total = rows.filter((r) => r.sev === sev).length;
  const open = openIdsOf(rows, sev).length;
  const claimed = (i: number) => (/^\d+$/.test(q[i] ?? "") ? Number(q[i]) : null);
  const named = q[idxIds] ? idsIn(q[idxIds]) : [];
  const derived = openIdsOf(rows, sev);

  return {
    sev,
    missing: false as const,
    // Transposed header, asserted rather than assumed: the numbers under a label
    // are what a reader believes, and a numbers-only check is blind to this.
    headerTransposed: !(idxConfirmed < idxOpen && idxOpen < idxFixed),
    confirmed: { claimed: claimed(idxConfirmed), want: total },
    open: { claimed: claimed(idxOpen), want: open },
    fixed: { claimed: claimed(idxFixed), want: total - open },
    // BOTH directions. An id cell that omits an open row and one that names a
    // closed row are DIFFERENT mistakes, and a one-sided compare accepts the
    // second as the first.
    openButNotNamed: derived.filter((x) => !named.includes(x)),
    namedButNotOpen: named.filter((x) => !derived.includes(x)),
  };
}

/** True when nothing is wrong. */
function agrees(m: ReturnType<typeof queueMismatches>): boolean {
  if (m.missing) return false;
  return (
    !m.headerTransposed &&
    m.confirmed.claimed === m.confirmed.want &&
    m.open.claimed === m.open.want &&
    m.fixed.claimed === m.fixed.want &&
    m.openButNotNamed.length === 0 &&
    m.namedButNotOpen.length === 0
  );
}

const text = fs.readFileSync(LEDGER, "utf8");
const rows = parseRows(text);

describe("the ledger's derived queue views are derived from its rows", () => {
  /**
   * A severity that actually HAS open rows, rather than a hardcoded `P1`.
   *
   * This file used to say `P1` throughout, which was fine while `AG-035` and
   * `BE-036` were open and then broke the moment they were closed on operator
   * decisions: the positive control failed on `expect(openIdsOf(rows, "P1").length)
   * .toBeGreaterThan(0)`, and the "drops an open id" case refused with "no open P1 to
   * perturb - the fixture below would be vacuous".
   *
   * **BOTH FAILURES WERE THE GUARD WORKING, NOT A REGRESSION.** A test that cannot
   * run its fixture should refuse loudly rather than pass vacuously, and that is
   * exactly what the second one did - it would have been easy to relax the assertion to
   * `toBeGreaterThanOrEqual(0)` and turn a correct refusal into a green run that proves
   * nothing about the queue. The empty P1 list is a GOOD state, not something to work
   * around.
   *
   * So the fix is to stop hardcoding a severity. The property under test is "a queue
   * row's id cell is exactly the open ids of that severity", which holds for any
   * severity that has open rows - so pick the first one that does. If NO severity had
   * open rows the queue properties would be untestable, and saying so is better than
   * manufacturing a fixture.
   */
  const SEV = ["P1", "P2", "P0", "P3"].find((s) => openIdsOf(rows, s).length > 0) ?? "P1";

  it("found the rows and the table (positive control for every assertion below)", () => {
    expect(rows.length).toBeGreaterThanOrEqual(100);
    expect(text).toContain("## Remediation Queues");
    // A derivation that produced no open rows would make every equality below
    // "[] === []" - the exact vacuity this file exists to prevent. So the control is
    // over SEV, the severity actually carrying open rows, rather than over a literal
    // that can legitimately reach zero.
    expect(
      openIdsOf(rows, SEV).length,
      `no severity has any open row, so every queue assertion below would be vacuous (SEV=${SEV})`,
    ).toBeGreaterThan(0);
    expect(findQueueRow(text, SEV)).not.toBeNull();
    expect(followUpOpenP1(text)).not.toBeNull();
  });

  it("agrees with the OTHER gate on what 'fixed' means, and can say no", () => {
    // THE THIRD-COPY DEFECT, pinned. Two gates derive the same column from the
    // same document; when their predicates drift they disagree about the SAME
    // row in the SAME run, and each is individually green. That is worse than
    // either being wrong alone, because the disagreement is invisible until
    // one of them is fixed.
    //
    // POSITIVE CONTROL FIRST: the two sources must both be readable and must
    // both contain a predicate, or "they agree" is true because both were
    // empty - which is the failure this whole file exists to prevent.
    const contractPath = path.join(
      import.meta.dirname,
      "..",
      "..",
      "scripts",
      "documentation-contract.test.mjs",
    );
    expect(fs.existsSync(contractPath), "the contract gate was not found, so this proves nothing").toBe(true);
    const contract = fs.readFileSync(contractPath, "utf8");
    const mine = CLAIMS_FIXED.source;
    expect(
      contract,
      "the contract no longer declares a fixed-predicate, so the two gates can no longer be compared",
    ).toContain(mine);

    // And the comparison must be able to FAIL. A fixture whose status cell
    // contains the capitalised "NOT fixed" is read OPEN by both predicates and
    // FIXED by neither - the exact WK-038 shape, isolated from the real ledger
    // so this cannot rot with it.
    const rowOpen = { id: 'WK-999', sev: 'P2', status: '**open** ... measured and NOT fixed by that lane' };
    expect(CLAIMS_FIXED.test(rowOpen.status), "the shape this pins must read as OPEN").toBe(false);
    // The case the lookbehind was written for, kept so the fix cannot be
    // "delete the lookbehind".
    expect(
      CLAIMS_FIXED.test({ id: 'X', sev: 'P2', status: '**ratcheted, not fixed**' }.status),
      '"not fixed" must read as OPEN',
    ).toBe(false);
    // BOTH SPELLINGS of a partial, because the gate once had the lookbehind as
    // the literal "partially " and so read "partly fixed" as CLOSED - one word
    // deciding a row's status, in the gate that exists to be right about it.
    for (const partial of ['**partly fixed** (x)', 'partially fixed (x)', 'partly fixed']) {
      expect(CLAIMS_FIXED.test({ id: 'X', sev: 'P2', status: partial }.status), `"${partial}" must read as OPEN`).toBe(
        false,
      );
    }
    // And the lookbehind must not be so eager that a word merely CONTAINING
    // "partly" is read as a partial - "repartly" is not one, and the
    // negative lookbehind is deliberately unanchored, so this case documents
    // that the safe direction was chosen: a row wrongly read as open is
    // re-derived by a human, and one wrongly read as closed is not.
    expect(
      CLAIMS_FIXED.test({ id: 'X', sev: 'P2', status: 'fixed' }.status),
      'a bare "fixed" must still read as FIXED',
    ).toBe(true);
  });

  for (const sev of ["P0", "P1", "P2", "P3"]) {
    it(`${sev}: the queue's numbers and its id list both come from the rows`, () => {
      const m = queueMismatches(text, rows, sev);
      // The whole diff is printed, so a CI failure names the column and the
      // values rather than "expected true to be true".
      expect({ [sev]: m, agrees: agrees(m) }).toEqual({ [sev]: m, agrees: true });
    });
  }

  it("the Follow-up Plan's open-P1 list is the same derived set", () => {
    const named = followUpOpenP1(text)!;
    const derived = openIdsOf(rows, "P1");
    expect({ namedButNotOpen: named.filter((x) => !derived.includes(x)) }).toEqual({ namedButNotOpen: [] });
    expect({ openButNotNamed: derived.filter((x) => !named.includes(x)) }).toEqual({ openButNotNamed: [] });
  });

  it("a queue row that DROPS an open id is reported, and this comparison can say no", () => {
    // Revert-proof of the `openButNotNamed` half, driven through the real
    // functions over a synthetic ledger rather than by editing the real one.
    // SEV, not a literal: see the note where it is declared. This case REFUSED when
    // P1 reached zero open rows rather than passing vacuously, which is the behaviour
    // this whole file exists to insist on.
    const first = openIdsOf(rows, SEV)[0];
    expect(first, `no open ${SEV} to perturb - the fixture below would be vacuous`).toBeTruthy();
    const shortList = openIdsOf(rows, SEV).filter((x) => x !== first);
    const synthetic = rewriteQueueIdCell(text, SEV, shortList.map((x) => "`" + x + "`").join(", "));
    expect(synthetic, `the ${SEV} queue row was not found, so nothing was perturbed`).not.toBe(text);
    const m = queueMismatches(synthetic, rows, SEV);
    expect(m.missing).toBe(false);
    expect(agrees(m)).toBe(false);
    expect(m.missing === false && m.openButNotNamed).toEqual([first]);
  });

  it("a queue row that NAMES a closed id is reported - the direction a one-sided compare misses", () => {
    const synthetic = rewriteQueueIdCell(
      text,
      SEV,
      `${openIdsOf(rows, SEV).map((x) => "`" + x + "`").join(", ")}, \`FE-999\``,
    );
    expect(synthetic, `the ${SEV} queue row was not found, so nothing was perturbed`).not.toBe(text);
    const m = queueMismatches(synthetic, rows, SEV);
    expect(m.missing).toBe(false);
    expect(agrees(m)).toBe(false);
    expect(m.missing === false && m.namedButNotOpen).toEqual(["FE-999"]);
    // The control that makes the case above evidence: with nothing perturbed the
    // same function agrees. If it always disagreed, the assertion would pass for
    // the wrong reason.
    expect(agrees(queueMismatches(text, rows, SEV))).toBe(true);
  });
});
