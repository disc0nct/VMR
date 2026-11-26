/**
 * The console's half of the Finding.status vocabulary - and nothing else.
 *
 * WHY THIS FILE IS THE ONLY PLACE THAT KNOWS THE LIST
 * ----------------------------------------------------
 * `FINDING_STATUSES` and its siblings are declared ONCE, in
 * `backend/src/lib/statuses.ts`. Every status strip used to carry its own
 * hand-written list, and those lists had already drifted:
 *   - `app/devices/[id]/page.tsx` offered SIX of the ten statuses, so on the
 *     device page a finding that was `in_progress`, `remediation_approved`,
 *     `false_positive` or `risk_accepted` could not be isolated at all - the
 *     rows were visible under "All" and unreachable under any tab;
 *   - `app/findings/page.tsx` held the list THREE times over (a prose comment
 *     on the `Filters` type, a `STATUS_TABS` array, and nine hand-written
 *     `<Tabs.Tab>` elements that the array never rendered) and restated
 *     `FINDING_OPERATOR_CLOSED` a fourth time in its own request builder;
 *   - `lib/findings-triage.ts` held a fifth copy of the operator-closed set.
 *
 * This repo has been bitten four separate times by a restated expression that
 * then drifted (the evidence-verdict drift, the attestation vocabulary, a
 * duplicated `resolveTrivyDir`, a duplicated `stop-windows` inside a `.bat`),
 * so the strips are derived here, once, and every page imports the derivation.
 *
 * WHY THE IMPORT REACHES INTO `backend/src/`
 * ------------------------------------------
 * The vocabulary is NOT shared with the console today, and the honest shape of
 * that is worth stating plainly:
 *   - `shared/` holds a `Finding["status"]` TYPE union in `shared/types.ts`
 *     and no runtime list. Nothing in the repository imports that type, and a
 *     type cannot drive a `.map()`.
 *   - the backend cannot import `shared/` either: `backend/tsconfig.json`
 *     pins `rootDir: "src"`, so a sibling-workspace import falls outside
 *     `outDir` (this is why `backend/src/lib/remediation-contract.ts` MIRRORS
 *     `shared/remediation-contract.ts` instead of importing it).
 *   - so the only runtime definition of the Finding.status vocabulary in the
 *     repository is `backend/src/lib/statuses.ts` - a dependency-free module
 *     of `export const` arrays with no server imports, which is why it is
 *     safe to derive from and safe to bundle.
 *
 * This file is therefore the ONE place in the console that imports it. Do not
 * add a second: a page that reaches into `backend/src/lib/` on its own is a
 * page that can also reach `db.ts` or `pki.ts`, and the Prisma client and the
 * trust store are not browser code. If the vocabulary is ever promoted into
 * `shared/`, this import is the single line that changes.
 *
 * WHAT CANNOT BE ENFORRED HERE, AND WHAT IS ENFORCED INSTEAD
 * ----------------------------------------------------------
 * `FINDING_STATUSES` is typed `readonly string[]` rather than a tuple of
 * literals, so the console cannot derive a compile-time union from it: a new
 * server status will NOT fail `tsc` here. The drift alarm is behavioural
 * instead - `app/status-tabs.test.tsx` set-compares the tabs each strip
 * RENDERS (read off the real element tree) against `FINDING_STATUSES`, so
 * adding a status the console does not render - or rendering one the server
 * does not have - turns the suite red in both directions.
 */
import {
  FINDING_OPERATOR_CLOSED,
  FINDING_SETTLED,
  FINDING_STATUSES,
  FINDING_VERIFIED,
  MITIGATION_CONTROL_TYPES,
} from "../../backend/src/lib/statuses";

export { FINDING_OPERATOR_CLOSED, FINDING_SETTLED, FINDING_STATUSES, FINDING_VERIFIED, MITIGATION_CONTROL_TYPES };

/** The non-vocabulary "no filter" tab every strip leads with. */
export const FINDING_STATUS_ALL = "All";

/**
 * The canonical spelling of the remediation-verified class.
 *
 * `FINDING_VERIFIED` is the whole equivalence class the server answers with ONE
 * row set: `modules/vuln/routes.ts` expands `status=verified` AND
 * `status=verified_fixed` into the same IN-clause over both, so the two
 * vocabulary entries are one filter, not two. The class is ordered with the
 * canonical spelling first (`FINDING_SETTLED` spreads it the same way, and
 * AGENTS.md states that `verified` is the LEGACY ALIAS of `verified_fixed`),
 * which is what makes the first member the right one to name.
 */
const CANONICAL_VERIFIED_STATUS = FINDING_VERIFIED[0];

/**
 * The status ids a status strip offers, in the server's own UI order
 * (`FINDING_STATUSES` is documented as "ordered for UI rendering"), with the
 * remediation-verified class collapsed to its canonical spelling so a strip
 * never shows two tabs that render identical tables.
 *
 * No status literal appears in this file. Add a status to the server and it
 * appears here, in this order, with no edit here at all.
 */
export const FINDING_STATUS_TABS: readonly string[] = FINDING_STATUSES.filter(
  (s) => !FINDING_VERIFIED.includes(s) || s === CANONICAL_VERIFIED_STATUS,
);

/**
 * Every id `?status=` accepts, INCLUDING the legacy alias.
 *
 * `?status=verified` is what this console has always written to the URL and
 * what its own deep links still carry, so narrowing this to the canonical
 * spelling would silently turn a bookmarked link into "All" - a filter that
 * looks like it was never applied. The class is accepted, then canonicalised
 * by `canonicalFindingStatusFilter`, so both spellings reach the server as the
 * one filter it actually implements.
 */
export const FINDING_STATUS_QUERY_IDS: readonly string[] = [
  FINDING_STATUS_ALL,
  ...FINDING_STATUS_TABS,
  ...FINDING_VERIFIED,
];

/** True for any id `?status=` accepts: the tabs plus the verified alias class. */
export function isFindingStatusQueryId(raw: string | null | undefined): boolean {
  return FINDING_STATUS_QUERY_IDS.includes(String(raw ?? ""));
}

/**
 * The STRIP SELECTION a `?status=` value implies.
 *
 * Absent, junk, or a member of the verified alias class all resolve to a
 * selection that exists as a tab: the class canonicalises to the one tab that
 * covers it, and everything else falls back to `FINDING_STATUS_ALL`. That is
 * the whitelist the URL parser needs AND the canonicaliser, in one place - a
 * page that parsed the raw value would leave `selectedKey` pointing at a tab
 * that is not rendered, so the strip would show NOTHING selected while the
 * table was filtered.
 */
export function findingStatusSelectionFrom(raw: string | null | undefined): string {
  const v = String(raw ?? "");
  if (v === "") return FINDING_STATUS_ALL;
  if (FINDING_VERIFIED.includes(v)) return CANONICAL_VERIFIED_STATUS;
  return FINDING_STATUS_TABS.includes(v) ? v : FINDING_STATUS_ALL;
}

/**
 * The `status` value to put on the wire for a selection, or null when the
 * request must carry no status filter at all ("All", or a selection outside
 * the vocabulary - a junk value can never become a request the server would
 * answer with a plausible-looking empty set).
 */
export function findingStatusRequestParam(selection: string | null | undefined): string | null {
  const v = String(selection ?? "");
  if (v === "" || v === FINDING_STATUS_ALL) return null;
  return FINDING_STATUS_TABS.includes(v) ? v : null;
}

/**
 * True for the statuses the server HIDES unless asked for.
 *
 * `GET /findings` excludes the operator-closed statuses by default and implies
 * `includeDismissed` when the selected status is one of them. A page that
 * spells the three out in its own request builder is a fourth copy of
 * `FINDING_OPERATOR_CLOSED` waiting to drift, so it asks here instead.
 */
export function isOperatorClosedFindingStatus(status: string | null | undefined): boolean {
  return FINDING_OPERATOR_CLOSED.includes(String(status ?? ""));
}

/**
 * True when a finding is DONE - fixed and proven, or closed by an operator.
 *
 * This is `FINDING_SETTLED` and nothing else, and it is the predicate behind
 * every "is this finding still worth working" question the console asks: the
 * collapsed group's open count, and whether a finding may be offered as a
 * remediation target. Both used to answer it with a hand-typed array, and both
 * had already drifted from the server:
 *   - the group's `openCount` listed `verified`, `verified_fixed`, `dismissed`,
 *     `false_positive`, `risk_accepted` - which IS `FINDING_SETTLED`, spelled
 *     out. A sixth copy, on the same page, of a set the server derives once.
 *   - the device page's remediation dropdown excluded only `dismissed`,
 *     `verified` and `verified_fixed`, so it offered a `false_positive` or a
 *     `risk_accepted` finding as something to patch on the host - a status the
 *     server will never let a task move, so the operator gets a task that
 *     cannot succeed. Two of the three operator-closed statuses were missing
 *     from a restatement of `FINDING_OPERATOR_CLOSED`.
 *
 * `FINDING_SETTLED` deliberately excludes `rolled_back`: a rolled-back finding
 * is set back to `open` by the server, so it must keep counting as open.
 */
export function isSettledFindingStatus(status: string | null | undefined): boolean {
  return FINDING_SETTLED.includes(String(status ?? ""));
}
