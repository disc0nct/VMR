/**
 * ONE pagination contract for the audit trail, shared by the console and its
 * tests.
 *
 * WHAT WAS WRONG BEFORE (P2 Task 9 / FE-014). The page fetched
 * `/audit?limit=500` once, kept the newest 500 events, and searched, date
 * filtered and paged THAT ARRAY on the client. Three separate lies came out of
 * it, all on the tamper-evident record:
 *
 *   1. A search for an actor, host or CVE whose events were older than the
 *      newest 500 answered "No events match the current search" - a false
 *      negative about whether something happened.
 *   2. The pager's "of N" was `sorted.length`, the length of the WINDOW, so a
 *      4,210-event ledger rendered "Showing 1-20 of 20".
 *   3. Every keystroke re-filtered locally, so there was no server-side search
 *      at all to be scoped.
 *
 * So the server owns the filter and the page position, and everything here is
 * the ONE derivation of "what does the console ask for" and "what does the
 * operator see about the answer". The server side of the contract is
 * `backend/src/modules/audit/routes.ts` (`?q`, `?target`, `?from`, `?to`,
 * `?limit`, `?offset`, `?asOf`).
 *
 * THE PIN (`asOf`) IS NOT OPTIONAL. `?offset` is a POSITION, not a key, and the
 * audit list is served newest-first over an append-only table, so every append
 * pushes every existing position down by one: read page 1, let one event be
 * appended, read page 2 with a bare `?offset`, and page 1's last row appears
 * again at the top of page 2. The response carries `asOf` - the instant of the
 * newest row in scope - and every page of the same walk echoes it back, so the
 * position keeps addressing the same event while the operator reads. Change a
 * FILTER and the walk restarts (a new pin); change the PAGE and it must not.
 */

/** Page sizes the console offers. The server caps a page at AUDIT_MAX_LIMIT. */
export const AUDIT_PAGE_SIZES = [10, 20, 50, 100] as const;

/**
 * The server's page cap, mirrored so the console can never ask for more than
 * the server will return, and so a "the server truncated this" claim in the UI
 * has one number behind it.
 */
export const AUDIT_MAX_LIMIT = 500;

export type AuditPageQuery = {
  /** Row position of the page's first event. 0-based, server-addressed. */
  offset: number;
  /** Rows requested. Clamped to [1, AUDIT_MAX_LIMIT]. */
  limit: number;
  /** Free text over action / target type / target id / actor. "" = no search. */
  q: string;
  /** Exact action filter (the console's tab strip). "" = all actions. */
  action: string;
  /** Exact target-type filter. "" = all target types. */
  target: string;
  /** ISO instant, inclusive. "" = no lower bound. */
  from: string;
  /** ISO instant, inclusive. "" = no upper bound. */
  to: string;
  /** The walk's pin (ISO instant), or "" to start a new walk. */
  asOf: string;
};

export type AuditPageQueryInput = {
  /** 1-based page number as the operator sees it. */
  page: number;
  pageSize: number;
  /** Draft or committed search text; trimmed here. */
  q?: string;
  action?: string;
  target?: string;
  /** `YYYY-MM-DD` in the OPERATOR's timezone, as the date pickers hold it. */
  from?: string;
  /** `YYYY-MM-DD` in the operator's timezone. */
  to?: string;
  /** The pin the current walk is using, or null to start a new one. */
  asOf?: string | null;
};

const DAY = /^(\d{4}-\d{2}-\d{2})$/;

/** `2026-09-26` -> the ISO instant of local midnight. "" -> "". */
function dayStartIso(day: string): string {
  if (!DAY.test(day)) return "";
  const at = new Date(`${day}T00:00:00`);
  if (Number.isNaN(at.getTime())) return "";
  return at.toISOString();
}

/** `2026-09-26` -> the ISO instant of local end-of-day. "" -> "". */
function dayEndIso(day: string): string {
  if (!DAY.test(day)) return "";
  const at = new Date(`${day}T23:59:59.999`);
  if (Number.isNaN(at.getTime())) return "";
  return at.toISOString();
}

/** A positive integer, or null. Never silently 0 for garbage. */
function positiveInt(value: unknown): number | null {
  const n = Math.trunc(Number(value));
  return Number.isFinite(n) && n > 0 ? n : null;
}

/**
 * The request parameters for one audit page. Every filter is server-side.
 *
 * The date bounds are converted from the pickers' LOCAL `YYYY-MM-DD` to
 * absolute instants here, which is what the client-side comparison this
 * replaced did (`new Date(from + "T00:00:00")`): the window an operator sees
 * for "yesterday" is unchanged by the filter moving to the server. The server
 * additionally accepts a bare day, for API callers, and treats it as UTC.
 */
export function buildAuditPageQuery(input: AuditPageQueryInput): AuditPageQuery {
  const page = positiveInt(input.page) ?? 1;
  const pageSize = Math.min(Math.max(positiveInt(input.pageSize) ?? 20, 1), AUDIT_MAX_LIMIT);
  return {
    offset: (page - 1) * pageSize,
    limit: pageSize,
    q: String(input.q ?? "").trim(),
    action: String(input.action ?? "").trim(),
    target: String(input.target ?? "").trim(),
    from: dayStartIso(String(input.from ?? "").trim()),
    to: dayEndIso(String(input.to ?? "").trim()),
    asOf: String(input.asOf ?? "").trim(),
  };
}

/** `buildAuditPageQuery` as a query string, with absent filters dropped. */
export function auditQueryString(query: AuditPageQuery): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === "" || value === undefined || value === null) continue;
    params.set(key, String(value));
  }
  return params.toString();
}

/** True when any filter narrows the ledger, so the answer is not "everything". */
export function auditFilterActive(query: Pick<AuditPageQuery, "q" | "action" | "target" | "from" | "to">): boolean {
  return Boolean(query.q || query.action || query.target || query.from || query.to);
}

/** How many pages the server's exact total implies at this page size. */
export function auditTotalPages(total: number, pageSize: number): number {
  const size = positiveInt(pageSize) ?? 20;
  const rows = Number.isFinite(total) && total > 0 ? Math.trunc(total) : 0;
  return Math.max(1, Math.ceil(rows / size));
}

export type AuditPageRange = {
  /** 1-based position of the first event on the page (0 when there is none). */
  first: number;
  /** 1-based position of the last event on the page (0 when there is none). */
  last: number;
  /** The server's exact count for the current filter and pin. */
  total: number;
  /** "Showing 21-40 of 4,210 events" - the number an operator reads first. */
  label: string;
  /** Events that exist on later pages of this walk. */
  remaining: number;
};

/**
 * The "where am I" numbers, derived from the SERVER's total.
 *
 * `returned` is what the server actually sent, which is not always `pageSize`:
 * a filtered page can be short, and a page past the end of a walk is empty.
 * Deriving the range from `returned` (not from `page * pageSize`) is what stops
 * the console claiming "Showing 21-40 of 20" on the last short page.
 */
export function auditPageRange(offset: number, returned: number, total: number): AuditPageRange {
  const rows = Number.isFinite(total) && total > 0 ? Math.trunc(total) : 0;
  const shown = Number.isFinite(returned) && returned > 0 ? Math.trunc(returned) : 0;
  const start = Math.max(0, Math.trunc(Number.isFinite(offset) ? offset : 0));
  const first = shown > 0 ? start + 1 : 0;
  const last = shown > 0 ? start + shown : 0;
  const remaining = Math.max(0, rows - last);
  const label = shown > 0
    ? `Showing ${first.toLocaleString("en-US")}-${last.toLocaleString("en-US")} of ${rows.toLocaleString("en-US")} events`
    : `No events on this page of ${rows.toLocaleString("en-US")}`;
  return { first, last, total: rows, label, remaining };
}

/**
 * The page/verdict facts the endpoint reports, and the ONLY reading of them.
 *
 * `chainValidOf: "page"` means the boolean covers the returned page and
 * nothing else. The old proxy for that - "is a filter active" - went quiet on
 * an UNFILTERED page, which is exactly the case where an operator reads a bare
 * CHAIN VALID badge as a statement about the entire ledger. The server states
 * its scope, and the console repeats it.
 */
export type AuditVerdictScope = "page" | "none";

export function shouldShowAuditWindowNote(
  chainScope: unknown,
  verdictScope: unknown,
  chainValid: boolean | null,
): boolean {
  return chainScope === "window" && verdictScope === "page" && chainValid !== null;
}
