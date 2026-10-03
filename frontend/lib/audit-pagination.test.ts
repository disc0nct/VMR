/**
 * The audit page/filter contract (P2 Task 9 / FE-014).
 *
 * Pure functions, no DOM and no component: the point of this file is that the
 * console's request and the operator's "where am I" numbers have exactly ONE
 * derivation, so a second copy cannot drift back into filtering a 500-row
 * window. Every assertion is on a returned value, never on source text.
 */
import { describe, expect, it } from "vitest";
import {
  AUDIT_MAX_LIMIT,
  auditFilterActive,
  auditPageRange,
  auditQueryString,
  auditTotalPages,
  buildAuditPageQuery,
  shouldShowAuditWindowNote,
} from "./audit-pagination";

describe("buildAuditPageQuery: the page is a server position, not a client slice", () => {
  it("addresses a page by offset and limit, and always sends a limit", () => {
    const first = buildAuditPageQuery({ page: 1, pageSize: 20 });
    expect(first).toMatchObject({ offset: 0, limit: 20 });
    const third = buildAuditPageQuery({ page: 3, pageSize: 20 });
    expect(third).toMatchObject({ offset: 40, limit: 20 });
    // No page number in the query string: the server only knows offset/limit,
    // and a page number that had to be divided back out is a second contract.
    expect(auditQueryString(third)).not.toContain("page=");
  });

  it("clamps a page size above the server cap instead of asking for 900 rows", () => {
    const wide = buildAuditPageQuery({ page: 1, pageSize: 900 });
    expect(wide.limit).toBe(AUDIT_MAX_LIMIT);
    expect(wide.limit).toBe(500);
    // A nonsense page size still produces a valid request rather than NaN.
    expect(buildAuditPageQuery({ page: 1, pageSize: 0 }).limit).toBe(20);
    expect(buildAuditPageQuery({ page: 1, pageSize: -5 }).limit).toBe(20);
  });

  it("never produces a negative offset for a page below one", () => {
    expect(buildAuditPageQuery({ page: 0, pageSize: 20 }).offset).toBe(0);
    expect(buildAuditPageQuery({ page: -3, pageSize: 20 }).offset).toBe(0);
  });

  it("sends the search, action and target filters to the server", () => {
    const query = buildAuditPageQuery({
      page: 2, pageSize: 50, q: "  device-501  ", action: " remediation.approved ", target: " device ",
    });
    expect(query).toMatchObject({ offset: 50, limit: 50, q: "device-501", action: "remediation.approved", target: "device" });
    const string = auditQueryString(query);
    expect(string).toContain("q=device-501");
    expect(string).toContain("action=remediation.approved");
    expect(string).toContain("target=device");
    expect(auditFilterActive(query)).toBe(true);
  });

  it("drops absent filters instead of sending empty ones", () => {
    const string = auditQueryString(buildAuditPageQuery({ page: 1, pageSize: 20 }));
    expect(string).toBe("offset=0&limit=20");
    expect(auditFilterActive(buildAuditPageQuery({ page: 1, pageSize: 20 }))).toBe(false);
  });

  it("converts the pickers' local days to absolute instants, unchanged by the move to the server", () => {
    // The client-side comparison this replaced was
    // `new Date(from + "T00:00:00")` / `new Date(to + "T23:59:59.999")`, so the
    // window an operator sees for "yesterday" must not move.
    const query = buildAuditPageQuery({ page: 1, pageSize: 20, from: "2026-09-01", to: "2026-09-02" });
    expect(query.from).toBe(new Date("2026-09-01T00:00:00").toISOString());
    expect(query.to).toBe(new Date("2026-09-02T23:59:59.999").toISOString());
    expect(query.from < query.to).toBe(true);
    // A half-typed / unparseable day is dropped rather than sent as garbage.
    const partial = buildAuditPageQuery({ page: 1, pageSize: 20, from: "2026-09", to: "" });
    expect(partial.from).toBe("");
    expect(partial.to).toBe("");
    expect(auditFilterActive(partial)).toBe(false);
  });

  it("carries the walk's pin, and drops it when the walk restarts", () => {
    const pinned = buildAuditPageQuery({ page: 4, pageSize: 10, asOf: "2026-09-26T20:03:31.129Z" });
    expect(pinned.asOf).toBe("2026-09-26T20:03:31.129Z");
    expect(auditQueryString(pinned)).toContain("asOf=2026-09-26T20%3A03%3A31.129Z");
    // Page 1 of a new walk, and a null pin, both mean "no pin".
    expect(buildAuditPageQuery({ page: 1, pageSize: 20 }).asOf).toBe("");
    expect(buildAuditPageQuery({ page: 1, pageSize: 20, asOf: null }).asOf).toBe("");
  });
});

describe("auditPageRange: the server's exact total, never the window's length", () => {
  it("reports the position inside the server's total, not the page's own length", () => {
    const page2 = auditPageRange(20, 20, 4210);
    expect(page2.first).toBe(21);
    expect(page2.last).toBe(40);
    expect(page2.total).toBe(4210);
    expect(page2.remaining).toBe(4170);
    expect(page2.label).toBe("Showing 21-40 of 4,210 events");
  });

  it("does not claim a range on a short final page", () => {
    // 4,210 events at 20/page = 211 pages, the last holding 10 rows. Reporting
    // "201-220 of 4,210" would show rows that do not exist.
    const last = auditPageRange(4200, 10, 4210);
    expect(last.first).toBe(4_201);
    expect(last.last).toBe(4_210);
    expect(last.remaining).toBe(0);
    expect(last.label).toBe("Showing 4,201-4,210 of 4,210 events");
  });

  it("reports no range at all on an empty page instead of inventing one", () => {
    const empty = auditPageRange(100, 0, 0);
    expect(empty.first).toBe(0);
    expect(empty.last).toBe(0);
    expect(empty.remaining).toBe(0);
    expect(empty.label).toBe("No events on this page of 0");
  });

  it("counts pages from the server total, so page 6 of 3 is impossible", () => {
    expect(auditTotalPages(4210, 20)).toBe(211);
    expect(auditTotalPages(20, 20)).toBe(1);
    expect(auditTotalPages(0, 20)).toBe(1);
    expect(auditTotalPages(-5, 20)).toBe(1);
  });
});

describe("shouldShowAuditWindowNote: keyed on the scope the server states", () => {
  it("shows the window note for a page verdict, filtered or not", () => {
    // The old proxy was "a filter is active", so an UNFILTERED page - the case
    // where a bare CHAIN VALID badge reads as a verdict on the whole ledger -
    // got no note at all.
    expect(shouldShowAuditWindowNote("window", "page", true)).toBe(true);
    expect(shouldShowAuditWindowNote("window", "page", false)).toBe(true);
  });

  it("stays silent when there is no page verdict to scope", () => {
    expect(shouldShowAuditWindowNote("window", "none", null)).toBe(false);
    expect(shouldShowAuditWindowNote("filtered", "page", true)).toBe(false);
    expect(shouldShowAuditWindowNote("full", "page", true)).toBe(false);
    expect(shouldShowAuditWindowNote(null, "page", true)).toBe(false);
  });
});
