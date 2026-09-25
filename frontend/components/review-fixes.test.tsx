import { describe, it, expect, vi, afterEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { renderToString } from "react-dom/server";
import React from "react";

// Frontend regression net: BEHAVIOURAL tests only.
//
// This file previously held roughly sixty percent source-substring assertions
// (`expect(fs.readFileSync(page)).toContain("…")`). Every one of them could be
// satisfied by a string in a comment, a renamed local, or a helper the code no
// longer calls — the P0 wave shipped a console that told operators a
// device-signed result was "Unverified" and a signed DRY RUN was "Dispatch
// started" while this file was green. A test that cannot fail for the right
// reason is worse than no test: it is a claim of coverage.
//
// Policy applied in this revision:
//   • anything convertible to a call + an observed value became behavioural
//     (below, plus components/remediation-action.test.ts and the new
//     lib/remediation-contract.contract.test.ts);
//   • anything that needed a real event loop or a mounted component to observe
//     was DELETED, not kept in weakened form. The deleted items are listed in
//     docs/audits notes via this comment so they are not silently lost:
//       - FindingStream bypassing slaDueLabel (needs mounted dashboard + auth)
//       - findings single-flight remBusyId guard, openEvidence race guard
//       - AbortController adoption in widgets.tsx / dashboard loadAll
//       - policies create() try/catch/finally, login dead branch
//       - window keydown Esc closers, enroll-wizard ?token= URL form
//     Each was an assertion about SOURCE SHAPE, not behaviour: all of them
//     still pass today, and all of them would also pass if the guard were
//     deleted and the string left behind in a comment.
//   • ONE static invariant is kept, because there is no behavioural form of
//     it: no page may call bare `fetch(` for API data. It is a repo-wide scan
//     with an explicit exempt list, not a "this file contains this string"
//     assertion.

const here = path.dirname(fileURLToPath(import.meta.url));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  delete (globalThis as any).window;
});

describe("fetchApi cookie + 401 contract", () => {
  it("sends credentials:include so the HttpOnly vmr_token cookie travels", async () => {
    const calls: any[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_u: string, init: any) => {
      calls.push(init);
      return { ok: true, status: 200, json: async () => ({}) } as any;
    }));
    const api = await import("./api");
    await api.fetchApi("/scans");
    expect(calls[0]?.credentials).toBe("include");
  });

  it("redirects to /login?next= on 401 and still throws", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => ({
      ok: false, status: 401, statusText: "Unauthorized",
      json: async () => ({ error: "unauthorized" }),
    }) as any));
    const assign = vi.fn();
    const dispatchEvent = vi.fn();
    const store: Record<string, string> = { vmr_token: "stale", vmr_user: "{}" };
    (globalThis as any).window = {
      __VMR_API_URL: "",
      location: { pathname: "/findings", search: "?kev=true", assign },
      dispatchEvent,
    };
    (globalThis as any).localStorage = {
      getItem: (k: string) => store[k] ?? null,
      setItem: (k: string, v: string) => { store[k] = v; },
      removeItem: (k: string) => { delete store[k]; },
    };
    const api = await import("./api");
    await expect(api.fetchApi("/findings")).rejects.toThrow();
    expect(assign).toHaveBeenCalledTimes(1);
    expect(String(assign.mock.calls[0][0])).toMatch(/^\/login\?next=/);
    expect(String(assign.mock.calls[0][0])).toContain(encodeURIComponent("/findings"));
    // P2: the dead credential is dropped and listeners fire before redirect.
    expect(store.vmr_token).toBeUndefined();
    expect(store.vmr_user).toBeUndefined();
    expect(dispatchEvent).toHaveBeenCalledTimes(1);
    delete (globalThis as any).localStorage;
  });

  it("no page uses bare fetch for API data (fetchApi/fetchRaw only)", () => {
    // Auth flows are exempt by design: login + the session watchdog must read
    // 401s WITHOUT navigating away (they ARE the login flow / logout call).
    const exempt = new Set(["login", "auth.tsx", "api.ts"]);
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) { walk(p); continue; }
        if (!/\.(tsx?|jsx?)$/.test(e.name) || /\.test\./.test(e.name)) continue;
        const rel = path.relative(path.join(here, ".."), p);
        if (rel.split(path.sep).includes("login")) continue;
        if (exempt.has(e.name)) continue;
        const src = fs.readFileSync(p, "utf-8");
        // Bare fetch( — but not fetchApi(/fetchRaw( (word-boundary lookbehind)
        // and not prose ("paginated fetch (" in comments has a space; real
        // calls never do).
        const re = /(^|[^A-Za-z0-9_$])fetch\(/gm;
        let m: RegExpExecArray | null;
        while ((m = re.exec(src))) {
          const line = src.slice(0, m.index).split("\n").length;
          hits.push(`${rel}:${line}`);
        }
      }
    };
    walk(path.join(here, "..", "app"));
    walk(here);
    expect(hits).toEqual([]);
  });
});

describe("shared status color map", () => {
  it("statusChipColor covers finding + task vocabularies", async () => {
    const { statusChipColor } = await import("./format");
    expect(statusChipColor("verified")).toBe("success");
    expect(statusChipColor("verified_fixed")).toBe("success");
    expect(statusChipColor("success")).toBe("success");
    expect(statusChipColor("failed")).toBe("danger");
    expect(statusChipColor("verify_failed")).toBe("danger");
    expect(statusChipColor("rejected")).toBe("danger");
    expect(statusChipColor("pending_approval")).toBe("warning");
    expect(statusChipColor("in_progress")).toBe("warning");
    expect(statusChipColor("open")).toBe("warning");
    expect(statusChipColor("scheduled")).toBe("accent");
    expect(statusChipColor("dispatched")).toBe("accent");
    expect(statusChipColor("dismissed")).toBe("default");
    expect(statusChipColor("bogus_status")).toBe("default");
  });
});

describe("status labels — every backend task status has a sentence-case label", () => {
  // The Remediations page has tabs for each of these. An unlabelled status
  // fell through to Title Case ("Verify Failed") among sentence-case siblings,
  // and a missing label is a missing explanation.
  it("labels every remediation task status the backend can emit", async () => {
    const { humanStatus } = await import("./format");
    const backendStatuses = [
      "pending_approval", "scheduled", "dispatched", "executing", "success",
      "failed", "verified", "verified_fixed", "verify_failed", "rolled_back",
      "rejected", "cancelled", "in_progress",
    ];
    for (const s of backendStatuses) {
      const label = humanStatus(s);
      expect(label, s).not.toBe("");
      // A status missing from STATUS_LABELS falls through the title-caser and
      // comes back Title Cased. Exactly one capital — at index 0 — is the
      // shape of a hand-written sentence-case label.
      const capitals = label.split("").filter((c) => c === c.toUpperCase() && c !== c.toLowerCase()).map((c) => label.indexOf(c));
      expect(capitals, `${s} -> ${label} is Title Cased, i.e. unlabelled`).toEqual([0]);
    }
    expect(humanStatus("verify_failed")).toBe("Verify failed");
    expect(humanStatus("in_progress")).toBe("In progress");
    expect(humanStatus("rolled_back")).toBe("Rolled back");
    expect(humanStatus("verified_fixed")).toBe("Verified fixed");
  });

  it("renders a human label for an unknown status rather than blanking", async () => {
    const { humanStatus } = await import("./format");
    // Unknown statuses still get words; the map is an override, not a gate.
    expect(humanStatus("some_future_status")).toBe("Some Future Status");
    expect(humanStatus(null as any)).toBe("—");
  });
});

describe("slaDue null guard", () => {
  it("slaDueLabel renders — for missing/invalid, a date for real input", async () => {
    const { slaDueLabel } = await import("./format");
    expect(slaDueLabel(null)).toBe("—");
    expect(slaDueLabel(undefined)).toBe("—");
    expect(slaDueLabel("")).toBe("—");
    expect(slaDueLabel("not-a-date")).toBe("—");
    expect(slaDueLabel("2026-03-01T00:00:00.000Z")).toContain("2026");
  });
});

describe("shared ErrorState is one component", () => {
  it("components/ui exports exactly one ErrorState and it renders a retry affordance", async () => {
    const ui = await import("./ui");
    expect(typeof ui.ErrorState).toBe("function");
    const html = renderToString(
      React.createElement(ui.ErrorState, { message: "API is down", onRetry: () => {} }),
    );
    expect(html).toContain("API is down");
    // The shared retry control, not a per-page copy: one error surface.
    expect(html.toLowerCase()).toMatch(/retry/);
  });
});

describe("maintenance-window cron (dow 7 is Sunday, not a crash)", () => {
  // REPLACED a source-substring test that asserted the weekly grid computed
  // cronNextOccurrences inside a useMemo. It passed for the wrong reason and
  // said nothing about the crash it was filed next to: cron dow 7 (Sunday) was
  // pushed un-normalised into a 0..6 bucket, so the perfectly valid window
  // `0 2 * * 7` threw a TypeError and took the Policies page down.
  it("parses both Sunday spellings to the same day-of-week", async () => {
    const { parseCron, normalizeCronDow } = await import("../lib/maintenance-cron");
    expect(parseCron("0 2 * * 0")?.dow).toBe(0);
    expect(parseCron("0 2 * * 7")?.dow).toBe(0);
    expect(normalizeCronDow(7)).toBe(0);
    expect(parseCron("30 1 * * 6")?.dow).toBe(6);
    expect(parseCron("0 3 * * *")?.dow).toBe(-1);
  });

  it("buckets a dow-7 window into Sunday instead of throwing", async () => {
    const { windowsByDow } = await import("../lib/maintenance-cron");
    const sunday = { cron: "0 2 * * 7", timezone: "UTC" };
    const saturday = { cron: "0 2 * * 6", timezone: "UTC" };
    let grid!: Record<number, typeof sunday[]>;
    expect(() => { grid = windowsByDow([sunday, saturday]); }).not.toThrow();
    expect(grid[0]).toHaveLength(1);
    expect(grid[6]).toHaveLength(1);
    // The key set is fixed: an unbounded push can never create a column 7.
    expect(Object.keys(grid).map(Number).sort((a, b) => a - b)).toEqual([0, 1, 2, 3, 4, 5, 6]);
  });

  it("a daily window fills every column and a garbage cron is ignored, not fatal", async () => {
    const { windowsByDow } = await import("../lib/maintenance-cron");
    const grid = windowsByDow([{ cron: "0 3 * * *", timezone: "UTC" }, { cron: "not a cron", timezone: "UTC" }]);
    for (let d = 0; d < 7; d++) expect(grid[d]).toHaveLength(1);
  });

  it("humanSchedule renders a dow-7 window as Sundays", async () => {
    const { humanSchedule } = await import("../lib/maintenance-cron");
    expect(humanSchedule({ cron: "0 2 * * 7", timezone: "UTC" })).toBe("Sundays at 02:00");
    expect(humanSchedule({ cron: "0 2 * * 0", timezone: "UTC" })).toBe("Sundays at 02:00");
    expect(humanSchedule({ cron: "15 23 * * 5", timezone: "UTC" })).toBe("Fridays at 23:15");
    expect(humanSchedule({ cron: "0 4 * * *", timezone: "UTC" })).toBe("Daily at 04:00");
    expect(humanSchedule({ cron: "0 2 * * 6 2027", timezone: "UTC" })).toBe("0 2 * * 6 2027");
  });

  it("cronNextOccurrences finds the next firings of a dow-7 window", async () => {
    const { cronNextOccurrences } = await import("../lib/maintenance-cron");
    // From a known Wednesday, the next Sunday 02:00 UTC.
    const from = new Date("2026-09-23T00:00:00.000Z");
    const next = cronNextOccurrences({ cron: "0 2 * * 7", timezone: "UTC" }, 2, from);
    expect(next.length).toBe(2);
    for (const d of next) {
      expect(d.getUTCDay()).toBe(0);
      expect(d.getUTCHours()).toBe(2);
      expect(d.getTime()).toBeGreaterThan(from.getTime());
    }
  });

  it("cronNextOccurrences skips blacked-out dates", async () => {
    const { cronNextOccurrences } = await import("../lib/maintenance-cron");
    const from = new Date("2026-09-23T00:00:00.000Z");
    const plain = cronNextOccurrences({ cron: "0 2 * * 7", timezone: "UTC" }, 1, from);
    const blackedOut = cronNextOccurrences(
      { cron: "0 2 * * 7", timezone: "UTC", blackouts: [plain[0].toISOString().slice(0, 10)] },
      1,
      from,
    );
    expect(blackedOut[0].getTime()).toBeGreaterThan(plain[0].getTime());
  });
});

describe("lifecycle summary — an absent answer is not a clean fleet", () => {
  it("refuses a blank/undefined payload instead of reporting 0% EOL", async () => {
    const { readLifecycleSummary } = await import("../lib/lifecycle-summary");
    expect(readLifecycleSummary(undefined).ok).toBe(false);
    expect(readLifecycleSummary(null).ok).toBe(false);
    expect(readLifecycleSummary("ok").ok).toBe(false);
    expect(readLifecycleSummary([]).ok).toBe(false);
    expect(readLifecycleSummary({}).ok).toBe(false);
  });

  it("accepts a real summary and keeps its counts", async () => {
    const { readLifecycleSummary } = await import("../lib/lifecycle-summary");
    const read = readLifecycleSummary({ fleetPctEol: 12, meanDaysPastEol: 40, kevOnEol: 1, exceptionCoverage: 0.5, byState: { eol: 3 } });
    expect(read.ok).toBe(true);
    if (read.ok) {
      expect(read.summary.fleetPctEol).toBe(12);
      expect(read.summary.byState.eol).toBe(3);
    }
  });

  it("never renders a bare 0% or 0 for a count the API did not answer", async () => {
    const { countOrDash, pctOrDash } = await import("../lib/lifecycle-summary");
    expect(pctOrDash(null)).toBe("—");
    expect(pctOrDash(undefined)).toBe("—");
    expect(pctOrDash("nope")).toBe("—");
    expect(pctOrDash(0)).toBe("0%");
    expect(countOrDash(null)).toBe("—");
    expect(countOrDash(undefined)).toBe("—");
    expect(countOrDash(0)).toBe("0");
  });
});

describe("report exports — the controls the routes can actually serve", () => {
  it("the CSV export is Analyst+ (mirrors the backend requireRole)", async () => {
    const { canExportFindingsCsv } = await import("../lib/report-exports");
    expect(canExportFindingsCsv("SuperAdmin")).toBe(true);
    expect(canExportFindingsCsv("TenantAdmin")).toBe(true);
    expect(canExportFindingsCsv("Analyst")).toBe(true);
    expect(canExportFindingsCsv("Operator")).toBe(true);
    // Read-only roles: the API 403s, so the console must not offer the button.
    expect(canExportFindingsCsv("Auditor")).toBe(false);
    expect(canExportFindingsCsv("Viewer")).toBe(false);
    expect(canExportFindingsCsv(null)).toBe(false);
  });

  it("a non-SuperAdmin bundle is refused until a device is chosen", async () => {
    const { bundleZipRequest } = await import("../lib/report-exports");
    for (const role of ["TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"]) {
      const unscoped = bundleZipRequest(role, "");
      expect(unscoped.blocked, role).toBeTruthy();
      const scoped = bundleZipRequest(role, "dev-1");
      expect(scoped.blocked, role).toBeNull();
      expect(scoped.path, role).toBe("/reports/evidence/bundle.zip?deviceId=dev-1");
    }
  });

  it("SuperAdmin may take the unscoped bundle; a blank scope means all tenants", async () => {
    const { bundleZipRequest, canBundleAllTenants } = await import("../lib/report-exports");
    expect(canBundleAllTenants("SuperAdmin")).toBe(true);
    expect(canBundleAllTenants("TenantAdmin")).toBe(false);
    expect(bundleZipRequest("SuperAdmin", "")).toEqual({ path: "/reports/evidence/bundle.zip", blocked: null });
    expect(bundleZipRequest("SuperAdmin", "dev-2").path).toBe("/reports/evidence/bundle.zip?deviceId=dev-2");
  });

  it("the device id is URL-encoded (it lands in a query string)", async () => {
    const { bundleZipRequest } = await import("../lib/report-exports");
    expect(bundleZipRequest("Operator", "a b&c=d").path).toBe("/reports/evidence/bundle.zip?deviceId=a%20b%26c%3Dd");
  });

  it("filenames name the scope so an all-tenant bundle is never mistaken for one host's", async () => {
    const { evidenceBundleFilename, findingsCsvFilename } = await import("../lib/report-exports");
    expect(evidenceBundleFilename("30d", "dev-1")).toBe("vmr-evidence-30d-dev-1.zip");
    expect(evidenceBundleFilename("30d", "")).toBe("vmr-evidence-30d-all.zip");
    expect(findingsCsvFilename("7d")).toBe("vmr-findings-7d.csv");
    expect(findingsCsvFilename("")).toBe("vmr-findings-30d.csv");
  });
});
