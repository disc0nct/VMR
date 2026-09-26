/**
 * Audit trail paging, in a REAL browser (P2 Task 9 / FE-014).
 *
 * WHY THIS SPEC EXISTS AND WHAT IT PROVES THAT NOTHING ELSE DOES. The vitest
 * suites drive the page through `lib/hook-host.ts`, which runs the real
 * component with real hook semantics but has no network, no URL and no
 * rendering. This spec is the only place that can assert the thing FE-014 is
 * actually about: that the console's REQUEST to the server is a page of the
 * ledger, that the number on screen is the server's own total, and that a
 * search leaves the browser. A hook-host test can only prove the page asked
 * for something; this proves the request went out over HTTP and the answer came
 * back from `GET /api/v1/audit`.
 *
 * It is COLLECTED: `playwright.config.ts` names it in `testMatch`, and
 * `frontend/spec-collection.test.ts` fails the build if a spec under
 * frontend/tests is not in that list without a DEFERRED entry saying why.
 *
 * Run (from the repository root, against a booted stack):
 *   npx playwright test frontend/tests/audit-paging.spec.ts
 * Prereq, same as the T3 smoke chain: backend on :3001 and console on :3000.
 *
 * EXECUTION STATUS, stated plainly: this spec is COLLECTED (it is named in
 * `testMatch`, `npx playwright test --list` reports it, and
 * `frontend/spec-collection.test.ts` fails the build if it is ever dropped from
 * the runner), but it has never been EXECUTED in the lane that wrote it: this
 * machine's Playwright package wants a chromium build it cannot download
 * (`npx playwright install chromium` fails on egress). Its first execution is
 * the `e2e` job in CI, which installs its own browser and boots a stack. Treat
 * any claim that it passes as unverified until that run happens - which is the
 * same standard `posture-actions.spec.ts` is held to in its DEFERRED entry.
 */
import { test, expect } from "@playwright/test";
// The single source of the API base (components/api.ts), never an inline
// NEXT_PUBLIC_API_URL re-derive: this file must agree with the client.
import { getApiBase } from "../components/api";

const API = getApiBase();
const FRONT = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";

/** Sign in through the API and plant the credential the console reads. */
async function signIn(page: import("@playwright/test").Page, request: import("@playwright/test").APIRequestContext): Promise<string> {
  const login = await request.post(`${API}/auth/login`, {
    data: { email: "admin@vmr.local", password: "Admin123!" },
  });
  expect(login.status()).toBe(200);
  const { token } = await login.json();
  expect(token).toBeTruthy();
  await page.goto(`${FRONT}/login`);
  await page.evaluate((t) => {
    localStorage.setItem("vmr_token", t);
    localStorage.setItem("vmr_user", JSON.stringify({ email: "admin@vmr.local", role: "SuperAdmin" }));
    document.cookie = `vmr_token=${t}; path=/`;
  }, token);
  return token;
}

/** Every `/audit?...` URL the console requested, oldest first. */
function trackAuditRequests(page: import("@playwright/test").Page): string[] {
  const seen: string[] = [];
  page.on("request", (r) => {
    if (r.url().includes("/audit?")) seen.push(r.url());
  });
  return seen;
}

test.describe("Audit trail: server-side paging and a scoped chain verdict", () => {
  test("the console requests a PAGE of the ledger and shows the server's exact total", async ({ page, request }) => {
    const token = await signIn(page, request);

    // The ledger as the SERVER sees it, from the same endpoint the console
    // calls. This is the number the console must end up displaying.
    const ledger = await request.get(`${API}/audit?limit=1`, { headers: { Authorization: `Bearer ${token}` } });
    expect(ledger.status()).toBe(200);
    const ledgerJson = await ledger.json();
    expect(typeof ledgerJson.total).toBe("number");
    expect(typeof ledgerJson.asOf === "string" || ledgerJson.asOf === null).toBe(true);

    const auditRequests = trackAuditRequests(page);
    await page.goto(`${FRONT}/audit`);
    await expect(page.getByText(/Audit Trail/i).first()).toBeVisible({ timeout: 15000 });

    // POSITIVE CONTROL: the page really painted its own numbers. Without this
    // every assertion below would also pass on a page that rendered nothing.
    const indicator = page.getByText(
      /Showing [\d,]+-[\d,]+ of [\d,]+ events|No events on this page of [\d,]+/,
    ).first();
    await expect(indicator).toBeVisible({ timeout: 15000 });

    // 1. THE REQUEST IS A PAGE. Every audit request the console issued carried
    //    a position and a limit; the pre-fix console issued `?limit=500` once
    //    and never sent an offset at all.
    expect(auditRequests.length).toBeGreaterThan(0);
    for (const url of auditRequests) {
      const params = new URL(url).searchParams;
      expect(params.get("offset"), `no offset in ${url}`).not.toBeNull();
      const limit = Number(params.get("limit"));
      expect(Number.isFinite(limit) && limit > 0, `bad limit in ${url}`).toBe(true);
      expect(limit).toBeLessThanOrEqual(500);
    }
    expect(auditRequests[0]).not.toContain("limit=500");

    // 2. THE NUMBER ON SCREEN IS THE SERVER'S TOTAL, not the page's length.
    //    With a 4,000-event ledger the old page printed "Showing 1-20 of 20".
    const text = (await indicator.textContent()) || "";
    const shown = /of ([\d,]+)/.exec(text);
    expect(shown, `no total in the page indicator: ${text}`).toBeTruthy();
    expect(Number(shown![1].replace(/,/g, ""))).toBe(ledgerJson.total);

    // 3. THE CHAIN VERDICT SAYS WHAT IT COVERS. A bare "CHAIN VALID" badge is
    //    the misread this finding is about, so the page must state the scope of
    //    whatever verdict it is showing - including "no verdict at all".
    await expect(
      page.getByText(/Window-scoped check|No chain verdict on this page|No chain verdict on a filtered page|No chain verdict on an empty page/).first(),
    ).toBeVisible({ timeout: 15000 });
  });

  test("a search leaves the browser and its empty answer states what was searched", async ({ page, request }) => {
    const token = await signIn(page, request);
    const auditRequests = trackAuditRequests(page);
    await page.goto(`${FRONT}/audit`);
    await expect(page.getByText(/Audit Trail/i).first()).toBeVisible({ timeout: 15000 });
    // Settle the first page load before typing, so the assertion below is about
    // the SEARCH and not about the initial request.
    await expect(page.getByText(/Showing [\d,]+-[\d,]+ of [\d,]+ events|No events on this page of [\d,]+/).first()).toBeVisible({ timeout: 15000 });

    // A term no ledger can contain, so the answer is deterministically empty
    // whatever the stack was seeded with.
    const term = `vmr-audit-paging-no-such-term-${Date.now()}`;
    const search = page.locator('input[name="audit-search"]');
    await expect(search).toBeVisible({ timeout: 15000 });
    await search.fill(term);

    // 4. THE SEARCH IS A SERVER FILTER. Pre-fix this never happened: the box
    //    re-filtered the 500 rows already in memory and the answer was a local
    //    array scan.
    await page.waitForRequest((r) => r.url().includes("/audit?") && r.url().includes("q="), { timeout: 15000 });

    // 5. AND ITS EMPTY ANSWER IS HONEST about the scope, instead of the old
    //    "No events match the current search / date filters." - which read as
    //    "this never happened" about an event the page had never fetched.
    await expect(page.getByText(/searched the whole log/i).first()).toBeVisible({ timeout: 15000 });
    await expect(page.getByText(/does not read the event payload text/i).first()).toBeVisible({ timeout: 15000 });

    // Positive control for the search path itself: a term that IS in the ledger
    // finds rows. Driven from the API's own answer, so it holds for any seed.
    const list = await request.get(`${API}/audit?limit=5`, { headers: { Authorization: `Bearer ${token}` } });
    const { events } = await list.json();
    const probe = events.find((e: any) => e && (e.targetId || e.actorId));
    if (probe) {
      const needle = String(probe.targetId || probe.actorId);
      const answered = page.waitForResponse((r) => r.url().includes("/audit?"), { timeout: 15000 });
      await search.fill(needle);
      await answered;
      const after = (await page.getByText(/Showing [\d,]+-[\d,]+ of [\d,]+ events|No events on this page of [\d,]+/).first().textContent()) || "";
      const total = /of ([\d,]+)/.exec(after);
      expect(total, `no total after searching for ${needle}: ${after}`).toBeTruthy();
      expect(Number(total![1].replace(/,/g, ""))).toBeGreaterThan(0);
    }
  });
});
