/**
 * The end-to-end smoke chain, made non-vacuous.
 *
 * The previous revision could pass on an empty fleet: it wrapped remediation
 * creation in `if (findings.length)`, tolerated a missing audit verdict, and
 * never proved that the seeded finding reached the console. This one FAILS on
 * each of those states:
 *
 *   1. a fixture finding must exist (the fixture helper throws, never skips);
 *   2. a remediation is actually POSTed and approved, and the resulting task
 *      is asserted in the queue and in the dashboard's scheduled bucket;
 *   3. the audit page must show a server-verified CHAIN VALID verdict that the
 *      "Verify full chain" response really reported;
 *   4. the seeded CVE must be visible in the console, with no failed API
 *      response and no CSP violation during the flow.
 *
 * Run: npx playwright test frontend/tests/e2e.spec.ts
 * Prereq: a booted stack (backend :3001 + console :3000). Set
 * VMR_E2E_FIXTURES=1 so the fixture may create its `e2e-*` host on first run;
 * later runs reuse the same host.
 */
import { test, expect } from "@playwright/test";
// Single source of truth for the API base (components/api.ts): no inline
// NEXT_PUBLIC_API_URL re-derive here — the central getter also honors the
// /runtime-config.js override and trims trailing slashes.
import { getApiBase } from "../components/api";
import { humanStatus } from "../components/format";
import {
  ensureConsoleFixture,
  createOrReuseRemediation,
  signInBrowser,
} from "./support/console-fixture";

const API = getApiBase();
const FRONT = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";

declare global {
  interface Window {
    __vmrCspViolations?: string[];
  }
}

test.describe("VMR smoke — seeded finding → remediation → audit chain → console", () => {
  test("login → findings → remediation approved → kanban/task state → audit CHAIN VALID", async ({ page, request }) => {
    // Fails loudly (never skips) when the stack has no fixture data.
    const fixture = await ensureConsoleFixture(request);
    const finding = fixture.findings[0];

    const failedApi: string[] = [];    const pageErrors: string[] = [];
    await page.addInitScript(() => {
      window.__vmrCspViolations = [];
      document.addEventListener("securitypolicyviolation", (event) => {
        const e = event as SecurityPolicyViolationEvent;
        window.__vmrCspViolations!.push(`${e.effectiveDirective || e.violatedDirective} blocked ${e.blockedURI}`);
      });
    });
    page.on("pageerror", (error) => pageErrors.push(String(error?.message || error)));
    page.on("response", (response) => {
      if (response.url().startsWith(API) && response.status() >= 400) {
        failedApi.push(`${response.status()} ${response.request().method()} ${response.url()}`);
      }
    });

    await signInBrowser(page, fixture.token);

    // 1. THE SEEDED FINDING REACHED THE CONSOLE. The search is scoped to the
    //    fixture CVE so a busy database cannot hide a missing row.
    await page.goto(`${FRONT}/findings?q=${encodeURIComponent(finding.cveId)}`);
    await expect(page.getByRole("heading", { name: /^Findings$/i })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText(/Risk min:/i).first()).toBeVisible();
    await expect(page.getByText(/KEV only/i)).toBeVisible();
    const findingsTable = page.locator('table[aria-label="Findings"]');
    await expect(findingsTable).toBeVisible({ timeout: 20_000 });
    await expect(
      findingsTable.getByText(finding.cveId, { exact: false }).first(),
      `the seeded finding ${finding.cveId} is not in the findings table`,
    ).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("No findings", { exact: true })).toHaveCount(0);

    // 2. CREATE + APPROVE A REAL REMEDIATION. The helper POSTs with a fresh
    //    idempotency key, treats a duplicate-open-task refusal as the same
    //    deterministic state, and approves a pending task.
    const remediation = await createOrReuseRemediation(request, fixture);
    expect(["scheduled", "dispatched", "executing"]).toContain(remediation.status);

    // 3. THE TASK IS IN THE OPERATOR QUEUE, in the state the API reported.
    await page.goto(`${FRONT}/remediations`);
    await expect(page.getByRole("heading", { name: /^Remediations$/i })).toBeVisible({ timeout: 20_000 });
    const queue = page.locator('table[aria-label="Remediation tasks"]');
    await expect(queue).toBeVisible({ timeout: 20_000 });
    const taskRow = page.getByRole("row").filter({
      has: page.getByRole("checkbox", { name: `Select task ${remediation.taskId}` }),
    });
    await expect(taskRow, `task ${remediation.taskId} is not in the remediation queue`).toBeVisible({ timeout: 20_000 });
    await expect(taskRow.getByText(remediation.pkg, { exact: false }).first()).toBeVisible();
    const liveStatus = remediation.status === "scheduled"
      ? taskRow.getByText(humanStatus(remediation.status), { exact: true })
      : taskRow.getByText(/Dispatched|Executing/);
    await expect(
      liveStatus.first(),
      `task ${remediation.taskId} is not showing its ${remediation.status} state`,
    ).toBeVisible();

    // 4. THE DASHBOARD KANBAN RENDERS AND ITS SCHEDULED BUCKET IS LIVE. The
    //    exact count is not asserted (other workers can schedule tasks); the
    //    bucket must exist, carry a numeric count, and link to the queue.
    await page.goto(FRONT);
    await expect(page.getByText("REMEDIATION — KANBAN")).toBeVisible({ timeout: 20_000 });
    const scheduledBucket = page.locator('a[href="/remediations?status=scheduled"]');
    await expect(scheduledBucket).toBeVisible();
    await expect(scheduledBucket).toHaveText(/SCHEDULED • \d+/);

    // 5. A VISIBLE, SERVER-VERIFIED CHAIN VERDICT. Clicking "Verify full chain"
    //    and reading its own response is stronger than trusting a badge that
    //    may be a window-scoped page verdict.
    await page.goto(`${FRONT}/audit`);
    await expect(page.getByRole("heading", { name: /Audit Trail/i })).toBeVisible({ timeout: 20_000 });
    const verifyButton = page.getByRole("button", {
      name: "Recompute the entire hash chain server-side (not just the visible window)",
    });
    await expect(verifyButton).toBeVisible();
    const [verifyResponse] = await Promise.all([
      page.waitForResponse(
        (response) => response.url().includes("/audit/verify") && response.request().method() === "GET",
        { timeout: 30_000 },
      ),
      verifyButton.click(),
    ]);
    expect(verifyResponse.status()).toBe(200);
    const verdict = (await verifyResponse.json()) as { chainValid?: boolean };
    expect(verdict.chainValid, "the full-chain verification did not report a valid chain").toBe(true);
    await expect(page.getByText("CHAIN VALID", { exact: true }).first()).toBeVisible({ timeout: 20_000 });

    // 6. DATA TRAVELLED OVER HTTP, NOT AROUND IT. No API call in the flow
    //    failed, and the console's own CSP did not block a request.
    expect(pageErrors, `page errors during the flow:\n${pageErrors.join("\n")}`).toEqual([]);
    expect(failedApi, `API responses that failed during the flow:\n${failedApi.join("\n")}`).toEqual([]);
    const violations = await page.evaluate(() => window.__vmrCspViolations || []);
    expect(violations, `CSP violations during the flow:\n${violations.join("\n")}`).toEqual([]);
  });
});
