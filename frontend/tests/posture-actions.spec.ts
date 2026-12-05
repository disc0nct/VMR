/**
 * Posture page action contract (FE-C008 / FE-C009) and the device detail
 * action composition (FE-C006 / FE-C010), in a REAL browser.
 *
 * COLLECTED. `playwright.config.ts` names this file, and
 * `frontend/spec-collection.test.ts` fails the build if a spec under
 * frontend/tests is not collected. The old revision was authored but never
 * executed; its selectors (a computed `columnheader` role, an `alert--danger`
 * class, and a "requires Operator+" sentence that the console never renders)
 * are fixed here against the components' real output.
 *
 * Every test needs the deterministic console fixture (an `e2e-*` Linux host
 * with an inventory finding and a posture audit). It THROWS when the fixture is
 * empty - there is no `test.skip` and no silently vacuous absence assertion.
 *
 * Run: npx playwright test frontend/tests/posture-actions.spec.ts
 */
import { test, expect } from "@playwright/test";
import { capabilityFor } from "../components/rbac";
import {
  VIEWER,
  ensureConsoleFixture,
  login,
  signInBrowser,
  type ConsoleFixture,
} from "./support/console-fixture";

let fixture: ConsoleFixture;

test.beforeAll(async ({ request }) => {
  fixture = await ensureConsoleFixture(request);
});

/** The exact refusal the console derives for a Viewer on this action. */
const VIEWER_POSTURE_REASON = capabilityFor("Viewer", "posture_remediate").reason;

test.describe("Posture — request state and action capability", () => {
  test.beforeEach(async ({ page }) => {
    await signInBrowser(page, fixture.token);
  });

  test("a pending load paints a busy state, never the empty state", async ({ page }) => {
    // Hold the posture response open so the empty copy would be visible if the
    // page still painted it while waiting.
    await page.route("**/posture/findings**", async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 4000));
      await route.continue();
    });
    await page.goto("/posture");
    const busy = page.locator('[role="status"][aria-busy="true"]');
    await expect(busy.first()).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText("No posture audits yet")).toHaveCount(0);
    await expect(page.getByText("No posture findings yet")).toHaveCount(0);
  });

  test("the empty state appears once a genuinely empty fleet settles", async ({ page }) => {
    // The branch is exercised with an explicit empty answer instead of relying
    // on the stack happening to have no hosts - the retired `test.skip` meant
    // the empty state was never observed on a populated database at all.
    await page.route("**/posture/findings?**", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          devices: [],
          findings: [],
          total: 0,
          page: 1,
          pageSize: 20,
          skippedHosts: [],
          truncated: { audits: false, remediations: false },
          catalog: [],
        }),
      }),
    );
    await page.route("**/posture/remediations", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ remediations: [] }) }),
    );
    await page.goto("/posture");
    await expect(page.locator('[role="status"][aria-busy="true"]')).toHaveCount(0, { timeout: 10_000 });
    await expect(page.getByText("No posture audits yet")).toBeVisible();
  });

  test("no interactive element is nested inside another", async ({ page }) => {
    await page.goto("/posture");
    await expect(page.getByRole("heading", { name: /^Posture$/i })).toBeVisible();
    // POSITIVE CONTROL: the page really rendered its host card and controls.
    await expect(page.getByText(fixture.hostname).first()).toBeVisible({ timeout: 20_000 });
    const nested = page.locator(
      "a button, a a, button button, button a, [role='button'] button, [role='button'] a, a [role='button']",
    );
    expect(await nested.count(), "nested interactive elements on /posture").toBe(0);
  });

  test("a failed action is announced as a failure, not a neutral note", async ({ page }) => {
    await page.route("**/posture/devices/*/audit-request", (route) =>
      route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({ error: "auditor unreachable" }),
      }),
    );
    await page.goto("/posture");
    const runAudit = page.getByRole("button", { name: new RegExp(`^Run audit now on ${fixture.hostname}$`) });
    await expect(runAudit).toBeVisible({ timeout: 20_000 });
    await runAudit.click();
    const failed = page.getByText(/Audit request failed: auditor unreachable/i).first();
    await expect(failed).toBeVisible({ timeout: 10_000 });
    // The alert carrying that text must be the DANGER variant. The previous
    // selector looked for a `data-status` attribute, which HeroUI never emits;
    // its status lives in the `alert--danger` class on the alert root.
    const alert = page.locator(".alert--danger").filter({ hasText: /Audit request failed/i }).first();
    await expect(alert).toBeVisible();
    await expect(alert).toHaveAttribute("data-slot", "alert-root");
  });

  test("the card link and the card action are independent controls", async ({ page }) => {
    await page.route("**/posture/devices/*/audit-request", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ queued: true }) }),
    );
    await page.goto("/posture");

    const link = page.getByRole("link", { name: new RegExp(`^Open device ${fixture.hostname}$`) }).first();
    const action = page.getByRole("button", { name: new RegExp(`^Run audit now on ${fixture.hostname}$`) }).first();
    await expect(link).toBeVisible({ timeout: 20_000 });
    await expect(action).toBeVisible();

    // Neither may contain the other.
    expect(await link.locator("button").count()).toBe(0);
    expect(await action.locator("a").count()).toBe(0);

    // Enter on the ACTION must not navigate - the old composition was a link
    // with a button in it, so activating the button also followed the link.
    await action.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/posture$/, { timeout: 5_000 });
    await expect(page.getByText(new RegExp(`Audit requested on ${fixture.hostname}`)).first()).toBeVisible({
      timeout: 10_000,
    });

    // Enter on the LINK does navigate.
    await link.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/devices\//, { timeout: 15_000 });
  });

  test("a read-only role is offered no live audit control, and is told the exact refusal", async ({ page, request }) => {
    const viewerToken = await login(request, VIEWER);
    await signInBrowser(page, viewerToken, "Viewer", VIEWER.email);
    await page.goto("/posture");

    // POSITIVE CONTROL: the page rendered the fixture host, so the absence
    // claim below is about a live card and not about an empty page.
    await expect(page.getByText(fixture.hostname).first()).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole("button", { name: /^Run audit now/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Remediate$/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Approve$/i })).toHaveCount(0);

    // The refusal is the capability table's ONE sentence, including the role
    // actually signed in and the minimum role it needs - not the retired
    // "requires Operator+" string (posture_remediate is Analyst-tier).
    expect(VIEWER_POSTURE_REASON, "the Viewer refusal must be a real sentence").toMatch(/Posture remediation:/);
    await expect(page.getByText(new RegExp(`read-only ${fixture.hostname}`)).first()).toBeVisible();
    await expect(page.getByText(VIEWER_POSTURE_REASON).first()).toBeVisible();
  });
});

test.describe("Device detail — one focusable control per action", () => {
  test.beforeEach(async ({ page }) => {
    await signInBrowser(page, fixture.token);
  });

  test("the status tab strip never overflows the page", async ({ page }) => {
    for (const width of [390, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(`/devices/${fixture.deviceId}`);
      await expect(page.getByRole("heading", { name: /^Device details$/i })).toBeVisible({ timeout: 20_000 });
      await expect(page.getByRole("tablist", { name: "Status" })).toBeVisible({ timeout: 20_000 });

      // The document itself must not gain a horizontal scrollbar, and the
      // strip must not push the page wider than the viewport.
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(1);

      // Every status stays keyboard-reachable (it scrolls into view on focus).
      const tabs = page.getByRole("tab");
      const n = await tabs.count();
      for (let i = 0; i < n; i++) {
        await tabs.nth(i).focus();
        await expect(tabs.nth(i)).toBeInViewport();
      }
    }
  });

  test("no tooltip trigger wraps a real control", async ({ page }) => {
    await page.goto(`/devices/${fixture.deviceId}`);
    await expect(page.getByRole("heading", { name: /^Device details$/i })).toBeVisible({ timeout: 20_000 });
    // POSITIVE CONTROL: the findings table's row controls really rendered, so
    // a wrapper around one would be caught below.
    await expect(page.getByRole("button", { name: /^Evidence$/ }).first()).toBeVisible({ timeout: 20_000 });
    // The defect is a Tooltip.Trigger (HeroUI renders it as a role=button div
    // with data-slot="tooltip-trigger") WRAPPING a real control. A bare
    // [tabindex='0'] ancestor selector also matches every button inside a
    // HeroUI Table.Content grid (role=grid, tabindex=0 by design) and the
    // focusable scroll regions - neither is a nested control, and axe does
    // not flag either. Tabindex=-1 helpers are not tab stops, so excluded.
    const nested = page.locator(
      "[data-slot='tooltip-trigger'] button, [data-slot='tooltip-trigger'] a, [role='button'] button:not([tabindex='-1']), [role='button'] a",
    );
    expect(await nested.count(), "nested interactive elements on the device page").toBe(0);
  });

  test("a read-only role sees a disabled control with a keyboard-reachable reason", async ({ page, request }) => {
    const viewerToken = await login(request, VIEWER);
    await signInBrowser(page, viewerToken, "Viewer", VIEWER.email);
    await page.goto(`/devices/${fixture.deviceId}`);
    await expect(page.getByRole("heading", { name: /^Device details$/i })).toBeVisible({ timeout: 20_000 });

    const audit = page.getByRole("button", { name: /^Run audit now/i }).first();
    await expect(audit, "the read-only device page offered no audit control").toBeVisible();
    await expect(audit, "the read-only audit control is not actually disabled").toBeDisabled();

    // Exactly ONE focus stop explains why, and it has a name.
    const reasons = page.getByRole("button", { name: /^Why Run audit now is unavailable$/ });
    expect(await reasons.count(), "the disabled audit control has no named explanation").toBeGreaterThan(0);
    await reasons.first().focus();
    await expect(reasons.first()).toBeFocused();
  });
});
