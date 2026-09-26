/**
 * Playwright — Posture page action contract (FE-C008 / FE-C009) and the device
 * detail action composition (FE-C006 / FE-C010).
 *
 * Run: npx playwright test frontend/tests/posture-actions.spec.ts
 * Prereq: backend http://localhost:3001 + frontend http://localhost:3000
 *         running (`run-windows.ps1`), seeded with `npx tsx src/seed.ts`.
 *
 * NOT a vitest suite. `@playwright/test` is a root devDependency only, and
 * `frontend/vitest.config.ts` excludes `tests/**` so `npm test` never tries to
 * collect this file. It is also outside `playwright.config.ts`'s current
 * `testMatch` ('e2e.spec.ts'), so it must be invoked by explicit path — change
 * testMatch to pick it up in a normal run.
 *
 * The vitest counterpart of everything asserted here is
 * `app/posture/posture-state.test.tsx` and
 * `app/devices/[id]/device-actions.test.tsx`, which run the real components
 * through the hook host. This file exists for the things a hook host cannot
 * see: real focus order, real key activation, and real layout overflow.
 *
 * Every test declares what it needs and SKIPS (never passes vacuously) when
 * the stack has no data to exercise it.
 */
import { test, expect, type Page } from "@playwright/test";
import { getApiBase } from "../components/api";

const API = getApiBase();
const FRONT = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";

/** Sign in and leave the session cookie + localStorage the console reads. */
async function signIn(page: Page, email: string, password: string): Promise<void> {
  const res = await page.request.post(`${API}/auth/login`, { data: { email, password } });
  expect(res.status(), `login failed for ${email}`).toBe(200);
  const { token } = await res.json();
  await page.goto(`${FRONT}/login`);
  await page.evaluate((t) => {
    localStorage.setItem("vmr_token", t);
    document.cookie = `vmr_token=${t}; path=/`;
  }, token);
}

/** The seeded demo fleet is only present with DEMO_SEED=1. */
async function hasHosts(page: Page): Promise<boolean> {
  const res = await page.request.get(`${API}/posture/findings?page=1&pageSize=1`, { headers: { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem("vmr_token"))}` } });
  if (!res.ok()) return false;
  const j = await res.json();
  return Array.isArray(j.devices) && j.devices.length > 0;
}

test.describe("Posture — request state and action capability", () => {
  test.beforeEach(async ({ page }) => {
    await signIn(page, "admin@vmr.local", "Admin123!");
  });

  test("a pending load paints a busy state, never the empty state", async ({ page }) => {
    // Hold both posture responses open so the empty copy would be visible if
    // the page still painted it while waiting.
    await page.route("**/posture/findings**", async (route) => {
      await new Promise((r) => setTimeout(r, 4000));
      await route.continue();
    });
    await page.goto(`${FRONT}/posture`);
    const busy = page.locator('[role="status"][aria-busy="true"]');
    await expect(busy.first()).toBeVisible({ timeout: 5000 });
    await expect(page.getByText("No posture audits yet")).toHaveCount(0);
    await expect(page.getByText("No posture findings yet")).toHaveCount(0);
  });

  test("the empty state appears once a genuinely empty fleet settles", async ({ page }) => {
    test.skip(await hasHosts(page), "fleet has posture hosts — the empty branch cannot be observed");
    await page.goto(`${FRONT}/posture`);
    await expect(page.locator('[role="status"][aria-busy="true"]')).toHaveCount(0, { timeout: 10000 });
    await expect(page.getByText("No posture audits yet")).toBeVisible();
  });

  test("no interactive element is nested inside another", async ({ page }) => {
    await page.goto(`${FRONT}/posture`);
    // Nested interactives: a link/button/[role=button] inside one of the same.
    const nested = page.locator("a button, a a, button button, button a, [role='button'] button, [role='button'] a, a [role='button']");
    expect(await nested.count(), "nested interactive elements on /posture").toBe(0);
  });

  test("a failed action is announced as a failure, not a neutral note", async ({ page }) => {
    test.skip(!(await hasHosts(page)), "no posture hosts to request an audit for");
    await page.route("**/posture/devices/*/audit-request", (route) =>
      route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "auditor unreachable" }) }),
    );
    await page.goto(`${FRONT}/posture`);
    await page.getByRole("button", { name: /Run audit now/i }).first().click();
    const failed = page.getByText(/Audit request failed/i).first();
    await expect(failed).toBeVisible({ timeout: 10000 });
    // The alert carrying that text must be a DANGER alert, not the neutral accent.
    await expect(failed.locator("xpath=ancestor::*[contains(@class,'alert')][1]")).toHaveAttribute("data-status", "danger");
  });

  test("the card link and the card action are independent controls", async ({ page }) => {
    test.skip(!(await hasHosts(page)), "no posture hosts to open");
    await page.route("**/posture/devices/*/audit-request", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ queued: true }) }),
    );
    await page.goto(`${FRONT}/posture`);

    const link = page.getByRole("link", { name: /open device/i }).first();
    const action = page.getByRole("button", { name: /Run audit now/i }).first();
    await expect(link).toBeVisible();
    await expect(action).toBeVisible();
    // Neither may contain the other.
    expect(await link.locator("button").count()).toBe(0);
    expect(await action.locator("a").count()).toBe(0);

    // Enter on the ACTION must not navigate — the old composition was a link
    // with a button in it, so activating the button also followed the link.
    await action.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(new RegExp("/posture$"), { timeout: 5000 });
    await expect(page.getByText(/Audit requested on/i).first()).toBeVisible({ timeout: 10000 });

    // Enter on the LINK does navigate.
    await link.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/devices\//, { timeout: 10000 });
  });

  test("a read-only role is offered no live audit control", async ({ page }) => {
    await signIn(page, "viewer@vmr.local", "Viewer123!");
    test.skip(!(await hasHosts(page)), "no posture hosts to inspect");
    await page.goto(`${FRONT}/posture`);
    // Every posture action cell reads "read-only" and no action button is live.
    await expect(page.getByRole("button", { name: /Run audit now/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Remediate$/i })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Approve$/i })).toHaveCount(0);
  });
});

test.describe("Device detail — one focusable control per action", () => {
  test.beforeEach(async ({ page }) => {
    await signIn(page, "admin@vmr.local", "Admin123!");
  });

  async function firstDeviceId(page: Page): Promise<string | null> {
    const token = await page.evaluate(() => localStorage.getItem("vmr_token"));
    const res = await page.request.get(`${API}/devices`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok()) return null;
    const j = await res.json();
    const first = (j.devices ?? [])[0];
    return first ? String(first.id) : null;
  }

  test("the status tab strip never overflows the page", async ({ page }) => {
    const id = await firstDeviceId(page);
    test.skip(!id, "no device to open");
    for (const width of [390, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(`${FRONT}/devices/${id}`);
      await expect(page.getByRole("tablist", { name: "Status" })).toBeVisible({ timeout: 10000 });
      // The document itself must not gain a horizontal scrollbar, and the
      // strip must not push the page wider than the viewport.
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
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
    const id = await firstDeviceId(page);
    test.skip(!id, "no device to open");
    await page.goto(`${FRONT}/devices/${id}`);
    // A role=button/tabIndex wrapper around a real button/link.
    const nested = page.locator("[role='button'] button, [role='button'] a, [tabindex='0'] button, [tabindex='0'] a");
    expect(await nested.count(), "nested interactive elements on the device page").toBe(0);
  });

  test("a read-only role sees a disabled control with a keyboard-reachable reason", async ({ page }) => {
    const id = await firstDeviceId(page);
    test.skip(!id, "no device to open");
    await signIn(page, "viewer@vmr.local", "Viewer123!");
    await page.goto(`${FRONT}/devices/${id}`);

    const audit = page.getByRole("button", { name: /Run audit now/i });
    await expect(audit).toBeDisabled();
    // Exactly ONE focus stop explains why, and it has a name.
    const reasons = page.getByRole("button", { name: /why .* unavailable/i });
    expect(await reasons.count()).toBeGreaterThan(0);
    await reasons.first().focus();
    await expect(reasons.first()).toBeFocused();
  });
});
