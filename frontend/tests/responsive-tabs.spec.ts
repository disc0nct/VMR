/**
 * P2 Task 5 - the status tab strips at tablet and mobile widths.
 *
 * WHY THIS FILE IS DEFERRED, STATED UP FRONT
 * ------------------------------------------
 * `playwright.config.ts` sets `testMatch: 'e2e.spec.ts'`, so this spec is NOT
 * collected by `npx playwright test` and has never been executed. That is not
 * a stylistic note: `frontend/spec-collection.test.ts` exists because a spec
 * that is never collected is a file that reports as coverage while proving
 * nothing, and `frontend/tests/posture-actions.spec.ts` was merged that way.
 * `responsive-tabs.spec.ts` is registered in that guard's DEFERRED list with
 * this reason, and the reason is not "we got to it later":
 *
 *   - it needs a LIVE stack: `run-windows.ps1` (console on :3000) plus a
 *     seeded `dev.db` with a login that answers, because every assertion is
 *     about LAYOUT - `scrollWidth` vs `clientWidth`, whether a tab scrolled
 *     out of a region is in the viewport - and there is no DOM in this
 *     workspace's vitest environment (no jsdom / happy-dom /
 *     @testing-library) to compute any of that against;
 *   - the machine this lane runs on has three sibling lanes, and AGENTS.md
 *     records that the Windows lifecycle contract suites need :3000/:3001
 *     EXCLUSIVELY. Booting the stack here would race them, and the task
 *     forbids touching the backend, dev.db or live services.
 *
 * So: treat every claim in this file as UNVERIFIED until it has been run
 * against a live stack. What IS verified is that its expected tab set is
 * DERIVED from the same module the pages render from
 * (`frontend/lib/finding-status.ts` -> `backend/src/lib/statuses.ts`), so the
 * spec cannot quietly disagree with the console about which statuses exist -
 * which is the one failure mode that would otherwise make a passing run
 * meaningless.
 *
 * NOTE ON THE PLAN'S WORKED EXAMPLE, WHICH IS WRONG
 * ------------------------------------------------
 * The plan sketched `for (const status of ["All", "Open", "Verified fixed",
 * "Cancelled"])` against all three routes. "Cancelled" is a RemediationTASK
 * status and appears on no finding strip, and `dev-a` is not a device id this
 * system mints (the demo seed uses `dev_001`). Copying that example verbatim
 * produces a spec that fails against correct pages - the plan's examples are
 * illustrations, not fixtures. This spec derives its expectations instead.
 *
 * Run (with the stack up):
 *   npx playwright test --test-match=responsive-tabs.spec.ts
 * Requires `testMatch` to be widened, or the file to be renamed/registered -
 * see the DEFERRED entry in frontend/spec-collection.test.ts.
 */
import { test, expect, type Page } from "@playwright/test";
// No inline NEXT_PUBLIC_API_URL re-derive: the central getter also honours the
// /runtime-config.js override and trims trailing slashes.
import { getApiBase } from "../components/api";
// THE tab ids come from the ONE server vocabulary, and the human labels from
// the ONE label map. A spec that typed its own list would be a fourth copy
// that drifts exactly like the page lists this task removed.
import { FINDING_STATUS_ALL, FINDING_STATUS_TABS } from "../lib/finding-status";
import { humanStatus } from "../components/format";

const API = getApiBase();
const FRONT = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";

/** The widths the task names: phone, tablet, desktop. */
const WIDTHS = [
  { label: "390px phone", width: 390, height: 844 },
  { label: "768px tablet", width: 768, height: 1024 },
  { label: "1440px desktop", width: 1440, height: 900 },
];

/** The three strips, by the aria-label each one actually renders. */
const ROUTES = [
  { route: "/findings", listLabel: "Status", heading: /Findings/i },
  { route: "/remediations", listLabel: "Status filter", heading: /Remediation/i },
  // The device page is dynamic and needs a real id; resolved per run below.
  { route: null as string | null, listLabel: "Status", heading: /Findings|Device/i },
];

let token = "";
let deviceRoute: string | null = null;

test.beforeAll(async ({ request }) => {
  const login = await request.post(`${API}/auth/login`, {
    data: { email: process.env.VMR_E2E_USER || "admin@vmr.local", password: process.env.VMR_E2E_PASS || "Admin123!" },
  });
  expect(login.status(), "the live stack did not accept the seeded login").toBe(200);
  const body = await login.json();
  token = String(body.token || "");
  expect(token, "login returned no token, so every later page would be the auth gate").not.toBe("");

  const devices = await request.get(`${API}/devices`, { headers: { Authorization: `Bearer ${token}` } });
  if (devices.status() === 200) {
    const list = (await devices.json())?.devices ?? [];
    if (list.length) deviceRoute = `/devices/${encodeURIComponent(String(list[0].id))}`;
  }
});

/** Sign the browser in the way the console does: localStorage AND cookie. */
async function signIn(page: Page): Promise<void> {
  await page.goto(`${FRONT}/login`);
  await page.evaluate((t) => {
    localStorage.setItem("vmr_token", t);
    localStorage.setItem("vmr_user", JSON.stringify({ email: "admin@vmr.local", role: "SuperAdmin" }));
    document.cookie = `vmr_token=${t}; path=/`;
  }, token);
}

/**
 * THE POSITIVE CONTROL.
 *
 * "No status is missing" is satisfied by a page that rendered no strip at all,
 * so nothing below may claim anything until this has established: the page
 * heading is on screen (we are not looking at the auth gate or a 404), the
 * tablist with this aria-label EXISTS, and it holds at least the "All" tab and
 * one real status tab. Every case calls this first.
 */
async function assertStripIsOnScreen(page: Page, heading: RegExp, listLabel: string): Promise<void> {
  await expect(page.getByRole("heading", { name: heading }).first(), "the page never rendered its own heading - auth gate, 404, or a blank render").toBeVisible({ timeout: 15000 });

  const list = page.getByRole("tablist", { name: listLabel });
  await expect(list, `no tablist named "${listLabel}" is on screen`).toBeVisible({ timeout: 15000 });

  // The "All" tab is the one control every strip is guaranteed to have, and it
  // is not a status - so it proves the strip rendered independently of any
  // claim about which statuses appear.
  await expect(list.getByRole("tab").filter({ hasText: humanStatus(FINDING_STATUS_ALL) }).first()).toBeVisible();
  expect(await list.getByRole("tab").count(), "the strip is on screen but holds no tabs").toBeGreaterThan(1);
}

/** Every status the strip is derived to offer, as a visible-or-scrollable tab. */
async function everyStatusIsReachable(page: Page, listLabel: string): Promise<void> {
  const list = page.getByRole("tablist", { name: listLabel });
  for (const id of FINDING_STATUS_TABS) {
    const tab = list.getByRole("tab").filter({ hasText: humanStatus(id) });
    // Focus, do not scroll: focusing an off-screen tab is what makes a browser
    // scroll it into view, so a successful focus IS the reachability claim.
    // scrollIntoViewIfNeeded() would do the scrolling itself and prove nothing.
    await tab.first().focus();
    await expect(tab.first(), `"${id}" is in the strip but cannot be focused`).toBeFocused();
  }
}

for (const width of WIDTHS) {
  for (const target of ROUTES) {
    const name = target.route ?? "device page";
    test(`${name} keeps every status reachable and does not overflow the body at ${width.label}`, async ({ page }) => {
      test.skip(!target.route && !deviceRoute, "the stack has no device to open, so the device-page strip cannot be checked");

      await page.setViewportSize({ width: width.width, height: width.height });
      await signIn(page);

      const route = target.route ?? deviceRoute!;
      await page.goto(`${FRONT}${route}`);

      await assertStripIsOnScreen(page, target.heading, target.listLabel);
      await everyStatusIsReachable(page, target.listLabel);

      // No body-level horizontal overflow: a strip that pushes the document
      // wider than the viewport makes the WHOLE page sideways-scrollable, which
      // is the failure mode an inner scroll region exists to prevent.
      const overflow = await page.evaluate(() => ({
        doc: document.documentElement.scrollWidth,
        win: window.innerWidth,
      }));
      expect(
        overflow.doc,
        `the document is ${overflow.doc}px wide in a ${overflow.win}px viewport - something is pushing the page sideways`,
      ).toBeLessThanOrEqual(overflow.win);
    });
  }
}

test("the tab strip scrolls horizontally rather than clipping its tail", async ({ page }) => {
  // The claim this whole task turns on: at 390px the strip is WIDER than its
  // column, and the difference is reachable by scroll. If the strip happened to
  // fit, the region would be inert and the layout claim would be vacuous, so
  // the control is asserted alongside it.
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  await page.goto(`${FRONT}/findings`);
  await assertStripIsOnScreen(page, /Findings/i, "Status");

  const geometry = await page.evaluate(() => {
    const list = document.querySelector('[role="tablist"]');
    if (!list) return null;
    // The scroll container is the nearest ancestor that actually scrolls.
    let node: HTMLElement | null = list as HTMLElement;
    while (node && node.scrollWidth <= node.clientWidth) node = node.parentElement;
    return node ? { scrollWidth: node.scrollWidth, clientWidth: node.clientWidth } : null;
  });

  expect(geometry, "no ancestor of the findings tablist scrolls horizontally at 390px").not.toBeNull();
  expect(geometry!.scrollWidth, "the scroll region is not actually overflowing, so this test proves nothing").toBeGreaterThan(geometry!.clientWidth);
});
