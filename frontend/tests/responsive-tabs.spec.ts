/**
 * The status tab strips at phone, tablet and desktop widths — collected, in a
 * real browser.
 *
 * The expectations are DERIVED, not typed: the status ids come from
 * `frontend/lib/finding-status.ts` (the same module the pages render from) and
 * the labels from `components/format`. The retired plan example used
 * "Cancelled" on a findings strip (a RemediationTask status) and a made-up
 * `dev-a` id; neither exists here, and copying it would fail a correct page.
 *
 * Every case has a POSITIVE CONTROL first (`assertStripIsOnScreen`): the page
 * heading, the named tablist and its "All" tab must be on screen before any
 * reachability or overflow claim is made. An empty page cannot satisfy the
 * test by rendering no strip.
 *
 * Run: npx playwright test frontend/tests/responsive-tabs.spec.ts
 */
import { test, expect, type Page } from "@playwright/test";
import { FINDING_STATUS_ALL, FINDING_STATUS_TABS } from "../lib/finding-status";
import { REMEDIATION_STATUSES } from "../lib/remediations-query";
import { humanStatus } from "../components/format";
import { ensureConsoleFixture, signInBrowser, type ConsoleFixture } from "./support/console-fixture";

const WIDTHS = [
  { label: "390px phone", width: 390, height: 844 },
  { label: "768px tablet", width: 768, height: 1024 },
  { label: "1440px desktop", width: 1440, height: 900 },
];

let fixture: ConsoleFixture;

test.beforeAll(async ({ request }) => {
  fixture = await ensureConsoleFixture(request);
  expect(fixture.token, "the live stack did not accept the seeded login").not.toBe("");
});

/** Sign the browser in the way the console does: localStorage AND cookie. */
async function signIn(page: Page): Promise<void> {
  await signInBrowser(page, fixture.token);
}

/**
 * THE POSITIVE CONTROL.
 *
 * "No status is missing" is satisfied by a page that rendered no strip at all,
 * so nothing below may claim anything until this has established: the page
 * heading is on screen (we are not looking at the auth gate or a 404), the
 * tablist with this aria-label EXISTS, and it holds at least the "All" tab and
 * one real status tab.
 */
async function assertStripIsOnScreen(page: Page, heading: RegExp, listLabel: string): Promise<void> {
  await expect(
    page.getByRole("heading", { name: heading }).first(),
    "the page never rendered its own heading - auth gate, 404, or a blank render",
  ).toBeVisible({ timeout: 20_000 });

  const list = page.getByRole("tablist", { name: listLabel });
  await expect(list, `no tablist named "${listLabel}" is on screen`).toBeVisible({ timeout: 20_000 });

  await expect(list.getByRole("tab").filter({ hasText: humanStatus(FINDING_STATUS_ALL) }).first()).toBeVisible();
  expect(await list.getByRole("tab").count(), "the strip is on screen but holds no tabs").toBeGreaterThan(1);
}

/** Every status the strip is derived to offer, as a focusable tab. */
async function everyStatusIsReachable(page: Page, listLabel: string, statuses: readonly string[]): Promise<void> {
  const list = page.getByRole("tablist", { name: listLabel });
  for (const id of statuses) {
    const tab = list.getByRole("tab").filter({ hasText: humanStatus(id) });
    // Focus, do not scroll: focusing an off-screen tab is what makes a browser
    // scroll it into view, so a successful focus IS the reachability claim.
    // scrollIntoViewIfNeeded() would do the scrolling itself and prove nothing.
    await tab.first().focus();
    await expect(tab.first(), `"${id}" is in the strip but cannot be focused`).toBeFocused();
  }
}

const ROUTES = [
  { name: "findings", route: () => "/findings", listLabel: "Status", heading: /^Findings$/i, statuses: FINDING_STATUS_TABS },
  // The remediations strip offers REMEDIATION_STATUSES, not finding statuses:
  // iterating FINDING_STATUS_TABS here waited forever for an "Open" tab that
  // correctly does not exist on that page.
  {
    name: "remediations",
    route: () => "/remediations",
    listLabel: "Status filter",
    heading: /^Remediations$/i,
    statuses: REMEDIATION_STATUSES.filter((s) => s !== "All"),
  },
  {
    name: "device detail",
    route: () => `/devices/${fixture.deviceId}`,
    listLabel: "Status",
    heading: /^Device details$/i,
    statuses: FINDING_STATUS_TABS,
  },
];

test.describe("status strips stay reachable without widening the page", () => {
  test.beforeEach(async ({ page }) => {
    await signIn(page);
  });

  for (const width of WIDTHS) {
    for (const target of ROUTES) {
      test(`${target.name} at ${width.label} keeps every status reachable and does not overflow`, async ({ page }) => {
        await page.setViewportSize({ width: width.width, height: width.height });
        await page.goto(target.route());

        await assertStripIsOnScreen(page, target.heading, target.listLabel);
        await everyStatusIsReachable(page, target.listLabel, target.statuses);

        // No body-level horizontal overflow: a strip that pushes the document
        // wider than the viewport makes the WHOLE page sideways-scrollable,
        // which is the failure mode an inner scroll region exists to prevent.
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
});

test("the tab strip scrolls horizontally rather than clipping its tail", async ({ page }) => {
  // The claim this whole task turns on: at 390px the strip is WIDER than its
  // column, and the difference is reachable by scroll. If the strip happened to
  // fit, the region would be inert and the layout claim would be vacuous, so
  // the control is asserted alongside it.
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  await page.goto("/findings");
  await assertStripIsOnScreen(page, /^Findings$/i, "Status");

  const geometry = await page.evaluate(() => {
    const list = document.querySelector('[role="tablist"]');
    if (!list) return null;
    // The scroll container is the nearest ancestor that actually scrolls.
    let node: HTMLElement | null = list as HTMLElement;
    while (node && node.scrollWidth <= node.clientWidth) node = node.parentElement;
    return node ? { scrollWidth: node.scrollWidth, clientWidth: node.clientWidth } : null;
  });

  expect(geometry, "no ancestor of the findings tablist scrolls horizontally at 390px").not.toBeNull();
  expect(
    geometry!.scrollWidth,
    "the scroll region is not actually overflowing, so this test proves nothing",
  ).toBeGreaterThan(geometry!.clientWidth);
});
