/**
 * FE-007 / FE-010 in a REAL browser: the actions on the console are reachable.
 *
 * COLLECTED. The previous revision was authored, merged, and never executed
 * (it was DEFERRED with a browser-install reason). Its tree-derived selectors
 * had three defects this revision fixes:
 *
 *   - `[role=columnheader]` matches only an EXPLICIT attribute. React Aria's
 *     table headers are `<th>` elements whose role is COMPUTED, so the old
 *     locator matched zero headers and "the header count matches the body"
 *     could never hold. The computed role is now asked for via getByRole.
 *   - `[role=link]` has the same problem: ordinary `<a href>` links have no
 *     role attribute. Link names are read through getByRole instead.
 *   - A disabled control's focus check read `document.activeElement.textContent`,
 *     which is the WHOLE BODY when focus stays on <body>. That "focused" string
 *     contained the control's own label, so the claim inverted. The check is
 *     now identity against the control element itself.
 *
 * Fixture data (an `e2e-*` host, one inventory finding, one posture audit) is
 * provisioned through HTTP; every absence claim has a positive control first.
 *
 * Run: npx playwright test frontend/tests/accessibility-actions.spec.ts
 */
import { test, expect, type BrowserContext, type Locator, type Page } from "@playwright/test";
import { capabilityFor } from "../components/rbac";
import { ensureConsoleFixture, login, signInBrowser, VIEWER, type ConsoleFixture } from "./support/console-fixture";

let fixture: ConsoleFixture;

test.beforeAll(async ({ request }) => {
  fixture = await ensureConsoleFixture(request);
});

/** Accessible names of every element with the given role, in DOM order. */
async function roleNames(page: Page, role: "button" | "link" | "switch"): Promise<string[]> {
  return page.getByRole(role).evaluateAll((elements) =>
    elements.map((element) => {
      const aria = element.getAttribute("aria-label");
      return (aria ?? element.textContent ?? "").replace(/\s+/g, " ").trim();
    }),
  );
}

/**
 * One action, one control.
 *
 * The defect these findings are about is NESTING: a `role=button` div from
 * HeroUI's tooltip trigger wrapped around a real `<button>`, so the page's own
 * output carried two buttons for one action. Counting controls in the rendered
 * DOM is the only place that composition is observable at all.
 */
async function nestedButtonOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const name = (el: HTMLElement) => (el.getAttribute("aria-label") ?? el.textContent ?? "").replace(/\s+/g, " ").trim();
    for (const outer of document.querySelectorAll<HTMLElement>("[role=button], button")) {
      for (const inner of outer.querySelectorAll<HTMLElement>("button, [role=button], a[href]")) {
        out.push(`${name(outer) || "<unnamed outer>"} > ${name(inner) || "<unnamed inner>"}`);
      }
    }
    return out;
  });
}

/** A fresh page already carrying the token; the cookie is shared by context. */
async function consolePage(context: BrowserContext, token: string, role: string, email: string): Promise<Page> {
  const page = await context.newPage();
  await page.addInitScript(
    ([t, r, e]) => {
      localStorage.setItem("vmr_token", t as string);
      localStorage.setItem("vmr_user", JSON.stringify({ role: r, email: e }));
    },
    [token, role, email] as [string, string, string],
  );
  // A second page in the same context starts in the background, and Chromium
  // refuses element.focus() on a background page. Keyboard/focus assertions
  // below need this page to be the active tab, not merely the current locator.
  await page.bringToFront();
  return page;
}

/**
 * React Aria's table rows own focus: calling focus() on a control inside a
 * cell is redirected to the row, so that call proves nothing about keyboard
 * reachability. A keyboard user focuses the grid cell and Tabs into its
 * control. Do exactly that, and bound the number of Tab presses so a control
 * that fell out of the tab order fails instead of passing vacuously.
 */
async function tabIntoControl(page: Page, control: Locator, maxTabs = 8): Promise<void> {
  const cell = page.locator("td").filter({ has: control }).first();
  await expect(cell, "the control has no table cell").toBeVisible();
  await cell.focus();
  for (let i = 0; i < maxTabs; i++) {
    await page.keyboard.press("Tab");
    if (await control.evaluate((el) => el === document.activeElement)) return;
  }
  throw new Error(`the control never took focus after ${maxTabs} Tab presses`);
}

const VIEWER_POSTURE_REASON = capabilityFor("Viewer", "posture_remediate").reason;

test.describe("console accessibility actions", () => {
  test("every action on the Lifecycle page is one named control, and Tab reaches it", async ({ page, context, request }) => {
    const token = await login(request);
    await signInBrowser(page, token, "SuperAdmin");
    const p = await consolePage(context, token, "SuperAdmin", "admin@vmr.local");

    await p.goto("/eol");
    await p.waitForLoadState("networkidle");

    // NON-VACUITY FIRST. An empty lifecycle table satisfies every absence
    // claim below, so the fixture is proved present before anything is
    // claimed about it.
    await expect(p.getByText(fixture.hostname).first(), "the lifecycle table did not render the fixture host").toBeVisible({
      timeout: 20_000,
    });
    expect(await p.locator('[aria-label="Lifecycle inventory"] tbody tr').count()).toBeGreaterThan(0);

    // FE-010: no control is wrapped in another control.
    expect(await nestedButtonOffenders(p), "a control is nested inside another control").toEqual([]);

    // FE-007: the last column is headed for what it holds, and the header
    // count matches the body. A header is the only thing that tells a screen
    // reader which column a control belongs to.
    const lifecycleTable = p.locator('table[aria-label="Lifecycle inventory"]');
    await expect(lifecycleTable).toBeVisible({ timeout: 20_000 });
    const headers = await lifecycleTable.getByRole("columnheader").allTextContents();
    expect(headers.map((h) => h.replace(/\s+/g, " ").trim())).not.toContain("Actions");
    expect(headers.length, "the lifecycle table rendered no column headers").toBeGreaterThan(0);
    const firstRowCells = await p
      .locator('[aria-label="Lifecycle inventory"] tbody tr')
      .first()
      .locator("td, th")
      .count();
    expect(firstRowCells, "the lifecycle header/cell contract is out of step").toBe(headers.length);

    // FE-007: the per-row links name their host, so two rows are told apart.
    const linkNames = await roleNames(p, "link");
    const findingsLinks = linkNames.filter((n) => /View (known-exploited|all) findings for/.test(n));
    const fixtureLink = `View known-exploited findings for ${fixture.hostname}`;
    expect(findingsLinks, `the lifecycle table offered no findings links for ${fixture.hostname}`).toContain(fixtureLink);
    expect(new Set(findingsLinks).size, `two rows share a link name: ${findingsLinks.join(" | ")}`).toBe(
      findingsLinks.length,
    );

    // EVERY control on the page has a name. An unnamed control is a tab stop
    // that announces nothing.
    const unnamedButtons = (await roleNames(p, "button")).filter((n) => n === "");
    expect(unnamedButtons, "a button on the lifecycle page has no accessible name").toEqual([]);

    // FE-010: real focus. Focus the host's KEV link, and read back what a
    // screen reader would be on.
    const kev = p.getByRole("link", { name: `View known-exploited findings for ${fixture.hostname}` });
    await expect(kev, "the per-host KEV link is not in the accessibility tree").toBeVisible();
    await tabIntoControl(p, kev);
    await expect(kev, "the KEV link could not be reached by Tab").toBeFocused();
    await p.close();
  });

  test("a read-only operator is told why an action is unavailable, by keyboard", async ({ page, context, request }) => {
    const token = await login(request, VIEWER);
    await signInBrowser(page, token, "Viewer", VIEWER.email);
    const p = await consolePage(context, token, "Viewer", VIEWER.email);

    // The lifecycle page is itself gated to Analyst+ (view_lifecycle), so a
    // Viewer is redirected before its controls exist. The findings queue is
    // visible to every role and its row actions are the reachable read-only
    // branch: Triage/Remediate are disabled, each with one named "why" stop.
    await p.goto(`/findings?q=${encodeURIComponent(fixture.findings[0].cveId)}`);
    await p.waitForLoadState("networkidle");

    await expect(
      p.locator('table[aria-label="Findings"]').getByText(fixture.findings[0].cveId, { exact: false }).first(),
      "the findings queue rendered no fixture finding for the read-only role",
    ).toBeVisible({ timeout: 20_000 });

    // The default grouped view has no row actions until a group is expanded;
    // the flat view is where a row's Triage control exists.
    const viewTabs = p.getByRole("tablist", { name: "Table view" });
    await expect(viewTabs).toBeVisible({ timeout: 20_000 });
    await viewTabs.getByRole("tab", { name: "All", exact: true }).click();

    // POSITIVE CONTROL, before the absence/focus claim: the unavailable action
    // is really on the page, and really disabled.
    const triage = p.getByRole("button", { name: /^Triage CVE-\d{4}-\d+/ }).first();
    await expect(triage, "the read-only findings queue offered no triage control").toBeVisible();
    await expect(triage, "the read-only triage control is not actually disabled").toBeDisabled();

    // THE CLAIM: a disabled control leaves the tab order. Identity, not body
    // text - the old `activeElement.textContent` read the whole page and found
    // the control's own label there.
    await triage.focus();
    expect(await triage.evaluate((el) => el === document.activeElement), "a disabled control took keyboard focus").toBe(
      false,
    );

    // …and the explanation takes its place, with a NAME, and it opens.
    const why = p.getByRole("button", { name: /^Why Triage .* is unavailable$/ }).first();
    await expect(why, "the read-only row has no named explanation for its triage action").toBeVisible();
    await tabIntoControl(p, why);
    await expect(why, "the explanation target could not be reached by Tab").toBeFocused();
    await expect(p.getByRole("tooltip").first(), "focusing the explanation opened no tooltip").toBeVisible();

    // The posture page IS visible to a Viewer; its refusal is the capability
    // table's exact sentence, not a hand-typed "requires Operator+".
    await p.goto("/posture");
    await p.waitForLoadState("networkidle");
    await expect(p.getByText(fixture.hostname).first(), "the posture page rendered no fixture host").toBeVisible({
      timeout: 20_000,
    });
    expect(VIEWER_POSTURE_REASON).toMatch(/^Posture remediation:/);
    await expect(p.getByText(VIEWER_POSTURE_REASON).first(), "the read-only posture page does not state the real refusal").toBeVisible();
    await p.close();
  });

  test("the Settings switches are one Tab stop each, and a disabled one is explained", async ({ page, context, request }) => {
    const token = await login(request);
    await signInBrowser(page, token, "SuperAdmin");
    const p = await consolePage(context, token, "SuperAdmin", "admin@vmr.local");

    await p.goto("/settings");
    await p.waitForLoadState("networkidle");

    await expect(p.getByText("Auto-remediation", { exact: true }).first(), "settings painted no auto-remediation row").toBeVisible();
    await expect(p.getByRole("heading", { name: /^Settings$/i })).toBeVisible();

    // FE-010: the switch used to sit inside a role=button Tooltip.Trigger, so
    // one setting was two tab stops and one of them activated nothing.
    const sw = p.getByRole("switch", { name: "Auto-remediation" }).first();
    await expect(sw, "settings painted no auto-remediation switch").toBeVisible();
    expect(await nestedButtonOffenders(p), "a settings control is nested inside another control").toEqual([]);

    const switches = await roleNames(p, "switch");
    expect(switches.length, "settings painted no switches").toBeGreaterThan(0);
    expect(new Set(switches).size, `two settings share a switch name: ${switches.join(" | ")}`).toBe(switches.length);
    await p.close();
  });

  test("the findings queue names the finding behind every row action", async ({ page, context, request }) => {
    const token = await login(request);
    await signInBrowser(page, token, "SuperAdmin");
    const p = await consolePage(context, token, "SuperAdmin", "admin@vmr.local");

    await p.goto(`/findings?q=${encodeURIComponent(fixture.findings[0].cveId)}`);
    await p.waitForLoadState("networkidle");

    // The default grouped view shows package groups, not findings, so the row
    // actions only exist in the flat view. The old spec asserted row actions
    // against the grouped table and could never have passed.
    const viewTabs = p.getByRole("tablist", { name: "Table view" });
    await expect(viewTabs).toBeVisible({ timeout: 20_000 });
    await viewTabs.getByRole("tab", { name: "All", exact: true }).click();

    await expect(
      p.locator('table[aria-label="Findings"]').getByText(fixture.findings[0].cveId, { exact: false }).first(),
      "the findings queue rendered no fixture finding",
    ).toBeVisible({ timeout: 20_000 });
    expect(await p.locator("tbody tr").count()).toBeGreaterThan(0);

    expect(await nestedButtonOffenders(p), "a findings row action is nested inside another control").toEqual([]);

    // FE-010: a row action names the finding it acts on. "Remediate" repeated
    // for every row is an announcement that identifies nothing.
    const actionButtons = (await roleNames(p, "button")).filter((n) => /^(Triage |Remediate |Evidence for )/.test(n));
    expect(actionButtons.length, "the findings queue offered no row actions to name").toBeGreaterThan(0);
    for (const name of actionButtons) {
      expect(name, `row action "${name}" names no CVE`).toMatch(/CVE-\d{4}-\d+/);
    }
    expect(new Set(actionButtons).size, `two row actions share a name: ${actionButtons.join(" | ")}`).toBe(
      actionButtons.length,
    );

    const unnamed = (await roleNames(p, "button")).filter((n) => n === "");
    expect(unnamed, "a button in the findings queue has no accessible name").toEqual([]);
    await p.close();
  });
});
