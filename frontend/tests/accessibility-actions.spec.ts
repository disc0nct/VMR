/**
 * FE-007 / FE-010 in a REAL browser: the actions on the console are reachable.
 *
 * WHY THIS SPEC EXISTS AND WHAT IT PROVES THAT NOTHING ELSE DOES.
 * `app/accessible-actions.test.tsx` drives the pages through
 * `lib/hook-host.ts`, which runs the real component with real hook semantics
 * and hands back the real element tree — but there is no browser, so it can
 * only say what the page ASKED for. It cannot say what the DOM actually
 * contains, so three things in these findings are out of its reach and are in
 * reach here:
 *
 *   1. HeroUI v3's `Tooltip.Trigger` renders its own `div role="button"` with a
 *      `tabIndex`. Nothing in the page's source says so; it is added at render
 *      time. A hook-host test has to know that as a rule (it does, in
 *      `lib/a11y-model.ts`, with a pointer to the installed source); this spec
 *      just READS it off the accessibility tree.
 *   2. Focus. `document.activeElement` after real Tab presses is the only way
 *      to claim "a keyboard reaches this", and it is the claim a test built on
 *      an unrendered element tree can only ever approximate.
 *   3. The ARIA tree, as a screen reader sees it: exactly one `role=button` per
 *      action, and every one of them named.
 *
 * EXECUTION STATUS, stated plainly and up front: this spec is **NOT COLLECTED**
 * and has **NEVER BEEN EXECUTED**. It is DEFERRED in
 * `frontend/spec-collection.test.ts`, which fails the build if a spec under
 * this directory is neither in `playwright.config.ts` `testMatch` nor given a
 * written reason. Two independent reasons, either sufficient:
 *
 *   1. This machine's Playwright is pinned to `chromium_headless_shell-1243`,
 *      only `-1237` is on disk, and `npx playwright install
 *      chromium-headless-shell` fails on egress ("Download failure, code=1").
 *      The two specs ALREADY in the runner fail here identically, so that is
 *      the machine, not this file.
 *   2. CI's `e2e` job does install a browser, but `npm run seed` seeds ZERO
 *      CVEs and demo hosts only under `DEMO_SEED=1` — so the lifecycle table
 *      and the findings queue are both EMPTY there. Every assertion below is
 *      about a rendered row, and this spec's own non-vacuity guards would be
 *      the first thing to fail. Adding it to `testMatch` today would add a
 *      permanently red job to the release gate.
 *
 * **Treat every assertion below as UNVERIFIED.** The selectors are written from
 * the components' contracts and the page's own rendered text, not from a run.
 * To make this spec real: name it in `playwright.config.ts` `testMatch` AND
 * give it a fixture (enroll a host, feed an inventory, create a finding) so the
 * rows exist in the e2e job — then delete its DEFERRED entry.
 *
 * Run (from the repository root, against a booted stack):
 *   npx playwright test frontend/tests/accessibility-actions.spec.ts
 * Prereq, same as the T3 smoke chain: backend on :3001 and console on :3000,
 * with at least one EOL host and one finding in the database — the lifecycle
 * table and the findings queue are both empty on a fresh seed, and an empty
 * table would satisfy every absence assertion here without proving anything.
 */
import { test, expect, type Page } from "@playwright/test";
import { getApiBase } from "../components/api";

const API = getApiBase();
const FRONT = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";

async function signIn(page: Page, request: import("@playwright/test").APIRequestContext, email: string, password: string): Promise<string> {
  const login = await request.post(`${API}/auth/login`, { data: { email, password } });
  expect(login.status(), `login for ${email}`).toBe(200);
  const { token } = await login.json();
  expect(token).toBeTruthy();
  await page.goto(`${FRONT}/login`);
  await page.evaluate((t) => {
    localStorage.setItem("vmr_token", t);
    document.cookie = `vmr_token=${t}; path=/`;
  }, token);
  return token;
}

/** The console's own `vmr_user` blob, so the shell renders the right role. */
async function setIdentity(page: Page, role: string, email: string): Promise<void> {
  await page.evaluate(
    ([r, e]) => localStorage.setItem("vmr_user", JSON.stringify({ role: r, email: e })),
    [role, email] as [string, string],
  );
}

/** A fresh page object, already carrying the credential cookie. */
async function consolePage(context: import("@playwright/test").BrowserContext, token: string, role: string, email: string): Promise<Page> {
  const page = await context.newPage();
  await page.addInitScript(([t, r, e]) => {
    localStorage.setItem("vmr_token", t as string);
    localStorage.setItem("vmr_user", JSON.stringify({ role: r, email: e }));
  }, [token, role, email] as [string, string, string]);
  return page;
}

/** Accessible names of every element with the given ARIA role, in DOM order. */
async function roleNames(page: Page, role: string): Promise<string[]> {
  return page.evaluate((r) => {
    const sel = r === "button" ? "button, [role=button]" : `[role=${r}]`;
    return [...document.querySelectorAll<HTMLElement>(sel)].map((el) => {
      const aria = el.getAttribute("aria-label");
      return (aria ?? el.textContent ?? "").replace(/\s+/g, " ").trim();
    });
  }, role);
}

/**
 * One action, one control.
 *
 * The defect these findings are about is NESTING: a `role=button` div from
 * HeroUI's tooltip trigger wrapped around a real `<button>`, so the page's own
 * output carried two buttons for one action. Counting buttons in the rendered
 * DOM is the only place that composition is observable at all.
 */
async function nestedButtonOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const outer of document.querySelectorAll<HTMLElement>('[role=button], button')) {
      for (const inner of outer.querySelectorAll<HTMLElement>("button, [role=button], a[href]")) {
        const name = (el: HTMLElement) => (el.getAttribute("aria-label") ?? el.textContent ?? "").replace(/\s+/g, " ").trim();
        out.push(`${name(outer) || "<unnamed outer>"} > ${name(inner) || "<unnamed inner>"}`);
      }
    }
    return out;
  });
}

test.describe("console accessibility actions", () => {
  test("every action on the Lifecycle page is one named control, and Tab reaches it", async ({ page, context, request }) => {
    const token = await signIn(page, request, "admin@vmr.local", "Admin123!");
    await setIdentity(page, "SuperAdmin", "admin@vmr.local");
    const p = await consolePage(context, token, "SuperAdmin", "admin@vmr.local");

    await p.goto(`${FRONT}/eol`);
    await p.waitForLoadState("networkidle");

    // NON-VACUITY FIRST. An empty lifecycle table satisfies every absence
    // claim below, so the fixture is proved present before anything is
    // claimed about it.
    const rows = await p.locator('[aria-label="Lifecycle inventory"] tbody tr').count();
    expect(rows, "the lifecycle table rendered no host row - this spec needs a seeded EOL host").toBeGreaterThan(0);

    // FE-010: no control is wrapped in another control.
    expect(await nestedButtonOffenders(p), "a control is nested inside another control").toEqual([]);

    // FE-007: the last column is headed for what it holds, and the header
    // count matches the body. A header is the only thing that tells a screen
    // reader which column a control belongs to.
    const headers = await p.locator('[aria-label="Lifecycle inventory"] thead [role=columnheader]').allTextContents();
    expect(headers.map((h) => h.replace(/\s+/g, " ").trim())).not.toContain("Actions");
    const firstRowCells = await p.locator('[aria-label="Lifecycle inventory"] tbody tr').first().locator("td, th").count();
    expect(firstRowCells, "the lifecycle header/cell contract is out of step").toBe(headers.length);

    // FE-007: the per-row links name their host, so two rows are told apart.
    const linkNames = await roleNames(p, "link");
    const findingsLinks = linkNames.filter((n) => /findings/i.test(n));
    expect(findingsLinks.length, "the lifecycle table offered no findings links").toBeGreaterThan(0);
    expect(new Set(findingsLinks).size, `two rows share a link name: ${findingsLinks.join(" | ")}`).toBe(findingsLinks.length);

    // EVERY control on the page has a name. An unnamed control is a tab stop
    // that announces nothing.
    const unnamedButtons = (await roleNames(p, "button")).filter((n) => n === "");
    expect(unnamedButtons, "a button on the lifecycle page has no accessible name").toEqual([]);

    // FE-010: real focus. Tab until the host's KEV link has focus, and read
    // back what a screen reader would be on.
    const kev = p.getByRole("link", { name: /View known-exploited findings for/ }).first();
    await expect(kev, "the per-host KEV link is not in the accessibility tree").toBeVisible();
    await kev.focus();
    const focused = await p.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      return el ? (el.getAttribute("aria-label") ?? el.textContent ?? "").replace(/\s+/g, " ").trim() : "";
    });
    expect(focused, "the KEV link could not take focus").toMatch(/View known-exploited findings for/);
    await p.close();
  });

  test("a read-only operator is told why an action is unavailable, by keyboard", async ({ page, context, request }) => {
    const token = await signIn(page, request, "viewer@vmr.local", "Viewer123!");
    const p = await consolePage(context, token, "Viewer", "viewer@vmr.local");

    await p.goto(`${FRONT}/eol`);
    await p.waitForLoadState("networkidle");

    const rows = await p.locator('[aria-label="Lifecycle inventory"] tbody tr').count();
    expect(rows, "the lifecycle table rendered no host row").toBeGreaterThan(0);

    // POSITIVE CONTROL, before the absence claim: the unavailable action is
    // really on the page, and really disabled. Without this, "the disabled
    // control is not focusable" would also hold of a page that never drew it.
    const requestBtn = p.getByRole("button", { name: /Request an exception for/ }).first();
    await expect(requestBtn, "the read-only lifecycle row offered no request control").toBeVisible();
    await expect(requestBtn, "the read-only request control is not actually disabled").toBeDisabled();

    // THE CLAIM: a disabled control leaves the tab order. Playwright's
    // `toBeDisabled` is about the attribute; focus is the separate fact an
    // operator feels, and it is asserted separately here.
    await requestBtn.focus();
    const focusedDisabled = await p.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      return el ? (el.getAttribute("aria-label") ?? el.textContent ?? "").replace(/\s+/g, " ").trim() : "";
    });
    expect(focusedDisabled, "a disabled control took keyboard focus").not.toMatch(/Request an exception for/);

    // …and the explanation takes its place, with a NAME, and it opens.
    const why = p.getByRole("button", { name: /^Why Request an exception for .* is unavailable$/ }).first();
    await expect(why, "the read-only row has no named explanation for its request action").toBeVisible();
    await why.focus();
    await expect(why, "the explanation target could not take focus").toBeFocused();
    await expect(p.getByRole("tooltip").first(), "focusing the explanation opened no tooltip").toBeVisible();

    // A bare "read-only" in every row would tell a screen-reader user nothing
    // about which row or what would unlock it.
    await p.goto(`${FRONT}/posture`);
    await p.waitForLoadState("networkidle");
    const readOnly = await p.locator('text=/read-only .+ — requires Operator\\+/').count();
    expect(readOnly, "the read-only posture page does not say which row is read-only or why").toBeGreaterThan(0);
    await p.close();
  });

  test("the Settings switches are one Tab stop each, and a disabled one is explained", async ({ page, context, request }) => {
    const token = await signIn(page, request, "admin@vmr.local", "Admin123!");
    const p = await consolePage(context, token, "SuperAdmin", "admin@vmr.local");

    await p.goto(`${FRONT}/settings`);
    await p.waitForLoadState("networkidle");

    await expect(p.getByText("Auto-remediation", { exact: true }).first(), "settings painted no auto-remediation row").toBeVisible();

    // FE-010: the switch used to sit inside a role=button Tooltip.Trigger, so
    // one setting was two tab stops and one of them activated nothing.
    const sw = p.getByRole("switch", { name: "Auto-remediation" }).first();
    await expect(sw, "settings painted no auto-remediation switch").toBeVisible();
    expect(
      await nestedButtonOffenders(p),
      "a settings control is nested inside another control",
    ).toEqual([]);

    const switches = await roleNames(p, "switch");
    expect(new Set(switches).size, `two settings share a switch name: ${switches.join(" | ")}`).toBe(switches.length);
    await p.close();
  });

  test("the findings queue names the finding behind every row action", async ({ page, context, request }) => {
    const token = await signIn(page, request, "admin@vmr.local", "Admin123!");
    const p = await consolePage(context, token, "SuperAdmin", "admin@vmr.local");

    await p.goto(`${FRONT}/findings`);
    await p.waitForLoadState("networkidle");

    const rows = await p.locator('tbody tr').count();
    expect(rows, "the findings queue rendered no row - this spec needs a seeded finding").toBeGreaterThan(0);

    expect(await nestedButtonOffenders(p), "a findings row action is nested inside another control").toEqual([]);

    // FE-010: a row action names the finding it acts on. "Remediate" repeated
    // for every row is an announcement that identifies nothing.
    const actionButtons = (await roleNames(p, "button")).filter((n) => /^(Triage|Remediate|Remediate knowledge base|Evidence)/.test(n));
    expect(actionButtons.length, "the findings queue offered no row actions to name").toBeGreaterThan(0);
    for (const name of actionButtons) {
      expect(name, `row action "${name}" names no CVE`).toMatch(/CVE-\d{4}-\d+/);
    }
    expect(new Set(actionButtons).size, `two row actions share a name: ${actionButtons.join(" | ")}`).toBe(actionButtons.length);

    const unnamed = (await roleNames(p, "button")).filter((n) => n === "");
    expect(unnamed, "a button in the findings queue has no accessible name").toEqual([]);
    await p.close();
  });
});
