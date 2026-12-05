/**
 * WCAG 2 A/AA sweep over the six console surfaces this campaign touched:
 * findings, remediations, device detail, posture, settings and status.
 *
 * The axe integration has a PLANTED-VIOLATION self-test. Without it, a
 * misconfigured runner that returns no results would report every page as
 * clean; `image-alt` on a planted page proves the analyzer really runs and
 * really reports a WCAG A failure.
 *
 * Every page test also has a POSITIVE CONTROL for the data it audits: the
 * fixture host/CVE/task must be on screen first. "No violations" on a blank
 * page is the same result as "no violations" on a good page, and only the
 * control tells them apart.
 *
 * Run: npx playwright test frontend/tests/console-a11y.spec.ts
 */
import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import {
  ensureConsoleFixture,
  createOrReuseRemediation,
  signInBrowser,
  type ConsoleFixture,
  type RemediationFixture,
} from "./support/console-fixture";

/** WCAG 2.0 and 2.1, level A and AA — the Console accessibility commitment. */
const WCAG_2_A_AA = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] as const;

let fixture: ConsoleFixture;
let remediation: RemediationFixture;

async function expectNoWcagViolations(page: Page, surface: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags([...WCAG_2_A_AA]).analyze();
  const violations = results.violations.map((violation) => ({
    id: violation.id,
    impact: violation.impact,
    help: violation.help,
    nodes: violation.nodes.map((node) => ({
      target: node.target.join(" "),
      summary: node.failureSummary,
    })),
  }));
  expect(
    violations,
    `${surface} has WCAG 2 A/AA violations:\n${JSON.stringify(violations, null, 2)}`,
  ).toEqual([]);
}

test("the axe runner reports a planted WCAG A violation", async ({ page }) => {
  await page.setContent(`<!doctype html>
    <html lang="en">
      <head><title>Planted violation</title></head>
      <body>
        <main>
          <h1>Planted violation</h1>
          <img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7">
        </main>
      </body>
    </html>`);
  const results = await new AxeBuilder({ page }).withTags([...WCAG_2_A_AA]).analyze();
  const ids = results.violations.map((violation) => violation.id);
  expect(ids, "axe did not report the planted image-alt violation").toContain("image-alt");

  // The other half of the control: fix the planted defect and the same scan
  // must stop reporting it. A constant "image-alt" answer would pass the line
  // above while proving nothing about the analyzer.
  await page.evaluate(() => document.querySelector("img")?.setAttribute("alt", "decorative"));
  const repaired = await new AxeBuilder({ page }).withTags([...WCAG_2_A_AA]).analyze();
  expect(
    repaired.violations.map((violation) => violation.id),
    "axe kept reporting image-alt after the image was given an alt",
  ).not.toContain("image-alt");
});

test.describe("console WCAG 2 A/AA", () => {
  test.beforeAll(async ({ request }) => {
    fixture = await ensureConsoleFixture(request);
    // Use the second fixture finding: the smoke test owns the first, and two
    // specs must not race for the same finding's single open task.
    remediation = await createOrReuseRemediation(request, fixture, 1);
  });

  test.beforeEach(async ({ page }) => {
    await signInBrowser(page, fixture.token);
  });

  test("findings queue", async ({ page }) => {
    await page.goto(`/findings?q=${encodeURIComponent(fixture.findings[0].cveId)}`);
    await expect(page.getByRole("heading", { name: /^Findings$/i })).toBeVisible({ timeout: 20_000 });
    await expect(
      page.locator('table[aria-label="Findings"]').getByText(fixture.findings[0].cveId).first(),
      "the findings table did not render the fixture finding",
    ).toBeVisible({ timeout: 20_000 });
    await expectNoWcagViolations(page, "findings");
  });

  test("remediation queue", async ({ page }) => {
    await page.goto("/remediations");
    await expect(page.getByRole("heading", { name: /^Remediations$/i })).toBeVisible({ timeout: 20_000 });
    await expect(
      page.locator('table[aria-label="Remediation tasks"]'),
      "the remediation queue rendered no task table",
    ).toBeVisible({ timeout: 20_000 });
    await expect(
      page.getByText(remediation.pkg, { exact: false }).first(),
      "the remediation queue rendered no fixture task",
    ).toBeVisible({ timeout: 20_000 });
    await expectNoWcagViolations(page, "remediations");
  });

  test("device detail", async ({ page }) => {
    await page.goto(`/devices/${fixture.deviceId}`);
    await expect(page.getByRole("heading", { name: /^Device details$/i })).toBeVisible({ timeout: 20_000 });
    // Installed software is collapsed by default; open it before claiming the
    // fixture inventory is on screen.
    // Two cards have a "Show all" toggle; installed software is the first.
    await page.getByRole("button", { name: /^Show all$/ }).first().click();
    await expect(
      page.getByText("vmr-e2e-lib", { exact: false }).first(),
      "the device page did not render the fixture software inventory",
    ).toBeVisible({ timeout: 20_000 });
    await expectNoWcagViolations(page, "device detail");
  });

  test("posture", async ({ page }) => {
    await page.goto("/posture");
    await expect(page.getByRole("heading", { name: /^Posture$/i })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText(fixture.hostname).first(), "the posture page rendered no fixture host").toBeVisible({
      timeout: 20_000,
    });
    await expectNoWcagViolations(page, "posture");
  });

  test("settings", async ({ page }) => {
    await page.goto("/settings");
    await expect(page.getByRole("heading", { name: /^Settings$/i })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole("switch", { name: "Auto-remediation" })).toBeVisible({ timeout: 20_000 });
    await expectNoWcagViolations(page, "settings");
  });

  test("status", async ({ page }) => {
    await page.goto("/status");
    await expect(page.getByRole("heading", { name: /^Status$/i })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("Pending ingest jobs").first(), "the status page painted no telemetry metric").toBeVisible({
      timeout: 20_000,
    });
    await expectNoWcagViolations(page, "status");
  });
});
