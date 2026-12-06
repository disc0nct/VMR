/**
 * Ask AI floating assistant — collected real-browser smoke.
 *
 * The provider is the backend's guarded in-process fixture. This spec never
 * needs a provider credential and fails if the console tries to contact one:
 * every browser request must be either the console origin or the VMR API origin.
 *
 * A device and finding are created through the authenticated API because the
 * normal seed contains zero CVEs. The device delete cascades the finding. The
 * seeded Analyst's fixture credential and tenant AI settings are restored in
 * finally. The principal is never deleted: AuditEvent.actorId is part of the
 * immutable hash payload, so deleting an actor would rewrite chain history.
 */
import { test, expect, type APIRequestContext, type BrowserContext, type Page } from "@playwright/test";
import { getApiBase } from "../components/api";
import { requireCleanFixtureCredential, runCleanup, saveFixtureCredential, type CleanupOperation } from "./ai-panel.helpers";

const API = getApiBase();
const API_ORIGIN = new URL(API).origin;
const FRONT = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";
const FRONT_ORIGIN = new URL(FRONT).origin;
const ADMIN = { email: "admin@vmr.local", password: "Admin123!" };
const ANALYST = { email: "analyst@vmr.local", password: "Analyst123!" };
const OPERATOR = { email: "operator@vmr.local", password: "Operator123!" };
const FIXTURE_KEY = "sk-ai-panel-personal-9876";
const PROVIDER_ERROR_SECRET = "sk-fixture-provider-secret-1234567890";
const FINDING_QUICK_STARTS = [
  "Summarize this finding",
  "Explain the remediation options",
  "What should I verify before closing this?",
] as const;

const DEVICE_QUICK_STARTS = [
  "Summarize this device",
  "Explain patch priorities",
  "What should I check before remediation?",
] as const;

type CreatedFixture = {
  deviceId?: string;
  cve: string;
  findingId?: string;
};

function auth(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}` };
}

async function login(request: APIRequestContext, email: string, password: string): Promise<string> {
  const response = await request.post(`${API}/auth/login`, { data: { email, password } });
  expect(response.status(), `login for ${email}`).toBe(200);
  const body = await response.json();
  expect(body.token).toBeTruthy();
  return body.token as string;
}

/** Plant the same localStorage/cookie credential used by the existing E2E smokes. */
async function signInPage(page: Page, token: string, email: string, role: string): Promise<void> {
  await page.goto(`${FRONT}/login`);
  await page.evaluate(([value, userEmail, userRole]) => {
    localStorage.setItem("vmr_token", value);
    localStorage.setItem("vmr_user", JSON.stringify({ email: userEmail, role: userRole }));
    document.cookie = `vmr_token=${value}; path=/`;
  }, [token, email, role] as [string, string, string]);
  await page.reload();
}

async function createFindingFixture(
  request: APIRequestContext,
  adminToken: string,
  created: CreatedFixture,
): Promise<void> {
  const deviceResponse = await request.post(`${API}/devices`, {
    headers: auth(adminToken),
    data: {
      hostname: `ai-panel-${created.cve.toLowerCase()}`,
      os: "Debian",
      osVersion: "12",
      arch: "x64",
      criticality: 1,
      group: "ai-panel-fixture",
    },
  });
  expect(deviceResponse.status(), "fixture device creation").toBe(201);
  created.deviceId = (await deviceResponse.json()).device.id as string;

  const inventory = await request.post(`${API}/devices/${created.deviceId}/inventory`, {
    headers: auth(adminToken),
    data: {
      os: "Debian",
      osVersion: "12",
      collectors: {
        software: [{ name: "fixture-package", version: "1.0.0", vendor: "debian" }],
        trivy: [{
          cve: created.cve,
          pkg: "fixture-package",
          installed: "1.0.0",
          fixed: "2.0.0",
          cvss: 7.5,
          severity: "HIGH",
          title: "AI panel fixture finding",
          description: "Synthetic finding created only for the collected Ask AI browser smoke.",
        }],
      },
    },
  });
  expect([200, 202], "fixture inventory ingest").toContain(inventory.status());
  if (inventory.status() === 202) {
    const accepted = await inventory.json();
    expect(accepted.jobId).toBeTruthy();
    await expect.poll(async () => {
      const status = await request.get(`${API}/devices/ingest/${encodeURIComponent(accepted.jobId)}`, {
        headers: auth(adminToken),
      });
      expect(status.status()).toBe(200);
      return (await status.json()).job.status as string;
    }, { timeout: 30_000, message: "fixture inventory ingest did not complete" }).toBe("done");
  }

  const findings = await request.get(`${API}/findings?deviceId=${encodeURIComponent(created.deviceId)}&limit=20`, {
    headers: auth(adminToken),
  });
  expect(findings.status()).toBe(200);
  const rows = (await findings.json()).findings as Array<{ id: string; vulnerability?: { cveId?: string } }>;
  const finding = rows.find((row) => row.vulnerability?.cveId === created.cve);
  expect(finding, "inventory produced no matching finding").toBeTruthy();
  created.findingId = finding!.id;
}

async function clearFixturePricing(request: APIRequestContext, adminToken: string): Promise<void> {
  const removed = await request.delete(`${API}/ai/pricing`, {
    headers: auth(adminToken),
    data: { provider: "openai", model: "fixture-chat-small" },
  });
  expect(removed.status(), "clear fixture AI pricing").toBe(204);
}

async function deleteFixtureCredential(request: APIRequestContext, ownerToken: string): Promise<void> {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const removed = await request.delete(`${API}/ai/credentials/me`, { headers: auth(ownerToken) });
    if (removed.status() === 204) return;
    if (removed.status() === 429) {
      const retryAfter = Number(removed.headers()["retry-after"] ?? "5");
      await new Promise((resolve) => setTimeout(resolve, Math.max(1, Math.min(retryAfter, 30)) * 1000));
      continue;
    }
    expect(removed.status()).toBe(204);
    return;
  }
  throw new Error("fixture credential deletion remained rate-limited");
}

async function listOwnedThreads(
  request: APIRequestContext,
  ownerToken: string,
): Promise<Array<{ id: string; title: string }>> {
  const threads: Array<{ id: string; title: string }> = [];
  let cursor: string | null = null;
  do {
    const listed = await request.get(
      `${API}/ai/threads${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`,
      { headers: auth(ownerToken) },
    );
    expect(listed.status(), "list owner fixture threads").toBe(200);
    const page = await listed.json() as {
      threads: Array<{ id: string; title: string }>;
      nextCursor: string | null;
    };
    threads.push(...page.threads);
    cursor = page.nextCursor;
  } while (cursor);
  return threads;
}

async function deleteTrackedThreads(
  request: APIRequestContext,
  ownerToken: string,
  threadIds: Set<string>,
  titleNeedle?: string,
): Promise<void> {
  if (titleNeedle) {
    for (const thread of await listOwnedThreads(request, ownerToken)) {
      if (thread.title.includes(titleNeedle)) threadIds.add(thread.id);
    }
  }

  for (const id of [...threadIds]) {
    const removed = await request.delete(`${API}/ai/threads/${encodeURIComponent(id)}`, {
      headers: auth(ownerToken),
    });
    expect([204, 404], `delete tracked thread ${id}`).toContain(removed.status());
    if (removed.status() === 204) threadIds.delete(id);
  }

  if (titleNeedle) {
    const remaining = await listOwnedThreads(request, ownerToken);
    expect(
      remaining.filter((thread) => thread.title.includes(titleNeedle)),
      "fixture cleanup must remove a created row even when its response was lost",
    ).toEqual([]);
  }
}

async function deleteFixtureTasks(request: APIRequestContext, adminToken: string, deviceId: string): Promise<void> {
  const listed = await request.get(`${API}/remediations?deviceId=${encodeURIComponent(deviceId)}&limit=100`, {
    headers: auth(adminToken),
  });
  expect(listed.status()).toBe(200);
  const ids = ((await listed.json()).tasks as Array<{ id: string }>).map((task) => task.id);
  if (!ids.length) return;
  const removed = await request.post(`${API}/remediations/bulk`, {
    headers: auth(adminToken),
    data: { action: "delete", ids },
  });
  expect(removed.status()).toBe(200);
  const body = await removed.json();
  expect(body.results.every((result: { ok?: boolean }) => result.ok === true)).toBe(true);
}

async function restoreConfig(request: APIRequestContext, adminToken: string, config: Record<string, unknown>): Promise<void> {
  const response = await request.put(`${API}/ai/config`, {
    headers: auth(adminToken),
    data: {
      assistantEnabled: config.assistantEnabled,
      contextEnabled: config.contextEnabled,
      navigationHelpEnabled: config.navigationHelpEnabled,
      remediationGuidanceEnabled: config.remediationGuidanceEnabled,
      actionChipsEnabled: config.actionChipsEnabled,
      historyEnabled: config.historyEnabled,
      contextPolicy: config.contextPolicy,
      monthlyTokenCap: config.monthlyTokenCap,
    },
  });
  expect(response.status(), "restore tenant AI settings").toBe(200);
}

async function setFeature(adminPage: Page, label: string, enabled: boolean): Promise<void> {
  const control = adminPage.getByRole("switch", { name: label, exact: true });
  await expect(control, `Settings switch for ${label}`).toBeVisible();
  await expect(control).toBeEnabled();
  const current = await control.isChecked();
  if (current !== enabled) {
    const saved = adminPage.waitForResponse(
      (response) => response.url().includes("/ai/config") && response.request().method() === "PUT",
      { timeout: 10_000 },
    );
    // HeroUI keeps the input visually hidden; its label owns the visible,
    // pointer-interactive switch control.
    await control.locator("xpath=ancestor::label[1]").click({ timeout: 10_000 });
    expect((await saved).status(), `save ${label}`).toBe(200);
  }
  await expect.poll(() => control.isChecked()).toBe(enabled);
}

async function openAssistant(page: Page): Promise<void> {
  const panel = page.locator("#ai-assistant-panel");
  if (await panel.count()) return;
  await page.getByRole("button", { name: "Open AI assistant" }).click();
  await expect(panel).toBeVisible();
}

async function selectFinding(page: Page, cve: string): Promise<void> {
  const row = page.getByRole("row").filter({ hasText: cve }).first();
  await expect(row, `finding row for ${cve}`).toBeVisible();
  await row.click();
  const drawer = page.getByRole("dialog", { name: "Finding details" });
  await expect(drawer).toBeVisible();
}

async function closeFinding(page: Page): Promise<void> {
  const drawer = page.getByRole("dialog", { name: "Finding details" });
  await drawer.getByRole("button", { name: "Close", exact: true }).click();
  await expect(drawer).toHaveCount(0);
}

async function handoffFindingToAssistant(page: Page, cve: string): Promise<void> {
  await selectFinding(page, cve);
  const drawer = page.getByRole("dialog", { name: "Finding details" });
  await drawer.getByRole("button", { name: "Ask AI", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  const panel = page.locator("#ai-assistant-panel");
  await expect(panel).toBeVisible();
  await expect(panel).toContainText(`Finding · ${cve}`);
}

async function expectQuickStartsVisible(page: Page, names: readonly string[]): Promise<void> {
  const panel = page.locator("#ai-assistant-panel");
  const transcript = panel.locator('[data-ai-transcript="true"]');
  const transcriptBox = await transcript.boundingBox();
  expect(transcriptBox, "the transcript viewport must be measurable").not.toBeNull();
  for (const name of names) {
    const control = panel.getByRole("button", { name, exact: true });
    await expect(control, name).toBeVisible();
    const box = await control.boundingBox();
    expect(box, name).not.toBeNull();
    expect(box!.y, name).toBeGreaterThanOrEqual(transcriptBox!.y - 1);
    expect(box!.y + box!.height, name).toBeLessThanOrEqual(transcriptBox!.y + transcriptBox!.height + 1);
  }
}

async function expectLatestAnswerVisible(page: Page): Promise<void> {
  const panel = page.locator("#ai-assistant-panel");
  const transcript = panel.locator('[data-ai-transcript="true"]');
  const transcriptBox = await transcript.boundingBox();
  expect(transcriptBox, "the transcript viewport must be measurable").not.toBeNull();
  const latest = panel.locator('[data-message-role="assistant"]').last();
  await expect(latest).toBeVisible();
  const pieces = [
    latest.getByText("AI", { exact: true }).first(),
    latest.getByText(/openai \/ fixture-chat-small/).first(),
    latest.getByRole("button", { name: /^Copy answer \d+$/ }).first(),
    latest.locator("p").first(),
  ];
  for (const piece of pieces) {
    await expect(piece).toBeVisible();
    const box = await piece.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.y).toBeGreaterThanOrEqual(transcriptBox!.y - 1);
    expect(box!.y + box!.height).toBeLessThanOrEqual(transcriptBox!.y + transcriptBox!.height + 1);
  }
}

async function clearConversation(page: Page): Promise<void> {
  const clear = page.getByRole("button", { name: "New chat" });
  if (await clear.count() && await clear.isEnabled()) {
    await clear.click();
    await expect(page.locator('[data-message-role="assistant"]')).toHaveCount(0);
  }
}

async function sendAndComplete(page: Page, prompt: string): Promise<string> {
  await clearConversation(page);
  const responsePromise = page.waitForResponse((response) =>
    response.url().includes("/ai/chat") && response.request().method() === "POST",
  );
  await page.locator("#ai-composer").fill(prompt);
  await page.locator("#ai-composer").press("Enter");
  const response = await responsePromise;
  expect(response.status()).toBe(200);
  expect(response.headers()["content-type"]).toContain("text/event-stream");
  const panel = page.locator("#ai-assistant-panel");
  await expect(panel.locator('[data-message-role="assistant"]').last()).not.toBeEmpty();
  await expect(panel.getByRole("status")).toHaveText("Answer complete");
  await expectLatestAnswerVisible(page);
  return (await panel.locator('[data-message-role="assistant"]').last().innerText()).trim();
}

async function promptFeatureAnswer(page: Page, navigation: boolean, remediation: boolean): Promise<void> {
  const answer = await sendAndComplete(page, "[vmr-fixture:features] Report the active server-owned prompt features.");
  expect(answer).toContain(`navigation=${navigation ? "on" : "off"}`);
  expect(answer).toContain(`remediation=${remediation ? "on" : "off"}`);
}

async function reloadFindings(page: Page, deviceId: string, cve: string): Promise<void> {
  await page.goto(`${FRONT}/findings?deviceId=${encodeURIComponent(deviceId)}`);
  await expect(page.getByRole("row").filter({ hasText: cve }).first()).toBeVisible();
}

function intersects(a: { x: number; y: number; width: number; height: number }, b: { x: number; y: number; width: number; height: number }): boolean {
  return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
}

test("Ask AI streams through the guarded fixture and every required browser state is live", async ({ page, request, browser }, testInfo) => {
  test.setTimeout(180_000);
  const requests: string[] = [];
  const externalRequests: string[] = [];
  let chatRequests = 0;
  page.on("request", (browserRequest) => {
    const url = browserRequest.url();
    requests.push(url);
    let parsed: URL;
    try { parsed = new URL(url); } catch { return; }
    if (parsed.origin === API_ORIGIN) {
      if (parsed.pathname.includes("/ai/chat")) chatRequests += 1;
      return;
    }
    if (parsed.origin === FRONT_ORIGIN || ["data:", "blob:"].includes(parsed.protocol)) return;
    externalRequests.push(url);
  });

  const created: CreatedFixture = { cve: `CVE-2099-${Date.now()}` };
  const fixtureHostname = `ai-panel-${created.cve.toLowerCase()}`;
  let adminToken = "";
  let analystToken = "";
  let ownsFixtureCredential = false;
  let originalConfig: Record<string, unknown> | null = null;
  let adminContext: BrowserContext | null = null;
  const requestedCleanupFailures = new Set(
    (process.env.VMR_E2E_CLEANUP_FAILURES || "")
      .split(",")
      .map((name) => name.trim())
      .filter(Boolean),
  );
  const cleanupNames: ReadonlySet<string> = new Set(["credential", "settings", "tasks", "device", "finding", "pricing"]);
  expect([...requestedCleanupFailures].every((name) => cleanupNames.has(name)),
    "VMR_E2E_CLEANUP_FAILURES contains an unknown cleanup operation").toBe(true);

  try {
    // Positive control first: the signed-out login route really rendered its
    // form. Only then is the assistant's absence meaningful.
    await page.goto(`${FRONT}/login`);
    await expect(page.getByText("VMR Console", { exact: true })).toBeVisible();
    await expect(page.locator('input[name="email"]')).toBeVisible();
    await expect(page.locator('input[name="password"]')).toBeVisible();
    await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Open AI assistant" })).toHaveCount(0);

    // Optional local retry token avoids exhausting the real login brute-force
    // limiter while iterating on selectors. CI authenticates normally.
    adminToken = process.env.VMR_E2E_ADMIN_TOKEN || await login(request, ADMIN.email, ADMIN.password);
    const configResponse = await request.get(`${API}/ai/config`, { headers: auth(adminToken) });
    expect(configResponse.status()).toBe(200);
    const config = await configResponse.json();
    originalConfig = {
      ...(config.features as Record<string, unknown>),
      contextPolicy: config.contextPolicy,
      monthlyTokenCap: config.monthlyTokenCap,
    };
    if (config.features.historyEnabled === true) {
      // The preserved flow measures the default history-off fold; the
      // history-enabled save row is covered by the second collected test.
      const historyBaseline = await request.put(`${API}/ai/config`, {
        headers: auth(adminToken),
        data: { historyEnabled: false },
      });
      expect(historyBaseline.status(), "preserved flow baseline").toBe(200);
    }

    analystToken = process.env.VMR_E2E_ANALYST_TOKEN || await login(request, ANALYST.email, ANALYST.password);
    const existingCredentials = await request.get(`${API}/ai/credentials`, { headers: auth(analystToken) });
    expect(existingCredentials.status()).toBe(200);
    const existingMine = (await existingCredentials.json()).mine as unknown;
    requireCleanFixtureCredential(existingMine);

    await createFindingFixture(request, adminToken, created);
    await signInPage(page, analystToken, ANALYST.email, "Analyst");
    await page.setViewportSize({ width: 1536, height: 730 });
    await reloadFindings(page, created.deviceId!, created.cve);

    // Positive control: Analyst+ sees the bubble. Not-configured is an empty
    // state with Configure, not a failed read with Retry.
    await expect(page.getByRole("button", { name: "Open AI assistant" })).toBeVisible();
    await openAssistant(page);
    const panel = page.locator("#ai-assistant-panel");
    await expect(panel.getByRole("button", { name: "Configure", exact: true })).toBeVisible();
    await expect(panel.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

    // Save through the real Settings Modal. Model discovery exercises the same
    // fixture as chat, and the server returns only the key's last four digits.
    await panel.getByRole("button", { name: "Configure", exact: true }).click();
    const settings = page.getByRole("dialog", { name: "AI provider credentials" });
    await expect(settings).toBeVisible();
    await settings.getByLabel("Custom model ID").fill("fixture-chat-small");
    await settings.locator('input[name="ai-api-key"]').fill(FIXTURE_KEY);
    const saveResponse = await saveFixtureCredential(
      existingMine,
      () => { ownsFixtureCredential = true; },
      async () => {
        const credentialSaved = page.waitForResponse((response) =>
          response.url().includes("/ai/credentials/me") && response.request().method() === "PUT",
        );
        await settings.getByRole("button", { name: "Save", exact: true }).click();
        return credentialSaved;
      },
    );
    expect(saveResponse.ok(), "fixture credential save must succeed").toBe(true);
    await expect(settings.getByText(/Stored key ends in 9876/).first()).toBeVisible();
    await expect(settings.locator('input[name="ai-api-key"]')).toHaveValue("");
    const modelSelect = settings.getByRole("button", { name: /AI model$/ });
    await expect(modelSelect).toBeVisible();
    await modelSelect.click();
    const fixtureModel = page.getByRole("option", { name: /Fixture Chat Small/ });
    await expect(fixtureModel).toBeVisible();
    await fixtureModel.click();
    await settings.press("Escape");
    await expect(settings).toHaveCount(0);
    await expect(panel).toContainText("openai / fixture-chat-small");

    // First provider text proves the stream is live; the provider/model line is
    // painted before the incremental-growth assertion. The held scenario cannot
    // race ahead on a loaded runner: it stays open until the explicit API release.
    await clearConversation(page);
    const firstResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await page.locator("#ai-composer").fill("[vmr-fixture:held:growth-proof] Observe deterministic growth.");
    await page.locator("#ai-composer").press("Enter");
    const firstResponse = await firstResponsePromise;
    expect(firstResponse.status()).toBe(200);
    expect(firstResponse.headers()["content-type"]).toContain("text/event-stream");
    const assistant = panel.locator('[data-message-role="assistant"]').last();
    await expect(assistant).toContainText("Held fixture answer:");
    await expect(panel).toContainText("openai / fixture-chat-small");
    await expect(panel.getByRole("status")).toHaveText("Generating…");
    const heldLength = (await assistant.innerText()).length;
    expect(heldLength).toBeGreaterThan(0);

    const released = await request.post(`${API}/ai/chat`, {
      headers: auth(analystToken),
      data: {
        message: "[vmr-fixture:release:growth-proof]",
        includeContext: false,
        pagePath: "/findings",
      },
    });
    expect(released.status()).toBe(200);
    expect(released.headers()["content-type"]).toContain("text/event-stream");
    await released.text();
    await expect.poll(async () => (await assistant.innerText()).length, {
      timeout: 10_000,
      message: "held fixture stream did not grow after release",
    }).toBeGreaterThan(heldLength);
    const grownLength = (await assistant.innerText()).length;
    expect(grownLength).toBeGreaterThan(heldLength);
    await page.screenshot({ path: testInfo.outputPath("ai-streaming.png"), fullPage: true });
    await expect(panel.getByRole("status")).toHaveText("Answer complete");
    await page.screenshot({ path: testInfo.outputPath("ai-complete.png"), fullPage: true });

    // The live drawer handoff: Ask AI closes the drawer, pins the finding, and
    // opens the persistent assistant. The empty-state quick starts must all sit
    // above the composer even with the finding action-chip row present.
    await clearConversation(page);
    await handoffFindingToAssistant(page, created.cve);
    await expect(panel).toContainText("Metadata only");
    await expect(panel.getByRole("group", { name: "Page actions" })).toBeVisible();
    await expect(panel.getByRole("button", { name: "Triage", exact: true })).toBeVisible();
    await expectQuickStartsVisible(page, FINDING_QUICK_STARTS);

    // The preview is the server manifest for the pinned finding, not a client
    // guess: it names fields and links derived from the resolved record.
    await panel.getByRole("button", { name: "Context sent" }).click();
    const findingContext = panel.getByRole("region", { name: "Context sent details" });
    await expect(findingContext).toBeVisible();
    await expect(findingContext.getByText("Included fields")).toBeVisible();
    await expect(findingContext.getByText("cveId", { exact: false }).first()).toBeVisible();
    await expect(findingContext.getByText("packageName", { exact: false }).first()).toBeVisible();
    const findingGrounding = findingContext.locator('[data-ai-grounding="preview"] a').first();
    await expect(findingGrounding).toBeVisible();
    await expect(findingGrounding).toHaveAttribute("href", /^\/findings\?deviceId=/);
    await expect(findingGrounding).toHaveAttribute("target", "_blank");
    await page.screenshot({ path: testInfo.outputPath("ai-preview-finding-desktop.png"), fullPage: true });
    await panel.getByRole("button", { name: "Context sent" }).click();
    await page.screenshot({ path: testInfo.outputPath("ai-drawer-handoff-desktop.png"), fullPage: true });
    await panel.getByRole("button", { name: "Summarize this finding", exact: true }).click();
    await expect(panel.getByRole("status")).toHaveText("Answer complete");
    await expectLatestAnswerVisible(page);
    const groundedAnswer = panel.locator('[data-message-role="assistant"]').last();
    await expect(groundedAnswer.locator('[data-ai-grounding="answer"]')).toBeVisible();
    await expect(groundedAnswer.locator('[data-ai-grounding="answer"] a').first())
      .toHaveAttribute("href", /^\/findings\?deviceId=/);
    await page.screenshot({ path: testInfo.outputPath("ai-grounded-answer-desktop.png"), fullPage: true });

    // Slow stream: Stop aborts the HTTP request and freezes the exact transcript
    // for three seconds. A late provider frame must not change it.
    await clearConversation(page);
    const failedRequest = page.waitForEvent("requestfailed", (browserRequest) =>
      browserRequest.url().includes("/ai/chat"),
      { timeout: 10_000 },
    );
    await page.locator("#ai-composer").fill("[vmr-fixture:slow] Keep streaming so Stop can be verified.");
    await page.locator("#ai-composer").press("Enter");
    await expect(assistant).toContainText("Slow fixture answer:");
    const stoppedText = await assistant.innerText();
    await panel.getByRole("button", { name: "Stop", exact: true }).click();
    const cancelled = await failedRequest;
    expect(cancelled.failure()?.errorText).toMatch(/ERR_ABORTED|aborted/i);
    await expect(panel.getByRole("button", { name: "Stop", exact: true })).toHaveCount(0);
    await page.waitForTimeout(3_000);
    expect(await assistant.innerText()).toBe(stoppedText);

    // The provider's error body contains the sentinel; the user message does
    // not. Bind sanitization to the whole visible transcript, not to a substring
    // that could have come from the prompt itself.
    await clearConversation(page);
    await page.locator("#ai-composer").fill("[vmr-fixture:error] Observe the sanitized provider failure.");
    await page.locator("#ai-composer").press("Enter");
    await expect(panel.getByRole("status")).toHaveText("Answer failed");
    await expect(panel).toContainText("The AI provider could not complete the request.");
    expect(await panel.innerText()).not.toContain(PROVIDER_ERROR_SECRET);

    adminContext = await browser.newContext();
    const adminPage = await adminContext.newPage();
    // Keep the right-hand feature switches clear of the fixed assistant FAB.
    await adminPage.setViewportSize({ width: 1440, height: 1400 });
    await signInPage(adminPage, adminToken, ADMIN.email, "SuperAdmin");
    await adminPage.goto(`${FRONT}/settings#ai-assistant`);
    await expect(adminPage.getByRole("switch", { name: "AI assistant", exact: true })).toBeVisible();

    // Each tenant toggle changes Settings state and the assistant's live,
    // server-resolved behaviour. Off/on is proved in both directions.
    await setFeature(adminPage, "AI assistant", false);
    await reloadFindings(page, created.deviceId!, created.cve);
    await expect(page.getByRole("button", { name: "Open AI assistant" })).toHaveCount(0);
    await setFeature(adminPage, "AI assistant", true);
    await reloadFindings(page, created.deviceId!, created.cve);
    await expect(page.getByRole("button", { name: "Open AI assistant" })).toBeVisible();

    await setFeature(adminPage, "Page context", false);
    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    await selectFinding(page, created.cve);
    await expect(panel).toContainText("Context off");
    await expect(panel).toContainText(`Finding · ${created.cve}`);
    const offDrawer = page.getByRole("dialog", { name: "Finding details" });
    await offDrawer.getByRole("button", { name: "Ask AI", exact: true }).click();
    await expect(offDrawer).toHaveCount(0);
    await expect(panel).toContainText(`Finding · ${created.cve}`);
    await panel.getByRole("button", { name: "Context sent" }).click();
    const offContext = panel.getByRole("region", { name: "Context sent details" });
    await expect(offContext.getByText("No record context will be sent")).toBeVisible();
    await expect(offContext.getByText("Included fields")).toHaveCount(0);
    await expect(offContext.locator('[data-ai-grounding="preview"]')).toHaveCount(0);
    await page.screenshot({ path: testInfo.outputPath("ai-context-off-desktop.png"), fullPage: true });
    await page.getByRole("button", { name: "Close AI assistant" }).click();
    await setFeature(adminPage, "Page context", true);
    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    await selectFinding(page, created.cve);
    await expect(panel).toContainText(`Finding · ${created.cve}`);
    await expect(panel).toContainText("Metadata only");
    await closeFinding(page);

    await setFeature(adminPage, "Navigation help", false);
    await promptFeatureAnswer(page, false, true);
    await setFeature(adminPage, "Navigation help", true);
    await promptFeatureAnswer(page, true, true);

    await setFeature(adminPage, "Remediation guidance", false);
    await promptFeatureAnswer(page, true, false);
    await setFeature(adminPage, "Remediation guidance", true);
    await promptFeatureAnswer(page, true, true);

    await setFeature(adminPage, "Action chips", false);
    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    await selectFinding(page, created.cve);
    await expect(panel.getByRole("group", { name: "Page actions" })).toHaveCount(0);
    await closeFinding(page);
    await setFeature(adminPage, "Action chips", true);
    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    await selectFinding(page, created.cve);
    await expect(panel.getByRole("group", { name: "Page actions" })).toBeVisible();
    await closeFinding(page);

    // Device context in the admin bucket: the long device label must stay on
    // one truncating line so all three device quick starts remain above the
    // composer at 1536x730.
    await adminPage.setViewportSize({ width: 1536, height: 730 });
    await adminPage.goto(`${FRONT}/devices/${created.deviceId}`);
    await adminPage.getByRole("button", { name: "Open AI assistant" }).click();
    const adminDevicePanel = adminPage.locator("#ai-assistant-panel");
    await expect(adminDevicePanel).toContainText(`Device · ${fixtureHostname}`);
    await expectQuickStartsVisible(adminPage, DEVICE_QUICK_STARTS);
    await adminDevicePanel.getByRole("button", { name: "Context sent" }).click();
    const deviceContext = adminDevicePanel.getByRole("region", { name: "Context sent details" });
    await expect(deviceContext).toBeVisible();
    await expect(deviceContext.getByText("Included fields")).toBeVisible();
    await expect(deviceContext.getByText("findings.cveId", { exact: false }).first()).toBeVisible();
    const deviceGrounding = deviceContext.locator('[data-ai-grounding="preview"] a').first();
    await expect(deviceGrounding).toBeVisible();
    await expect(deviceGrounding).toHaveAttribute(
      "href",
      new RegExp(`^/devices/${encodeURIComponent(created.deviceId!)}$`),
    );
    await adminPage.screenshot({ path: testInfo.outputPath("ai-preview-device-desktop.png"), fullPage: true });
    await adminDevicePanel.getByRole("button", { name: "Context sent" }).click();

    // Truncation is a server-manifest state. The fixture record is far smaller
    // than the model window, so fulfill this one read with the shape a
    // truncated turn produces and prove the UI never presents it as exact.
    const previewPattern = "**/ai/context-preview?*";
    await adminPage.route(previewPattern, async (route) => {
      const target = new URL(route.request().url());
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          preview: {
            pointer: { type: target.searchParams.get("type"), id: target.searchParams.get("id") },
            label: "Truncated fixture",
            policy: "full",
            truncated: true,
            fields: ["hostname", "findings.cveId", "remediationTasks.id"],
            grounding: [{
              kind: "device",
              id: created.deviceId!,
              label: fixtureHostname,
              href: `/devices/${encodeURIComponent(created.deviceId!)}`,
            }],
          },
        }),
      });
    });
    await adminDevicePanel.getByRole("button", { name: "Close AI assistant" }).click();
    await adminPage.getByRole("button", { name: "Open AI assistant" }).click();
    await adminDevicePanel.getByRole("button", { name: "Context sent" }).click();
    const truncatedContext = adminDevicePanel.getByRole("region", { name: "Context sent details" });
    await expect(truncatedContext.getByText("Approximate preview")).toBeVisible();
    await expect(truncatedContext.getByText("Included fields (approximate)")).toBeVisible();
    await expect(truncatedContext.getByText("not exact")).toBeVisible();
    await expect(truncatedContext.getByText("Grounded in (approximate)")).toBeVisible();
    await adminPage.screenshot({ path: testInfo.outputPath("ai-preview-truncated-desktop.png"), fullPage: true });
    await adminPage.unroute(previewPattern);

    // Usage landing in the admin bucket (separate from the Analyst limiter):
    // the summary itself must be in the viewport, and the same-page Usage action
    // must re-scroll without remounting Settings.
    await adminPage.goto(`${FRONT}/settings#ai-assistant`);
    await expect(adminPage.getByText("Tenant aggregate", { exact: true })).toBeVisible();
    await expect(adminPage.getByText("Prompt tokens", { exact: true })).toBeVisible();
    const adminUsageTile = adminPage.locator("#ai-assistant").getByText("Prompt tokens", { exact: true });
    const adminUsageBox = await adminUsageTile.boundingBox();
    expect(adminUsageBox).not.toBeNull();
    expect(adminUsageBox!.y).toBeGreaterThanOrEqual(0);
    expect(adminUsageBox!.y + adminUsageBox!.height).toBeLessThanOrEqual(730);
    await adminPage.screenshot({ path: testInfo.outputPath("ai-usage-desktop.png"), fullPage: true });

    // The aggregate dashboard reads a real row produced by the fixture chat.
    // No rate is seeded, so the unpriced state is exercised before the admin
    // enters a tenant rate and the same range reloads.
    await clearFixturePricing(request, adminToken);
    await adminPage.getByRole("button", { name: "View usage", exact: true }).click();
    const usageDialog = adminPage.getByRole("dialog", { name: "AI usage and cost" });
    await expect(usageDialog).toBeVisible();
    await expect(usageDialog.getByText("Estimated, not an invoice.")).toBeVisible();
    const fixtureModelRow = usageDialog.locator('[data-ai-usage-model="openai:fixture-chat-small"]');
    await expect(fixtureModelRow).toBeVisible();
    await expect(fixtureModelRow.getByText("No rate", { exact: true })).toBeVisible();
    const unpricedWarning = usageDialog.locator('[data-ai-unpriced-warning="true"]');
    await expect(unpricedWarning).toBeVisible();
    const unpricedBefore = Number((await unpricedWarning.innerText()).match(/\d+/)?.[0] ?? "0");
    expect(unpricedBefore).toBeGreaterThan(0);

    await fixtureModelRow.getByRole("button", { name: "Set rate", exact: true }).click();
    const priceEditor = usageDialog.locator('[data-ai-price-editor="true"]');
    await expect(priceEditor).toBeVisible();
    await priceEditor.getByLabel("Prompt rate USD per 1M tokens").fill("3");
    await priceEditor.getByLabel("Completion rate USD per 1M tokens").fill("15");
    const pricingWrite = adminPage.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/pricing") && response.request().method() === "PUT");
    const usageReload = adminPage.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/usage") && response.request().method() === "GET");
    await priceEditor.getByRole("button", { name: "Save", exact: true }).click();
    expect((await pricingWrite).status(), "admin rate save").toBe(200);
    expect((await usageReload).status(), "usage reload after rate save").toBe(200);
    await expect(priceEditor).toHaveCount(0);
    await expect(fixtureModelRow.getByText("No rate", { exact: true })).toHaveCount(0);
    await expect(fixtureModelRow.getByText(/\$\d+\.\d+/)).toBeVisible();
    const unpricedAfter = usageDialog.locator('[data-ai-unpriced-warning="true"]');
    if (await unpricedAfter.count()) {
      const remaining = Number((await unpricedAfter.innerText()).match(/\d+/)?.[0] ?? "0");
      expect(remaining, "the fixture model must leave the unpriced warning").toBe(unpricedBefore - 1);
    } else {
      expect(unpricedBefore, "the only unpriced model was the fixture model").toBe(1);
    }

    const rangeReload = adminPage.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/usage") && response.request().method() === "GET");
    await usageDialog.getByRole("button", { name: "Last 7 days", exact: true }).click();
    const rangeResponse = await rangeReload;
    expect(rangeResponse.status(), "range switch usage read").toBe(200);
    const rangeParams = new URL(rangeResponse.url()).searchParams;
    expect(Date.parse(rangeParams.get("to")!) - Date.parse(rangeParams.get("from")!), "7-day query")
      .toBe(6 * 86_400_000);
    await expect(usageDialog).toBeVisible();
    await adminPage.screenshot({ path: testInfo.outputPath("ai-usage-dashboard-desktop.png"), fullPage: true });

    await adminPage.setViewportSize({ width: 390, height: 844 });
    await expect(usageDialog).toBeVisible();
    await adminPage.screenshot({ path: testInfo.outputPath("ai-usage-mobile.png"), fullPage: true });
    await fixtureModelRow.scrollIntoViewIfNeeded();
    await expect(fixtureModelRow).toBeVisible();
    await fixtureModelRow.getByRole("button", { name: "Edit rate", exact: true }).click();
    const mobileEditor = usageDialog.locator('[data-ai-price-editor="true"]');
    await mobileEditor.scrollIntoViewIfNeeded();
    await expect(mobileEditor).toBeVisible();
    await expect(mobileEditor.getByLabel("Prompt rate USD per 1M tokens")).toBeFocused();
    await adminPage.screenshot({ path: testInfo.outputPath("ai-usage-mobile-editor.png"), fullPage: true });
    await mobileEditor.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(mobileEditor).toHaveCount(0);
    await usageDialog.getByRole("button", { name: "Close usage dashboard", exact: true }).click();
    await expect(usageDialog).toHaveCount(0);
    await adminPage.setViewportSize({ width: 1280, height: 800 });

    await adminPage.evaluate(() => { const main = document.querySelector("main"); if (main) main.scrollTop = 0; });
    await adminPage.getByRole("button", { name: "Open AI assistant" }).click();
    const adminPanel = adminPage.locator("#ai-assistant-panel");
    await adminPanel.getByRole("button", { name: "Usage", exact: true }).click();
    await expect(adminPanel).toHaveCount(0);
    await adminPage.waitForTimeout(800);
    const samePageTop = await adminPage.evaluate(() => document.getElementById("ai-assistant")?.getBoundingClientRect().top ?? -1);
    expect(samePageTop).toBeGreaterThanOrEqual(56);
    expect(samePageTop).toBeLessThanOrEqual(180);

    // Keyboard/focus: FAB opens into the composer, Modal Tab is trapped, Escape
    // closes the Modal only, then the panel only, and focus returns to the FAB.
    const scrollHeightBefore = await page.evaluate(() => document.documentElement.scrollHeight);
    await page.getByRole("button", { name: "Close AI assistant" }).click();
    const fab = page.getByRole("button", { name: "Open AI assistant" });
    await expect(fab).toBeFocused();
    await fab.press("Enter");
    await expect(page.locator("#ai-composer")).toBeFocused();
    await panel.getByRole("button", { name: "AI settings" }).click();
    const modal = page.getByRole("dialog", { name: "AI provider credentials" });
    await expect(modal).toBeVisible();
    for (let index = 0; index < 12; index += 1) {
      await page.keyboard.press("Tab");
      expect(await modal.evaluate((element) => element.contains(document.activeElement))).toBe(true);
    }
    await modal.press("Escape");
    await expect(modal).toHaveCount(0);
    await expect(panel).toBeVisible();
    await page.locator("#ai-composer").press("Escape");
    await expect(panel).toHaveCount(0);
    await expect(fab).toBeFocused();
    expect(await page.evaluate(() => document.documentElement.scrollHeight)).toBe(scrollHeightBefore);

    // Mobile panel is bounded by the visual viewport and its header/composer do
    // not overlap. The same drawer handoff must work at 390x844.
    await page.setViewportSize({ width: 390, height: 844 });
    await reloadFindings(page, created.deviceId!, created.cve);
    await handoffFindingToAssistant(page, created.cve);
    await expect(panel).toContainText("Metadata only");
    await expectQuickStartsVisible(page, FINDING_QUICK_STARTS);
    await expect(page.locator("#ai-composer")).toBeVisible();
    await panel.getByRole("button", { name: "Context sent" }).click();
    const mobileContext = panel.getByRole("region", { name: "Context sent details" });
    await expect(mobileContext.getByText("Included fields")).toBeVisible();
    await expect(mobileContext.locator('[data-ai-grounding="preview"] a').first()).toBeVisible();
    const mobileContextBox = await mobileContext.boundingBox();
    expect(mobileContextBox).not.toBeNull();
    expect(mobileContextBox!.x).toBeGreaterThanOrEqual(-1);
    expect(mobileContextBox!.x + mobileContextBox!.width).toBeLessThanOrEqual(391);
    await page.screenshot({ path: testInfo.outputPath("ai-preview-mobile.png"), fullPage: true });
    await panel.getByRole("button", { name: "Context sent" }).click();
    await page.screenshot({ path: testInfo.outputPath("ai-drawer-handoff-mobile.png"), fullPage: true });
    await panel.getByRole("button", { name: "Summarize this finding", exact: true }).click();
    await expect(panel.getByRole("status")).toHaveText("Answer complete");
    const mobileAnswer = panel.locator('[data-message-role="assistant"]').last();
    await expect(mobileAnswer.locator('[data-ai-grounding="answer"]')).toBeVisible();
    await page.screenshot({ path: testInfo.outputPath("ai-grounded-answer-mobile.png"), fullPage: true });
    const mobileBounds = await panel.boundingBox();
    expect(mobileBounds).not.toBeNull();
    expect(mobileBounds!.x).toBeGreaterThanOrEqual(-1);
    expect(mobileBounds!.y).toBeGreaterThanOrEqual(-1);
    expect(mobileBounds!.x + mobileBounds!.width).toBeLessThanOrEqual(391);
    expect(mobileBounds!.y + mobileBounds!.height).toBeLessThanOrEqual(845);
    const headerBox = await panel.locator("header").boundingBox();
    const formBox = await panel.locator("form").boundingBox();
    expect(headerBox).not.toBeNull();
    expect(formBox).not.toBeNull();
    expect(headerBox!.y + headerBox!.height).toBeLessThanOrEqual(formBox!.y + 1);
    await page.screenshot({ path: testInfo.outputPath("ai-mobile.png"), fullPage: true });
    await page.getByRole("button", { name: "Close AI assistant" }).click();
    await page.setViewportSize({ width: 1280, height: 800 });

    // A real remediation action emits PopupToast feedback. Verify it in both
    // themes, inside the viewport and clear of the FAB.
    await page.bringToFront();
    for (const theme of ["dark", "light"] as const) {
      const toDark = page.getByRole("button", { name: "Switch to dark mode" });
      const toLight = page.getByRole("button", { name: "Switch to light mode" });
      await expect(toDark.or(toLight)).toBeVisible();
      if (theme === "dark" && await toDark.count()) {
        await toDark.click();
        await expect(toLight).toBeVisible();
      } else if (theme === "light" && await toLight.count()) {
        await toLight.click();
        await expect(toDark).toBeVisible();
      }

      const row = page.getByRole("row").filter({ hasText: created.cve }).first();
      await row.click();
      const drawer = page.getByRole("dialog", { name: "Finding details" });
      await expect(drawer).toBeVisible();
      await drawer.getByRole("button", { name: "Remediate", exact: true }).first().click();
      const toast = page.getByRole("status").filter({
        hasText: /Remediation task created|Couldn't create the remediation task/,
      }).last();
      await expect(toast).toBeVisible();
      const toastBox = await toast.boundingBox();
      const fabBox = await page.getByRole("button", { name: "Open AI assistant" }).boundingBox();
      expect(toastBox).not.toBeNull();
      expect(fabBox).not.toBeNull();
      expect(toastBox!.x).toBeGreaterThanOrEqual(-1);
      expect(toastBox!.x + toastBox!.width).toBeLessThanOrEqual(1281);
      expect(intersects(toastBox!, fabBox!)).toBe(false);
      await drawer.getByRole("button", { name: "Close", exact: true }).click();
      await expect(drawer).toHaveCount(0);
      await page.screenshot({ path: testInfo.outputPath(`ai-toast-${theme}.png`), fullPage: true });
      if (theme === "dark") {
        // The second theme needs a fresh actionable finding, not a disabled
        // duplicate-task control. Delete only this fixture device's task through
        // the authenticated Operator+ bulk path, then reload the queue.
        await deleteFixtureTasks(request, adminToken, created.deviceId!);
        await reloadFindings(page, created.deviceId!, created.cve);
      }
    }

    expect(chatRequests).toBeGreaterThan(0);
    expect(externalRequests, `console contacted a non-VMR origin: ${externalRequests.join(", ")}`).toEqual([]);
    expect(requests.some((url) => url.includes("/ai/models"))).toBe(true);
  } finally {
    try { await adminContext?.close(); } catch { /* browser teardown must not block state cleanup */ }
    const injectAfterCleanup = (name: CleanupOperation["name"], run: () => Promise<void>): (() => Promise<void>) =>
      async () => {
        await run();
        // Fault injection happens AFTER the real operation so live verification
        // can prove aggregation without deliberately leaking fixture state.
        if (requestedCleanupFailures.has(name)) throw new Error(`Injected cleanup failure after ${name}.`);
      };
    const cleanupOperations: CleanupOperation[] = [];
    if (ownsFixtureCredential && analystToken) {
      cleanupOperations.push({
        name: "credential",
        run: injectAfterCleanup("credential", () => deleteFixtureCredential(request, analystToken)),
      });
    }
    if (originalConfig) {
      cleanupOperations.push({
        name: "settings",
        run: injectAfterCleanup("settings", () => restoreConfig(request, adminToken, originalConfig!)),
      });
    }
    cleanupOperations.push({
      name: "pricing",
      run: injectAfterCleanup("pricing", () => clearFixturePricing(request, adminToken)),
    });
    if (created.deviceId) {
      cleanupOperations.push({
        name: "tasks",
        run: injectAfterCleanup("tasks", () => deleteFixtureTasks(request, adminToken, created.deviceId!)),
      });
      cleanupOperations.push({
        name: "device",
        run: injectAfterCleanup("device", async () => {
          const removed = await request.delete(`${API}/devices/${encodeURIComponent(created.deviceId!)}?force=true`, {
            headers: auth(adminToken),
          });
          expect([200, 404]).toContain(removed.status());
        }),
      });
      cleanupOperations.push({
        name: "finding",
        run: injectAfterCleanup("finding", async () => {
          // There is no standalone finding-delete API. Device deletion is the
          // cascade boundary; this independent read proves its finding cleanup.
          const remaining = await request.get(`${API}/findings?deviceId=${encodeURIComponent(created.deviceId!)}&limit=20`, {
            headers: auth(adminToken),
          });
          expect(remaining.status()).toBe(200);
          expect((await remaining.json()).findings).toEqual([]);
        }),
      });
    }
    const cleanupFailures = await runCleanup(cleanupOperations);
    expect(cleanupFailures.map((failure) => failure.name).sort())
      .toEqual([...requestedCleanupFailures].sort());
    if (requestedCleanupFailures.size === 0) expect(cleanupFailures).toEqual([]);
  }
});

test("Ask AI conversation history is opt-in, resumable with citations, and owner-deletable", async ({ page, request }, testInfo) => {
  test.setTimeout(180_000);
  const HISTORY_PROMPT = `[vmr-fixture:history] Saved finding ${Date.now()}`;
  const RETRY_ERROR_PROMPT = `[vmr-fixture:error] Saved retry ${Date.now()}`;
  const externalRequests: string[] = [];
  page.on("request", (browserRequest) => {
    const url = browserRequest.url();
    let parsed: URL;
    try { parsed = new URL(url); } catch { return; }
    if (parsed.origin === API_ORIGIN || parsed.origin === FRONT_ORIGIN || ["data:", "blob:"].includes(parsed.protocol)) return;
    externalRequests.push(url);
  });

  const created: CreatedFixture = { cve: `CVE-2099-${Date.now()}` };
  const trackedThreads = new Set<string>();
  let adminToken = "";
  let operatorToken = "";
  let ownsFixtureCredential = false;
  let originalConfig: Record<string, unknown> | null = null;

  try {
    adminToken = process.env.VMR_E2E_ADMIN_TOKEN || await login(request, ADMIN.email, ADMIN.password);
    const configResponse = await request.get(`${API}/ai/config`, { headers: auth(adminToken) });
    expect(configResponse.status()).toBe(200);
    const config = await configResponse.json();
    originalConfig = {
      ...(config.features as Record<string, unknown>),
      contextPolicy: config.contextPolicy,
      monthlyTokenCap: config.monthlyTokenCap,
    };
    const historyOff = await request.put(`${API}/ai/config`, {
      headers: auth(adminToken),
      data: { historyEnabled: false },
    });
    expect(historyOff.status(), "history starts disabled").toBe(200);

    operatorToken = process.env.VMR_E2E_OPERATOR_TOKEN || await login(request, OPERATOR.email, OPERATOR.password);
    const existingCredentials = await request.get(`${API}/ai/credentials`, { headers: auth(operatorToken) });
    expect(existingCredentials.status()).toBe(200);
    const existingMine = (await existingCredentials.json()).mine as unknown;
    const credentialResponse = await saveFixtureCredential(
      existingMine,
      () => { ownsFixtureCredential = true; },
      () => request.put(`${API}/ai/credentials/me`, {
        headers: auth(operatorToken),
        data: { provider: "openai", model: "fixture-chat-small", apiKey: FIXTURE_KEY, enabled: true },
      }),
    );
    expect(credentialResponse.status(), "fixture credential save").toBe(200);

    await createFindingFixture(request, adminToken, created);
    await signInPage(page, operatorToken, OPERATOR.email, "Operator");
    await page.setViewportSize({ width: 1536, height: 730 });
    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    const panel = page.locator("#ai-assistant-panel");
    const historyButton = panel.getByRole("button", { name: "History", exact: true });
    await expect(historyButton, "history is off by default").toHaveCount(0);
    await expect(panel.getByRole("switch", { name: "Save this conversation", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "Close AI assistant" }).click();

    const historyOn = await request.put(`${API}/ai/config`, {
      headers: auth(adminToken),
      data: { historyEnabled: true },
    });
    expect(historyOn.status(), "enable tenant history").toBe(200);

    await reloadFindings(page, created.deviceId!, created.cve);
    await handoffFindingToAssistant(page, created.cve);
    await expect(historyButton).toBeVisible();
    const saveSwitch = panel.getByRole("switch", { name: "Save this conversation", exact: true });
    await expect(saveSwitch).toBeVisible();
    await expect(saveSwitch).not.toBeChecked();
    await saveSwitch.locator("xpath=ancestor::label[1]").click();
    await expect(saveSwitch).toBeChecked();
    await expect(panel).toContainText("Not saved yet — the first send will create this thread.");

    const createResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/threads") && response.request().method() === "POST",
    );
    const chatResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await page.locator("#ai-composer").fill(HISTORY_PROMPT);
    await page.locator("#ai-composer").press("Enter");
    const createResponse = await createResponsePromise;
    expect(createResponse.status(), "first saved send creates one thread").toBe(201);
    const createdThread = (await createResponse.json()).thread as { id: string; title: string };
    trackedThreads.add(createdThread.id);
    expect(createdThread.title).toBe(HISTORY_PROMPT);
    const chatResponse = await chatResponsePromise;
    expect(chatResponse.status()).toBe(200);
    expect((chatResponse.request().postDataJSON() as { threadId?: string }).threadId).toBe(createdThread.id);
    await expect(panel.getByRole("status")).toHaveText("Answer complete");
    await expect(panel.getByText("Saved", { exact: true })).toBeVisible();
    const savedAnswer = panel.locator('[data-message-role="assistant"]').last();
    await expect(savedAnswer).not.toBeEmpty();
    await expect(savedAnswer.locator('[data-ai-grounding="answer"] a').first())
      .toHaveAttribute("href", /^\/findings\?deviceId=/);
    await page.screenshot({ path: testInfo.outputPath("ai-history-saved-desktop.png"), fullPage: true });

    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    const listResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/threads") && response.request().method() === "GET",
    );
    await panel.getByRole("button", { name: "History", exact: true }).click();
    expect((await listResponsePromise).status(), "owner thread list").toBe(200);
    const historyRegion = panel.getByRole("region", { name: "Conversation history" });
    await expect(historyRegion).toBeVisible();
    await expect(historyRegion).toContainText("Only you can see these conversations. Tenant admins cannot browse them.");
    const resumeButton = historyRegion.getByRole("button", { name: `Resume ${HISTORY_PROMPT}`, exact: true });
    await expect(resumeButton).toBeVisible();
    await expect(historyRegion.getByText(HISTORY_PROMPT, { exact: true })).toBeVisible();
    await page.screenshot({ path: testInfo.outputPath("ai-history-list-desktop.png"), fullPage: true });

    const detailResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith(`/ai/threads/${createdThread.id}`) && response.request().method() === "GET",
    );
    await resumeButton.click();
    expect((await detailResponsePromise).status(), "owner thread detail").toBe(200);
    await expect(historyRegion).toHaveCount(0);
    await expect(panel.getByText(HISTORY_PROMPT, { exact: true }).first()).toBeVisible();
    const resumedAnswer = panel.locator('[data-message-role="assistant"]').last();
    await expect(resumedAnswer).not.toBeEmpty();
    await expect(resumedAnswer.locator('[data-ai-grounding="answer"] a').first())
      .toHaveAttribute("href", /^\/findings\?deviceId=/);
    await page.screenshot({ path: testInfo.outputPath("ai-history-resumed-desktop.png"), fullPage: true });

    const regenerateResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await panel.getByRole("button", { name: "Regenerate", exact: true }).click();
    const regenerateResponse = await regenerateResponsePromise;
    const regenerateBody = regenerateResponse.request().postDataJSON() as {
      threadId?: string;
      threadMode?: string;
      message?: string;
      history?: unknown;
    };
    expect(regenerateBody.threadId).toBe(createdThread.id);
    expect(regenerateBody.threadMode).toBe("regenerate");
    expect(regenerateBody.message).toBeUndefined();
    expect(regenerateBody.history).toBeUndefined();
    await expect(panel.getByRole("status")).toHaveText("Answer complete");
    await expect(panel.locator('[data-message-role="user"]')).toHaveCount(1);
    await expect(panel.locator('[data-message-role="assistant"]')).toHaveCount(1);
    await page.screenshot({ path: testInfo.outputPath("ai-history-regenerated-desktop.png"), fullPage: true });

    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    const regeneratedListResponse = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/threads") && response.request().method() === "GET",
    );
    await panel.getByRole("button", { name: "History", exact: true }).click();
    expect((await regeneratedListResponse).status()).toBe(200);
    const regeneratedHistory = panel.getByRole("region", { name: "Conversation history" });
    const regeneratedResume = regeneratedHistory.getByRole("button", { name: `Resume ${HISTORY_PROMPT}`, exact: true });
    await expect(regeneratedResume).toBeVisible();
    const regeneratedDetailResponse = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith(`/ai/threads/${createdThread.id}`) && response.request().method() === "GET",
    );
    await regeneratedResume.click();
    expect((await regeneratedDetailResponse).status()).toBe(200);
    await expect(panel.locator('[data-message-role="user"]')).toHaveCount(1);
    await expect(panel.locator('[data-message-role="assistant"]')).toHaveCount(1);
    await page.screenshot({ path: testInfo.outputPath("ai-history-regenerated-reloaded-desktop.png"), fullPage: true });

    await page.setViewportSize({ width: 390, height: 844 });
    await panel.getByRole("button", { name: "History", exact: true }).click();
    const backButton = panel.getByRole("button", { name: "Back to conversation", exact: true });
    await expect(backButton).toBeFocused();
    for (let index = 0; index < 6; index += 1) {
      await page.keyboard.press("Tab");
      expect(await panel.evaluate((element) => element.contains(document.activeElement))).toBe(true);
    }
    await page.screenshot({ path: testInfo.outputPath("ai-history-mobile.png"), fullPage: true });
    await backButton.click();
    await expect(page.locator("#ai-composer")).toBeFocused();

    const failedSavedResponse = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await page.locator("#ai-composer").fill(RETRY_ERROR_PROMPT);
    await page.locator("#ai-composer").press("Enter");
    expect((await failedSavedResponse).status()).toBe(200);
    await expect(panel.getByRole("status")).toHaveText("Answer failed");
    await expect(panel.locator('[data-message-role="user"]')).toHaveCount(2);

    const retryResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await panel.getByRole("button", { name: "Retry", exact: true }).click();
    const retryResponse = await retryResponsePromise;
    const retryBody = retryResponse.request().postDataJSON() as {
      threadId?: string;
      threadMode?: string;
      message?: string;
      history?: unknown;
    };
    expect(retryResponse.status()).toBe(200);
    expect(retryBody.threadId).toBe(createdThread.id);
    expect(retryBody.threadMode).toBe("retry");
    expect(retryBody.message).toBeUndefined();
    expect(retryBody.history).toBeUndefined();
    await expect(panel.getByRole("button", { name: "Retry", exact: true }), "retry settles back to the error state").toHaveCount(0);
    await expect(panel.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
    await expect(panel.locator('[data-message-role="user"]'), "retry must not append a user message").toHaveCount(2);
    const retriedDetail = await request.get(`${API}/ai/threads/${createdThread.id}`, { headers: auth(operatorToken) });
    expect(retriedDetail.status()).toBe(200);
    const retriedThread = await retriedDetail.json() as { thread: { messages: Array<{ role: string }> } };
    expect(retriedThread.thread.messages.filter((message) => message.role === "user")).toHaveLength(2);
    await page.screenshot({ path: testInfo.outputPath("ai-history-retry-error-mobile.png"), fullPage: true });

    await reloadFindings(page, created.deviceId!, created.cve);
    await openAssistant(page);
    const resumedListResponse = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/threads") && response.request().method() === "GET",
    );
    await panel.getByRole("button", { name: "History", exact: true }).click();
    expect((await resumedListResponse).status()).toBe(200);
    const resumedHistory = panel.getByRole("region", { name: "Conversation history" });
    const resumedRetryDetailPromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith(`/ai/threads/${createdThread.id}`) && response.request().method() === "GET",
    );
    await resumedHistory.getByRole("button", { name: `Resume ${HISTORY_PROMPT}`, exact: true }).click();
    expect((await resumedRetryDetailPromise).status()).toBe(200);
    const retryBanner = panel.locator('[data-ai-unanswered-turn="true"]');
    await expect(retryBanner).toBeVisible();
    await expect(panel.locator('[data-message-role="user"]')).toHaveCount(2);
    await page.screenshot({ path: testInfo.outputPath("ai-history-retry-resumed-mobile.png"), fullPage: true });

    const resumedRetryResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await retryBanner.getByRole("button", { name: "Retry", exact: true }).click();
    const resumedRetryResponse = await resumedRetryResponsePromise;
    const resumedRetryBody = resumedRetryResponse.request().postDataJSON() as {
      threadId?: string;
      threadMode?: string;
      message?: string;
      history?: unknown;
    };
    expect(resumedRetryBody.threadId).toBe(createdThread.id);
    expect(resumedRetryBody.threadMode).toBe("retry");
    expect(resumedRetryBody.message).toBeUndefined();
    expect(resumedRetryBody.history).toBeUndefined();
    await expect(panel.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
    await expect(panel.locator('[data-message-role="user"]'), "resumed retry must not add a user row").toHaveCount(2);
    const afterResumedRetry = await request.get(`${API}/ai/threads/${createdThread.id}`, { headers: auth(operatorToken) });
    expect(afterResumedRetry.status()).toBe(200);
    const afterResumedThread = await afterResumedRetry.json() as { thread: { messages: Array<{ role: string }> } };
    expect(afterResumedThread.thread.messages.filter((message) => message.role === "user")).toHaveLength(2);

    await panel.getByRole("button", { name: "History", exact: true }).click();
    await panel.getByRole("button", { name: `Delete ${HISTORY_PROMPT}`, exact: true }).click();
    await expect(panel.getByText("Delete this conversation? This cannot be undone.")).toBeVisible();
    const deleteResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith(`/ai/threads/${createdThread.id}`) && response.request().method() === "DELETE",
    );
    await panel.getByRole("button", { name: "Confirm delete", exact: true }).click();
    expect((await deleteResponsePromise).status()).toBe(204);
    trackedThreads.delete(createdThread.id);
    await expect(historyRegion).toHaveCount(0);
    await expect(panel.locator('[data-message-role="assistant"]')).toHaveCount(0);
    await expect(saveSwitch).not.toBeChecked();
    const mobileSaveState = panel.locator('[data-ai-save-state="true"]');
    await expect(mobileSaveState).toHaveText("Not saved — this conversation stays in this tab.");
    expect(
      await mobileSaveState.evaluate((element) => element.scrollWidth <= element.clientWidth + 1),
      "the mobile consent state must wrap, not truncate",
    ).toBe(true);
    await page.screenshot({ path: testInfo.outputPath("ai-history-deleted-mobile.png"), fullPage: true });

    // Simulate a committed create whose response never reached the client:
    // this row is deliberately absent from trackedThreads and must be found by
    // the run-unique title cleanup path.
    const orphanPrompt = `${HISTORY_PROMPT} orphan`;
    const orphanCreated = await request.post(`${API}/ai/threads`, {
      headers: auth(operatorToken),
      data: { firstPrompt: orphanPrompt },
    });
    expect(orphanCreated.status(), "orphan fixture thread creation").toBe(201);

    const finalListResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/threads") && response.request().method() === "GET",
    );
    await panel.getByRole("button", { name: "History", exact: true }).click();
    const finalListResponse = await finalListResponsePromise;
    expect(finalListResponse.status(), "final owner list").toBe(200);
    const finalListBody = await finalListResponse.json() as { threads: Array<{ title: string }> };
    expect(finalListBody.threads.some((thread) => thread.title === HISTORY_PROMPT)).toBe(false);
    const finalHistory = panel.getByRole("region", { name: "Conversation history" });
    await expect(finalHistory.getByText("Loading conversations…"), "assert after the list GET settles").toHaveCount(0);
    await expect(finalHistory.getByRole("button", { name: `Resume ${HISTORY_PROMPT}`, exact: true })).toHaveCount(0);
    await expect(
      finalHistory.getByRole("button", { name: `Resume ${orphanPrompt}`, exact: true }),
      "positive control: the final list is loaded and dirty rows are preserved",
    ).toBeVisible();
    expect(externalRequests, "history never contacts a non-VMR origin").toEqual([]);
  } finally {
    const cleanupOperations: CleanupOperation[] = [];
    if (ownsFixtureCredential && operatorToken) {
      cleanupOperations.push({ name: "credential", run: () => deleteFixtureCredential(request, operatorToken) });
    }
    if (operatorToken) {
      cleanupOperations.push({
        name: "threads",
        run: () => deleteTrackedThreads(request, operatorToken, trackedThreads, HISTORY_PROMPT),
      });
    }
    if (originalConfig) {
      cleanupOperations.push({ name: "settings", run: () => restoreConfig(request, adminToken, originalConfig!) });
    }
    if (created.deviceId) {
      cleanupOperations.push({ name: "tasks", run: () => deleteFixtureTasks(request, adminToken, created.deviceId!) });
      cleanupOperations.push({
        name: "device",
        run: async () => {
          const removed = await request.delete(`${API}/devices/${encodeURIComponent(created.deviceId!)}?force=true`, {
            headers: auth(adminToken),
          });
          expect([200, 404]).toContain(removed.status());
        },
      });
    }
    expect(await runCleanup(cleanupOperations)).toEqual([]);
  }
});

test("Ask AI saves a first-send failure and retries it successfully with threadMode retry", async ({ page, request }, testInfo) => {
  test.setTimeout(180_000);
  const RETRY_PROOF_PROMPT = `[vmr-fixture:fail-once:retry-${Date.now()}] Saved retry proof`;
  const trackedThreads = new Set<string>();
  let adminToken = "";
  let operatorToken = "";
  let ownsFixtureCredential = false;
  let originalConfig: Record<string, unknown> | null = null;

  try {
    adminToken = process.env.VMR_E2E_ADMIN_TOKEN || await login(request, ADMIN.email, ADMIN.password);
    const configResponse = await request.get(`${API}/ai/config`, { headers: auth(adminToken) });
    expect(configResponse.status()).toBe(200);
    const config = await configResponse.json();
    originalConfig = {
      ...(config.features as Record<string, unknown>),
      contextPolicy: config.contextPolicy,
      monthlyTokenCap: config.monthlyTokenCap,
    };
    const historyOn = await request.put(`${API}/ai/config`, {
      headers: auth(adminToken),
      data: { historyEnabled: true },
    });
    expect(historyOn.status(), "enable history for the retry proof").toBe(200);

    operatorToken = process.env.VMR_E2E_OPERATOR_TOKEN || await login(request, OPERATOR.email, OPERATOR.password);
    const existingCredentials = await request.get(`${API}/ai/credentials`, { headers: auth(operatorToken) });
    expect(existingCredentials.status()).toBe(200);
    const existingMine = (await existingCredentials.json()).mine as unknown;
    const credentialResponse = await saveFixtureCredential(
      existingMine,
      () => { ownsFixtureCredential = true; },
      () => request.put(`${API}/ai/credentials/me`, {
        headers: auth(operatorToken),
        data: { provider: "openai", model: "fixture-chat-small", apiKey: FIXTURE_KEY, enabled: true },
      }),
    );
    expect(credentialResponse.status(), "fixture credential save").toBe(200);

    await signInPage(page, operatorToken, OPERATOR.email, "Operator");
    await page.setViewportSize({ width: 1536, height: 730 });
    await page.goto(`${FRONT}/findings`);
    await openAssistant(page);
    const panel = page.locator("#ai-assistant-panel");
    const saveSwitch = panel.getByRole("switch", { name: "Save this conversation", exact: true });
    await expect(saveSwitch).toBeVisible();
    await saveSwitch.locator("xpath=ancestor::label[1]").click();
    await expect(saveSwitch).toBeChecked();

    const createResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/threads") && response.request().method() === "POST",
    );
    const firstChatResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await page.locator("#ai-composer").fill(RETRY_PROOF_PROMPT);
    await page.locator("#ai-composer").press("Enter");
    const createResponse = await createResponsePromise;
    expect(createResponse.status(), "first saved send creates one thread").toBe(201);
    const createdThread = (await createResponse.json()).thread as { id: string; title: string };
    trackedThreads.add(createdThread.id);
    expect(createdThread.title).toBe(RETRY_PROOF_PROMPT);
    await firstChatResponsePromise;
    await expect(panel.getByRole("status")).toHaveText("Answer failed");
    await expect(panel).toContainText("The AI provider could not complete the request.");
    await expect(panel.locator('[data-message-role="user"]')).toHaveCount(1);
    await expect(panel.locator('[data-message-role="assistant"]')).toHaveCount(0);
    await expect(panel.locator('[data-ai-save-state="true"]')).toHaveText("Not saved — the last turn failed.");
    await page.screenshot({ path: testInfo.outputPath("ai-retry-proof-failed-desktop.png"), fullPage: true });

    const retryResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/ai/chat") && response.request().method() === "POST",
    );
    await panel.getByRole("button", { name: "Retry", exact: true }).click();
    const retryResponse = await retryResponsePromise;
    const retryBody = retryResponse.request().postDataJSON() as {
      threadId?: string;
      threadMode?: string;
      message?: string;
      history?: unknown;
    };
    expect(retryResponse.status()).toBe(200);
    expect(retryBody.threadId).toBe(createdThread.id);
    expect(retryBody.threadMode).toBe("retry");
    expect(retryBody.message).toBeUndefined();
    expect(retryBody.history).toBeUndefined();
    await expect(panel.getByRole("status")).toHaveText("Answer complete");
    await expect(panel.getByText("Saved", { exact: true })).toBeVisible();
    await expect(panel.locator('[data-message-role="user"]')).toHaveCount(1);
    await expect(panel.locator('[data-message-role="assistant"]')).toHaveCount(1);
    const retriedAnswer = panel.locator('[data-message-role="assistant"]').last();
    await expect(retriedAnswer).not.toBeEmpty();
    await page.screenshot({ path: testInfo.outputPath("ai-retry-proof-success-desktop.png"), fullPage: true });

    const detailResponse = await request.get(`${API}/ai/threads/${createdThread.id}`, { headers: auth(operatorToken) });
    expect(detailResponse.status()).toBe(200);
    const detail = await detailResponse.json() as { thread: { messageCount: number; messages: Array<{ role: string }> } };
    expect(detail.thread.messageCount, "stored turn has exactly one user and one answer").toBe(2);
    expect(detail.thread.messages.filter((message) => message.role === "user")).toHaveLength(1);
    expect(detail.thread.messages.filter((message) => message.role === "assistant")).toHaveLength(1);

    await page.reload();
    await openAssistant(page);
    const listResponsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/ai/threads") && response.request().method() === "GET",
    );
    await panel.getByRole("button", { name: "History", exact: true }).click();
    expect((await listResponsePromise).status(), "owner thread list").toBe(200);
    const history = panel.getByRole("region", { name: "Conversation history" });
    const resume = history.getByRole("button", { name: `Resume ${RETRY_PROOF_PROMPT}`, exact: true });
    await expect(resume).toBeVisible();
    const detailReload = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith(`/ai/threads/${createdThread.id}`) && response.request().method() === "GET",
    );
    await resume.click();
    expect((await detailReload).status()).toBe(200);
    await expect(panel.locator('[data-message-role="user"]')).toHaveCount(1);
    await expect(panel.locator('[data-message-role="assistant"]')).toHaveCount(1);
    await expect(panel.locator('[data-message-role="assistant"]').last()).not.toBeEmpty();
    await expect(panel.locator('[data-ai-save-state="true"]')).toHaveText("Saved conversation");
    await page.screenshot({ path: testInfo.outputPath("ai-retry-proof-resumed-desktop.png"), fullPage: true });

    const removed = await request.delete(`${API}/ai/threads/${createdThread.id}`, { headers: auth(operatorToken) });
    expect([204, 404]).toContain(removed.status());
    trackedThreads.delete(createdThread.id);
  } finally {
    const cleanupOperations: CleanupOperation[] = [];
    if (ownsFixtureCredential && operatorToken) {
      cleanupOperations.push({ name: "credential", run: () => deleteFixtureCredential(request, operatorToken) });
    }
    if (operatorToken) {
      cleanupOperations.push({
        name: "threads",
        run: () => deleteTrackedThreads(request, operatorToken, trackedThreads, RETRY_PROOF_PROMPT),
      });
    }
    if (originalConfig) {
      cleanupOperations.push({ name: "settings", run: () => restoreConfig(request, adminToken, originalConfig!) });
    }
    expect(await runCleanup(cleanupOperations)).toEqual([]);
  }
});
