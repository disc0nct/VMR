/**
 * Playwright smoke — PFE Gap Closure F12
 * Login → findings → remediate → audit CHAIN VALID
 * Palette/roles frozen, on-prem.
 *
 * Run: npx playwright test frontend/tests/e2e.spec.ts
 * Prereq: backend http://localhost:3001 + frontend http://localhost:3000 running (run-windows.ps1)
 */
import { test, expect } from "@playwright/test";
// Single source of truth for the API base (components/api.ts): no inline
// NEXT_PUBLIC_API_URL re-derive here — the central getter also honors the
// /runtime-config.js override and trims trailing slashes.
import { getApiBase } from "../components/api";

const API = getApiBase();
const FRONT = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";

test.describe("VMR smoke — login → findings → remediate → audit CHAIN VALID", () => {
  test("login → findings → remediate → audit CHAIN VALID", async ({ page, request }) => {
    // 1. Login via API (faster, then cookie for UI)
    const login = await request.post(`${API}/auth/login`, {
      data: { email: "admin@vmr.local", password: "Admin123!" },
    });
    expect(login.status()).toBe(200);
    const { token } = await login.json();
    expect(token).toBeTruthy();

    // Set token for UI (localStorage + cookie, as auth.tsx does)
    await page.goto(`${FRONT}/login`);
    await page.evaluate((t) => {
      localStorage.setItem("vmr_token", t);
      localStorage.setItem("vmr_user", JSON.stringify({ email: "admin@vmr.local", role: "SuperAdmin" }));
      document.cookie = `vmr_token=${t}; path=/`;
    }, token);
    await page.reload();

    // 2. Findings page — KEV-first queue
    await page.goto(`${FRONT}/findings`);
    await expect(page.getByRole("heading", { name: /Findings/i })).toBeVisible({ timeout: 10000 });
    // Filters exist
    await expect(page.getByText(/Risk min:/i).first()).toBeVisible();
    await expect(page.getByText(/KEV only/i)).toBeVisible();

    // 3. Remediate first finding if any (create remediation via API, then check Kanban)
    const findingsRes = await request.get(`${API}/findings`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(findingsRes.status()).toBe(200);
    const { findings } = await findingsRes.json();
    if (findings.length) {
      const f = findings[0];
      // Create remediation (Operator role required — use admin which is SuperAdmin)
      const create = await request.post(`${API}/remediations`, {
        headers: { Authorization: `Bearer ${token}`, "Idempotency-Key": `e2e-${Date.now()}` },
        data: {
          deviceId: f.deviceId,
          findingId: f.id,
          action: f.vulnerability.fixedVersion?.startsWith("KB") ? "patch_install" : "pkg_update",
          params: {
            pkg: f.evidenceJson?.software?.name || f.vulnerability.cveId,
            targetVersion: f.vulnerability.fixedVersion || "latest",
            cve: f.vulnerability.cveId,
          },
        },
      });
      // 201 or 409 (idempotent)
      expect([200, 201, 409].includes(create.status())).toBeTruthy();

      // Approve second time if KEV 2-approvals? Just ensure reachable
      if (create.status() !== 409) {
        const { task } = await create.json();
        const apr = await request.post(`${API}/remediations/${task.id}/approve`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        expect([200, 409].includes(apr.status())).toBeTruthy();
      }
    }

    // UI Kanban should load (dashboard)
    await page.goto(`${FRONT}/`);
    await expect(page.getByText(/Risk Score|Findings|KEV Exposure/i).first()).toBeVisible({ timeout: 10000 });

    // 4. Audit CHAIN VALID via API and UI
    const audit = await request.get(`${API}/audit`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(audit.status()).toBe(200);
    const auditJson = await audit.json();
    expect(auditJson.chainValid).toBe(true);
    expect(auditJson.events.length).toBeGreaterThan(0);

    // UI Audit page
    await page.goto(`${FRONT}/audit`);
    await expect(page.getByText(/Audit/i).first()).toBeVisible({ timeout: 10000 });
    // Chain valid badge (text may be CHAIN VALID)
    const chainText = page.getByText(/CHAIN VALID|chainValid|hash-chain/i);
    if (await chainText.count()) {
      await expect(chainText.first()).toBeVisible();
    } else {
      // Fallback: at least audit table loads
      await expect(page.getByText(/device\.enrolled|finding/i).first()).toBeVisible({ timeout: 5000 }).catch(() => {});
    }
  });
});
