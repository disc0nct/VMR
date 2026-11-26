/**
 * Captures the report screenshots from a LIVE VMR instance.
 *
 * Prereq: backend :3001 + frontend :3000 running (run-windows.ps1), dev.db seeded.
 * Run:    node docs/rapport-pfe/build/shots.mjs
 *
 * The images land in docs/rapport-pfe/screenshots/ under the same names the
 * report build already references, so no content change is needed to swap them.
 */
import { chromium } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const API = process.env.VMR_API || 'http://localhost:3001/api/v1';
const FRONT = process.env.VMR_FRONT || 'http://localhost:3000';
const OUT = path.resolve('docs/rapport-pfe/screenshots');

const VIEWPORT = { width: 1440, height: 920 };

function log(...a) { console.log('[shots]', ...a); }

async function main() {
  fs.mkdirSync(OUT, { recursive: true });

  const res = await fetch(`${API}/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'admin@vmr.local', password: 'Admin123!' }),
  });
  if (!res.ok) throw new Error(`login ${res.status}`);
  const { token } = await res.json();

  const devicesRes = await fetch(`${API}/devices`, { headers: { authorization: `Bearer ${token}` } });
  const devicesJson = await devicesRes.json();
  const devices = devicesJson.devices || devicesJson;
  const win7 = devices.find((d) => /windows-7/i.test(d.hostname)) || devices[0];
  log('devices', devices.map((d) => d.hostname).join(', '), '| detail:', win7.hostname);

  // The workspace pins an older @playwright/test than the browsers already
  // installed on this machine; use an installed chromium when the exact
  // revision Playwright expects is absent (no network install required).
  const pwRoot = path.join(process.env.USERPROFILE || process.env.HOME || '', 'AppData', 'Local', 'ms-playwright');
  let executablePath = process.env.VMR_CHROME;
  if (!executablePath && fs.existsSync(pwRoot)) {
    const candidates = fs.readdirSync(pwRoot)
      .filter((d) => /^chromium-\d+$/.test(d))
      .map((d) => path.join(pwRoot, d, 'chrome-win64', 'chrome.exe'))
      .filter((p) => fs.existsSync(p));
    executablePath = candidates.sort().pop();
  }
  const browser = await chromium.launch(executablePath ? { executablePath } : {});
  const ctx = await browser.newContext({
    viewport: VIEWPORT,
    deviceScaleFactor: 1.5,
    colorScheme: 'light',
    locale: 'en-GB',
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(30000);

  // Authenticate through the UI's own storage contract (same as e2e.spec.ts).
  await page.goto(`${FRONT}/login`, { waitUntil: 'domcontentloaded' });
  await page.evaluate((t) => {
    localStorage.setItem('vmr_token', t);
    localStorage.setItem('vmr_user', JSON.stringify({ email: 'admin@vmr.local', role: 'SuperAdmin' }));
    document.cookie = `vmr_token=${t}; path=/`;
  }, token);

  async function waitQuiet() {
    await page.evaluate(() => document.fonts?.ready);
    await page.waitForTimeout(1200); // charts animate; pollers settle
  }

  async function shot(name, url, ready) {
    await page.goto(`${FRONT}${url}`, { waitUntil: 'domcontentloaded' });
    if (ready) await ready();
    await waitQuiet();
    // No dialog, no toast, no customize panel in a report figure.
    await page.keyboard.press('Escape').catch(() => {});
    await page.waitForTimeout(250);
    const file = path.join(OUT, `${name}.jpg`);
    await page.screenshot({ path: file, type: 'jpeg', quality: 88, animations: 'disabled' });
    const { width, height } = await page.evaluate(() => ({ width: innerWidth, height: innerHeight }));
    log('saved', name, `${width}x${height}@1.5`);
  }

  // 1. Dashboard
  await shot('dashboard-overview', '/', async () => {
    await page.getByRole('heading', { name: 'Dashboard', exact: true }).waitFor();
    await page.getByText(/FINDINGS/i).first().waitFor();
    await page.getByText(/HOSTS/i).first().waitFor();
  });

  // 2. Findings queue (flat view: one row per finding, KEV marked)
  await page.evaluate(() => localStorage.setItem('vmr-findings-view', 'flat'));
  await shot('findings-queue', '/findings', async () => {
    await page.getByRole('heading', { name: /Findings/i }).first().waitFor();
    await page.getByText(/KEV only/i).first().waitFor();
    const view = page.getByRole('tablist', { name: 'Table view' });
    if (await view.count()) await view.getByRole('tab', { name: 'All', exact: true }).click();
    await page.locator('table').getByText(/CVE-|EOL-/).first().waitFor({ timeout: 30000 });
    await page.getByText(/Rows 0–/i).first().waitFor({ timeout: 30000 }).catch(() => {});
  });

  // 3. Remediation board, filtered to verified tasks. The state bar keeps the
  //    whole population (including failures) on screen.
  await shot('remediations-queue', '/remediations', async () => {
    await page.getByRole('heading', { name: /Remediations/i }).first().waitFor();
    const status = page.getByRole('tablist', { name: 'Status filter' });
    await status.waitFor();
    await status.getByRole('tab', { name: /Verified/ }).click();
    await page.locator('table').getByText(/verified/i).first().waitFor({ timeout: 30000 });
  });

  // 4. Fleet view
  await shot('devices', '/devices', async () => {
    await page.getByRole('heading', { name: /Devices/i }).first().waitFor();
    await page.getByText(win7.hostname).first().waitFor();
  });

  // 5. Device detail
  await shot('device-detail', `/devices/${win7.id}`, async () => {
    await page.getByRole('heading', { name: /Device details/i }).first().waitFor();
    await page.getByText(win7.hostname).first().waitFor();
    await page.getByText(/FINDINGS \(/i).first().waitFor();
  });

  // 6. Reports / compliance
  await shot('reports-compliance', '/reports', async () => {
    await page.getByRole('heading', { name: /Reports/i }).first().waitFor();
    await page.getByText(/COMPLIANCE METRICS/i).first().waitFor();
    await page.getByText(/RISK BURNDOWN/i).first().waitFor();
  });

  // 7. Audit trail, with the chain verdict on screen
  await page.goto(`${FRONT}/audit`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { name: /Audit Trail/i }).first().waitFor();
  // The button's accessible name is its aria-label, not its visible text.
  const verify = page.getByRole('button', { name: /Recompute the entire hash chain/i });
  await verify.waitFor({ timeout: 90000 });
  await verify.click();
  await page.getByText(/^\d[\d,]* events ·/).first().waitFor({ timeout: 120000 }).catch(() => {});
  await page.locator('text=/remediation|device|finding/i').first().waitFor();
  await waitQuiet();
  await page.keyboard.press('Escape').catch(() => {});
  await page.screenshot({ path: path.join(OUT, 'audit-chain-valid.jpg'), type: 'jpeg', quality: 88, animations: 'disabled' });
  log('saved audit-chain-valid');

  await browser.close();
  log('done');
}

main().catch((e) => { console.error('[shots] FAILED', e); process.exit(1); });
