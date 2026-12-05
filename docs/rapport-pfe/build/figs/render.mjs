import { chromium } from "playwright";
import { pages, CSS, OUT } from "./figs1.mjs";
import * as f2 from "./figs2.mjs";

const all = {
  ...pages,
  erd: f2.erd,
  state: f2.stateMachine,
  sequence: f2.sequence,
  zones: f2.zones,
  risk: f2.risk,
  gantt: f2.gantt,
  pyra: f2.pyra,
  policy: f2.policy,
};

// No pinned executable: Playwright resolves the browser that matches its own
// version. A hardcoded revision (chromium-1247) goes stale on the next upgrade.
const browser = await chromium.launch();
const ctx = await browser.newContext({
  viewport: { width: 1000, height: 900 },
  deviceScaleFactor: 2,
});
const page = await ctx.newPage();

for (const [name, body] of Object.entries(all)) {
  const html = `<!doctype html><html><head><meta charset="utf-8"><style>${CSS}</style></head><body>${body}</body></html>`;
  await page.setContent(html, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(120);
  const path = `${OUT}/${name}.png`;
  await page.screenshot({ path, fullPage: true });
  const box = await page.evaluate(() => ({
    w: document.body.scrollWidth,
    h: document.body.scrollHeight,
  }));
  console.log(`${name.padEnd(12)} ${box.w}x${box.h} -> ${path}`);
}

await browser.close();
