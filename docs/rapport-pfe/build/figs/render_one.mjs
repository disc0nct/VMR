// Re-renders a single figure by name, so a one-figure correction does not
// rewrite every PNG in figs/out.
//
//   node docs/rapport-pfe/build/figs/render_one.mjs erd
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

const name = process.argv[2];
if (!name || !all[name]) {
  console.error(`usage: node render_one.mjs <${Object.keys(all).join("|")}>`);
  process.exit(2);
}

const EXE = "C:/Users/disc0nect/AppData/Local/ms-playwright/chromium-1247/chrome-win64/chrome.exe";
const browser = await chromium.launch({ executablePath: EXE });
const ctx = await browser.newContext({
  viewport: { width: 1000, height: 900 },
  deviceScaleFactor: 2,
});
const page = await ctx.newPage();

const html = `<!doctype html><html><head><meta charset="utf-8"><style>${CSS}</style></head><body>${all[name]}</body></html>`;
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

await browser.close();
