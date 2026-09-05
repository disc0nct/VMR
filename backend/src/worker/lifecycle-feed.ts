/**
 * Weekly EOL-date refresh from endoflife.date (offline-safe, never throws).
 *
 * The LifecycleRelease catalog is otherwise a hand-seeded snapshot and goes
 * stale silently; this worker re-syncs eolDate per [product, cycle] from the
 * public feed and records freshness in platformSetting so the UI can show
 * "Lifecycle data as of …" (+ a staleness warning past 14 days).
 *
 * Writer contract (lib/lifecycle-sync.ts): this module writes ONLY
 * LifecycleRelease rows + lifecycle_feed_* platformSetting keys + audit
 * events — never Device columns. Feed rows only ever overwrite eolDate (a
 * null feed date means "still supported", matching lifecycleStateFor);
 * extendedDate/extendedKind are set only when the feed provides an
 * extended-support date and are never clobbered with nulls.
 *
 * Startup cron lives at the bottom of this file (report/routes.ts shape:
 * first run 60s after boot, then every 7d, skipped when NODE_ENV=test).
 * lifecycle/routes.ts imports this module for its side effects; the exported
 * refreshLifecycleFeed() itself never self-skips so tests can call it
 * directly under NODE_ENV=test.
 */
import { prisma, isDbAvailable } from '../lib/prisma.js';

// Exact normalizeOs product vocabulary (lib/lifecycle.ts) — the lifecycle
// join only matches these verbatim, so the feed syncs exactly these.
export const FEED_PRODUCTS = [
  'ubuntu',
  'debian',
  'rhel',
  'centos',
  'almalinux',
  'rocky-linux',
  'oracle-linux',
  'windows-server',
  'windows',
] as const;

const KEY_UPDATED_AT = 'lifecycle_feed_updated_at';
const KEY_STATUS = 'lifecycle_feed_status';
const KEY_DETAIL = 'lifecycle_feed_detail';
export const FEED_SETTING_KEYS = [KEY_UPDATED_AT, KEY_STATUS, KEY_DETAIL] as const;

const FETCH_TIMEOUT_MS = 15000;
const POLITE_GAP_MS = 500;
const STALE_AFTER_DAYS = 14;

export interface FeedRefreshResult {
  added: number;
  updated: number;
  failed: number;
}

export interface FeedStatus {
  updatedAt: string | null;
  status: string | null;
  detail: string | null;
  rows: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// Accept "2027-06-01" (+ optional time suffix); anything else → null.
function parseFeedDate(v: unknown): Date | null {
  if (typeof v !== 'string') return null;
  const m = v.trim().match(/^(\d{4}-\d{2}-\d{2})/);
  if (!m) return null;
  const d = new Date(m[1] + 'T00:00:00.000Z');
  return Number.isNaN(d.getTime()) ? null : d;
}

// The feed has two shapes and both drift over time — normalize to a cycle
// array or return null (caller skips the product with a warn, never throws).
function extractCycles(payload: any): any[] | null {
  if (!payload || typeof payload !== 'object') return null;
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload.result)) return payload.result;
  if (payload.result && typeof payload.result === 'object') {
    for (const k of ['releases', 'cycles', 'data']) {
      if (Array.isArray(payload.result[k])) return payload.result[k];
    }
  }
  for (const k of ['releases', 'cycles', 'data']) {
    if (Array.isArray(payload[k])) return payload[k];
  }
  return null;
}

function cycleName(c: any): string | null {
  for (const k of ['cycle', 'name', 'releaseCycle', 'release', 'version']) {
    const v = c?.[k];
    if (typeof v === 'string' && v.trim()) return v.trim();
    if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  }
  return null;
}

// Returns the eolDate to store, or undefined when the cycle carries no usable
// EOL info (caller skips the cycle so a dateless feed row can never flip a
// known-EOL release back to "supported").
function eolDateFromCycle(c: any): Date | null | undefined {
  // v1 shape: explicit isEol flag + eolFrom date.
  if (typeof c?.isEol === 'boolean') {
    if (!c.isEol) return null; // still supported
    return parseFeedDate(c.eolFrom ?? c.eol) ?? undefined;
  }
  // v0 shape: eol is a date string, false (supported), or true (EOL, no date).
  const e = c?.eol ?? c?.eolFrom;
  if (e === false) return null;
  if (e === true) return undefined;
  if (typeof e === 'string') return parseFeedDate(e) ?? undefined;
  return undefined;
}

// Only genuine extended-support dates map here (v1 eoesFrom-style fields).
// eoasFrom (end of ACTIVE support) and v0 `support` deliberately do NOT map:
// they are not extended support and must not touch extendedDate.
function extendedDateFromCycle(c: any): Date | null {
  for (const k of ['eoesFrom', 'extendedSupportUntil', 'esmUntil', 'esuUntil', 'extendedUntil']) {
    const d = parseFeedDate(c?.[k]);
    if (d) return d;
  }
  return null;
}

async function fetchJson(url: string): Promise<{ ok: boolean; status: number; json: any }> {
  const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!res.ok) return { ok: false, status: res.status, json: null };
  try {
    return { ok: true, status: res.status, json: await res.json() };
  } catch {
    return { ok: false, status: res.status, json: null };
  }
}

// v1 first, v0 fallback on non-200/unparseable. Returns null when the product
// cannot be synced (caller counts it failed, keeps old rows).
async function fetchProductCycles(product: string): Promise<any[] | null> {
  try {
    const v1 = await fetchJson(`https://endoflife.date/api/v1/products/${product}`);
    if (v1.ok) {
      const cycles = extractCycles(v1.json);
      if (cycles) return cycles;
      console.warn(`[lifecycle-feed] v1 unparseable for ${product}, trying v0`);
    }
    const v0 = await fetchJson(`https://endoflife.date/api/${product}.json`);
    if (v0.ok) {
      const cycles = extractCycles(v0.json);
      if (cycles) return cycles;
    }
    console.warn(`[lifecycle-feed] skipping ${product}: v1 status=${v1.status}, v0 status=${v0.status}`);
    return null;
  } catch (e) {
    console.warn(`[lifecycle-feed] skipping ${product}: ${String(e).slice(0, 120)}`);
    return null;
  }
}

async function setSetting(key: string, value: string): Promise<void> {
  await prisma.platformSetting.upsert({ where: { key }, update: { value }, create: { key, value } });
}

async function auditFeed(action: 'lifecycle.feed_updated' | 'lifecycle.feed_failed', afterJson: any): Promise<void> {
  try {
    const mod: any = await import('../modules/audit/routes.js');
    if (mod.appendAudit) await mod.appendAudit({ action, targetType: 'lifecycle_feed', targetId: 'endoflife.date', afterJson });
  } catch {}
}

export async function refreshLifecycleFeed(products: readonly string[] = FEED_PRODUCTS): Promise<FeedRefreshResult> {
  const out: FeedRefreshResult = { added: 0, updated: 0, failed: 0 };
  let firstError: string | null = null;
  try {
    if (!(await isDbAvailable())) {
      console.warn('[lifecycle-feed] DB unavailable — keeping old lifecycle data');
      return { added: 0, updated: 0, failed: products.length };
    }
    const list = [...products];
    for (let i = 0; i < list.length; i++) {
      const product = list[i];
      try {
        const cycles = await fetchProductCycles(product);
        if (!cycles) {
          out.failed++;
          continue;
        }
        for (const c of cycles) {
          try {
            const cycle = cycleName(c);
            if (!cycle) continue;
            const eolDate = eolDateFromCycle(c);
            if (eolDate === undefined) continue; // no usable EOL info — never clobber
            const data: any = { eolDate, estimated: false, source: 'endoflife.date' };
            const extDate = extendedDateFromCycle(c);
            if (extDate) data.extendedDate = extDate; // only when provided — never null
            // extendedKind untouched: the feed carries no kind token in our vocabulary
            const existing = await prisma.lifecycleRelease.findUnique({
              where: { product_cycle: { product, cycle } },
            });
            await prisma.lifecycleRelease.upsert({
              where: { product_cycle: { product, cycle } },
              update: data,
              create: { product, cycle, ...data },
            });
            if (existing) out.updated++;
            else out.added++;
          } catch (e) {
            console.warn(`[lifecycle-feed] skipping cycle for ${product}: ${String(e).slice(0, 120)}`);
          }
        }
      } catch (e) {
        out.failed++;
        if (!firstError) firstError = String(e).slice(0, 120);
        console.warn(`[lifecycle-feed] product ${product} failed: ${String(e).slice(0, 120)}`);
      }
      if (i < list.length - 1) await sleep(POLITE_GAP_MS);
    }

    const synced = out.added + out.updated;
    if (synced > 0) {
      const nowIso = new Date().toISOString();
      const detail = `${out.added} added, ${out.updated} updated`.slice(0, 200);
      try {
        await setSetting(KEY_UPDATED_AT, nowIso);
        await setSetting(KEY_STATUS, 'ok');
        await setSetting(KEY_DETAIL, detail);
      } catch (e) {
        console.warn(`[lifecycle-feed] failed to persist feed status: ${String(e).slice(0, 120)}`);
      }
      await auditFeed('lifecycle.feed_updated', { added: out.added, updated: out.updated, failed: out.failed });
    } else {
      const detail = `0 synced, ${out.failed} failed${firstError ? ': ' + firstError : ''}`.slice(0, 200);
      try {
        await setSetting(KEY_STATUS, 'error');
        await setSetting(KEY_DETAIL, detail);
      } catch (e) {
        console.warn(`[lifecycle-feed] failed to persist feed status: ${String(e).slice(0, 120)}`);
      }
      await auditFeed('lifecycle.feed_failed', { failed: out.failed, error: firstError });
    }
    return out;
  } catch (e) {
    // NEVER break the caller: total failure keeps old data, status error.
    console.warn(`[lifecycle-feed] refresh aborted: ${String(e).slice(0, 200)}`);
    try {
      await setSetting(KEY_STATUS, 'error');
      await setSetting(KEY_DETAIL, `refresh aborted: ${String(e).slice(0, 160)}`.slice(0, 200));
    } catch {}
    await auditFeed('lifecycle.feed_failed', { error: String(e).slice(0, 200) });
    return out;
  }
}

export async function getFeedStatus(): Promise<FeedStatus> {
  const rows = await prisma.lifecycleRelease.count();
  const settings = await prisma.platformSetting.findMany({ where: { key: { in: [...FEED_SETTING_KEYS] } } });
  const byKey = new Map(settings.map((s: any) => [s.key, s.value]));
  return {
    updatedAt: byKey.get(KEY_UPDATED_AT) ?? null,
    status: byKey.get(KEY_STATUS) ?? null,
    detail: byKey.get(KEY_DETAIL) ?? null,
    rows,
  };
}

export const LIFECYCLE_FEED_STALE_AFTER_MS = STALE_AFTER_DAYS * 86400000;

// Weekly cron — refresh EOL dates, also on startup after 60s (skip in test)
if (process.env.NODE_ENV !== 'test') {
  const intervalMs = 7 * 24 * 60 * 60 * 1000;
  setTimeout(() => {
    refreshLifecycleFeed().catch(() => {});
  }, 60 * 1000);
  setInterval(() => {
    refreshLifecycleFeed().catch(() => {});
  }, intervalMs);
}
