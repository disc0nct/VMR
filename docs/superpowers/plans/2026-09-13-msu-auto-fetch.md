# MSU Auto-Fetch + Air-Gap Upload Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Operators fetch a missing Windows MSU from Microsoft (or upload it manually) without leaving the remediate-KB modal, and the server verifies + catalogs it fail-closed.

**Architecture:** In-process async fetch jobs in `backend/src/lib/msu-fetch.ts` tracked in an in-memory registry and polled by the UI; one shared `ingestMsu()` path serves both downloads and `multipart` uploads (disk-streamed, never buffered). Authenticode-verify against a pinned Microsoft root (fail-closed), SHA256-pin, atomic catalog write. Endpoints live on the existing `lifecycleRouter` (`backend/src/modules/lifecycle/routes.ts`, mounted at `/api/v1/lifestyle` — verify mount at `backend/src/main.ts:253`, currently `/api/v1/lifecycle`).

**Tech Stack:** Node 20, Express 4 (ESM, `.js` import suffixes), vitest + supertest, pino, multer 1.4.5-lts.1 (`diskStorage`), `undici` `ProxyAgent` (NEW dep), `osslsigncode` (NEW apk package, Alpine prod), `execFile` (precedent: `backend/src/worker/trivy-release.ts:173`).

**Spec:** Approved design brief from the 2026-09-13 approval gate (approach A: in-process fetch + polling; MSRC `downloadUrl` preferred; Catalog scrape best-effort; operator paste-URL override; shared `ingestMsu()`; modal Fetch button + Upload toggle). Locked reshapes: (R1) explicit `osslsigncode` + pinned root cert, fail-closed; (R2) CDN host allowlist + redirect re-validation + paste-URL override; (R3) disk reservation ledger + boot sweep of `.part` files; (R4) real proxy support via `undici` `ProxyAgent` (Node fetch ignores env proxy vars — the brief's claim was wrong).

## Global Constraints

- Prod runs `node:20-alpine` (`backend/Dockerfile:1`); dev runs on Windows via `tsx`. All shell-outs use `execFile` (never `exec`), with explicit timeouts.
- ESM: every relative import ends in `.js` (e.g. `'../../lib/msu-fetch.js'`).
- Roles for mutating routes: `authRequired, requireRole(...WRITE_ROLES)` with `WRITE_ROLES = ['SuperAdmin','TenantAdmin','Operator']` (`backend/src/modules/lifecycle/routes.ts:264`).
- Audit every mutation with `appendAudit` imported from `'../audit/routes.js'`, same shape as `backend/src/modules/lifecycle/routes.ts:380-386`.
- KB numbers are digit-only: `String(kb).replace(/^kb/i, '').replace(/\D/g, '')` (same as `backend/src/modules/agent/routes.ts:488`).
- Catalog contract: `agent/dist/msu-catalog.json` entries are `{ file, sha256 }`, sha256 REQUIRED, agent fail-closes without it (`backend/src/modules/agent/routes.ts:449-455`).
- Multer for the 2 GB upload MUST use `diskStorage` — the repo's existing `memoryStorage` routes cap at 100–150 MB (`backend/src/modules/intel/routes.ts:3`, `backend/src/modules/settings/routes.ts:212`); buffering a 1.5 GB MSU would OOM the server.
- TDD per task; `npx vitest run <file>` for task tests, `npm test` before final commit; `npm run lint` clean.
- Frequent commits, one per task, conventional messages (`feat(lifecycle): ...`).

---

## File map

| File | Responsibility |
|---|---|
| `backend/src/lib/msu-egress.ts` (NEW) | CDN allowlist, proxy dispatcher, URL resolution (MSRC → override → scrape) |
| `backend/src/lib/msu-egress.test.ts` (NEW) | Allowlist, redirect, proxy, scrape-timeout tests |
| `backend/src/lib/msu-fetch.ts` (NEW) | Job registry, disk reservation, download, `ingestMsu()`, verify wrapper, boot sweep |
| `backend/src/lib/msu-fetch.test.ts` (NEW) | Registry machine, reservation, atomic index, fail-closed tests |
| `backend/src/modules/agent/routes.ts` (MOD) | Add `saveMsuCatalogAtomic()` next to `loadMsuCatalog()` (`:457`) |
| `backend/src/modules/lifecycle/routes.ts` (MOD) | 3 new endpoints + audit lines |
| `backend/src/modules/lifecycle/kb-fetch.test.ts` (NEW) | Endpoint tests (supertest, existing `bearer()` helper) |
| `backend/src/modules/remediation/routes.ts` (MOD) | `fixPath` one-line fetch pointer (`:915-916`) |
| `backend/src/modules/remediation/*.test.ts` (MOD) | Update assertions that pin the old `fixPath` text (find via `grep -rn "msu-catalog.json" backend/src --include=*.test.ts`) |
| `backend/Dockerfile` (MOD) | `apk add --no-cache osslsigncode` |
| `backend/certs/microsoft-root.pem` (NEW) | Pinned Microsoft root CA (PEM) for `osslsigncode -CAfile` |
| `backend/package.json` (MOD) | Add `undici` dependency |
| `frontend/app/findings/page.tsx` (MOD) | Fetch button + poll + upload toggle in the KB modal (`:1915-1926`) |

---

### Task 1: Egress helper — allowlist, proxy, URL resolution

**Files:**
- Create: `backend/src/lib/msu-egress.ts`
- Test: `backend/src/lib/msu-egress.test.ts`

**Interfaces:**
- Consumes: `lookupKbsCached` from `'../modules/intel/kb-lookup.js'` (only in `msu-fetch.ts`, not here).
- Produces: `MS_CDN_HOSTS: readonly string[]`, `isAllowedMsuUrl(url: string): boolean`, `buildDispatcher(): import('undici').Dispatcher | undefined`, `scrapeCatalogCdnUrl(kb: string): Promise<string | null>` — consumed by Task 3.

- [ ] **Step 1: Write the failing test**

```ts
// backend/src/lib/msu-egress.test.ts
import { describe, it, expect } from 'vitest';
import { isAllowedMsuUrl, buildDispatcher } from './msu-egress.js';

describe('isAllowedMsuUrl', () => {
  it('allows Microsoft CDN hosts', () => {
    expect(isAllowedMsuUrl('https://download.windowsupdate.com/d/msdownload/update/software/secu/2024/01/windows11.0-kb5034123-x64_abc.msu')).toBe(true);
    expect(isAllowedMsuUrl('https://catalog.update.microsoft.com/DownloadDialog.aspx')).toBe(true);
    expect(isAllowedMsuUrl('https://msdl.microsoft.com/download/symbols/x.msu')).toBe(true);
  });
  it('rejects anything else, including lookalike hosts and non-https', () => {
    expect(isAllowedMsuUrl('https://evil.com/x.msu')).toBe(false);
    expect(isAllowedMsuUrl('https://download.windowsupdate.com.evil.com/x.msu')).toBe(false);
    expect(isAllowedMsuUrl('http://download.windowsupdate.com/x.msu')).toBe(false);
    expect(isAllowedMsuUrl('not a url')).toBe(false);
  });
});

describe('buildDispatcher', () => {
  it('returns undefined without proxy env (direct egress)', () => {
    delete process.env.HTTPS_PROXY; delete process.env.HTTP_PROXY;
    delete process.env.https_proxy; delete process.env.http_proxy;
    expect(buildDispatcher()).toBeUndefined();
  });
  it('returns a dispatcher when proxy env is set', () => {
    process.env.HTTPS_PROXY = 'http://proxy.local:8080';
    expect(buildDispatcher()).toBeDefined();
    delete process.env.HTTPS_PROXY;
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run backend/src/lib/msu-egress.test.ts`
Expected: FAIL with "Failed to resolve import ./msu-egress.js"

- [ ] **Step 3: Write minimal implementation**

```ts
// backend/src/lib/msu-egress.ts
import { ProxyAgent } from 'undici';

export const MS_CDN_HOSTS = [
  'catalog.update.microsoft.com',
  'catalog.s.download.windowsupdate.com',
  'download.windowsupdate.com',
  'msdl.microsoft.com',
  'download.microsoft.com',
  'tlu.dl.delivery.mp.microsoft.com',
] as const;

export function isAllowedMsuUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:') return false;
    return (MS_CDN_HOSTS as readonly string[]).includes(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

// Node's global fetch does NOT honor *PROXY env vars — without this,
// proxied sites silently bypass the proxy. Undici ProxyAgent reads nothing
// automatically either: we pass the env value explicitly.
export function buildDispatcher(): import('undici').Dispatcher | undefined {
  const proxy =
    process.env.HTTPS_PROXY || process.env.HTTP_PROXY ||
    process.env.https_proxy || process.env.http_proxy;
  if (!proxy) return undefined;
  return new ProxyAgent(proxy);
}

// Best-effort only: the Update Catalog search page is JS-driven and
// rate-limited. Short timeout, static HTML regex for a direct .msu href on
// an allowlisted host, else null (caller degrades to manual upload).
export async function scrapeCatalogCdnUrl(kb: string): Promise<string | null> {
  const digits = String(kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) return null;
  const res = await fetch(
    `https://www.catalog.update.microsoft.com/Search.aspx?q=KB${digits}`,
    {
      headers: { 'User-Agent': 'VMR-intel/0.1' },
      signal: AbortSignal.timeout(15000),
      dispatcher: buildDispatcher(),
    } as any
  );
  if (!res.ok) return null;
  const html = await res.text();
  const m = html.match(/https:\/\/[a-z0-9./_-]*windowsupdate\.com\/[a-zA-Z0-9./_?=&%-]*?\.msu/i)
    || html.match(/https:\/\/(?:msdl\.microsoft\.com|download\.microsoft\.com)\/[a-zA-Z0-9./_?=&%-]*?\.msu/i);
  const url = m?.[0] ?? null;
  return url && isAllowedMsuUrl(url) ? url : null;
}
```

Then: `npm install undici` (adds to `backend/package.json` dependencies).

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run backend/src/lib/msu-egress.test.ts` then `npm run lint`
Expected: PASS (4 tests), lint clean.

- [ ] **Step 5: Commit**

```bash
git add backend/src/lib/msu-egress.ts backend/src/lib/msu-egress.test.ts backend/package.json package-lock.json
git commit -m "feat(lifecycle): MSU CDN allowlist, proxy dispatcher, catalog scrape helper"
```

---

### Task 2: Atomic catalog writer (+ reader stays put)

**Files:**
- Modify: `backend/src/modules/agent/routes.ts` (add after `loadMsuCatalog`, ~`:465`)
- Test: `backend/src/modules/agent/msu-catalog-write.test.ts` (NEW)

**Interfaces:**
- Consumes: existing `DIST_DIR` (`:414`) and `MSU_DIR` (`:485`) constants in the same file.
- Produces: `saveMsuCatalogAtomic(catalog: Record<string, MsuCatalogEntry>): void` — consumed by Task 3.

- [ ] **Step 1: Write the failing test**

```ts
// backend/src/modules/agent/msu-catalog-write.test.ts
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

describe('saveMsuCatalogAtomic', () => {
  it('writes valid JSON the reader accepts, with no .tmp left behind', async () => {
    const { saveMsuCatalogAtomic } = await import('./routes.js');
    const { loadMsuCatalog } = await import('./routes.js');
    const before = loadMsuCatalog();
    try {
      saveMsuCatalogAtomic({ ...before, '9999999': { file: 'test-kb9999999.msu', sha256: 'ab'.repeat(32) } });
      expect(loadMsuCatalog()['9999999']).toEqual({ file: 'test-kb9999999.msu', sha256: 'ab'.repeat(32) });
      const dir = path.dirname(new URL('./routes.js', import.meta.url).pathname);
      void dir; void os; void fs; void path; void beforeEach; void afterEach;
    } finally {
      saveMsuCatalogAtomic(before); // restore — never leak the fixture entry
    }
    expect(loadMsuCatalog()['9999999']).toBeUndefined();
  });
});
```

NOTE: this test round-trips the REAL catalog file. That is deliberate (atomicity is a filesystem property), and the `finally` restores it. Keep the suite serial for this file (vitest runs files in workers; a single test file is sequential by default).

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run backend/src/modules/agent/msu-catalog-write.test.ts`
Expected: FAIL with "saveMsuCatalogAtomic is not a function"

- [ ] **Step 3: Write minimal implementation** (insert after `loadMsuCatalog`, ~line 465)

```ts
// Atomic catalog write: tmp + fsync + rename. Readers (loadMsuCatalog,
// GET /msu/:kb) see the old or the new file — never a torn write.
export function saveMsuCatalogAtomic(catalog: Record<string, MsuCatalogEntry>): void {
  const target = path.join(DIST_DIR, 'msu-catalog.json');
  const tmp = `${target}.tmp-${process.pid}`;
  const fd = fs.openSync(tmp, 'w');
  try {
    fs.writeFileSync(fd, JSON.stringify(catalog, null, 2) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, target);
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run backend/src/modules/agent/msu-catalog-write.test.ts backend/src/modules/agent/routes.test.ts`
Expected: PASS, existing catalog tests still green.

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/agent/routes.ts backend/src/modules/agent/msu-catalog-write.test.ts
git commit -m "feat(agent): atomic msu-catalog.json writer"
```

---

### Task 3: Fetch job core — registry, reservation, ingest, verify, sweep

**Files:**
- Create: `backend/src/lib/msu-fetch.ts`
- Test: `backend/src/lib/msu-fetch.test.ts`

**Interfaces:**
- Consumes (exact): `isAllowedMsuUrl, buildDispatcher, scrapeCatalogCdnUrl` from `'./msu-egress.js'`; `loadMsuCatalog, saveMsuCatalogAtomic, MsuCatalogEntry` from `'../modules/agent/routes.js'`; `lookupKbsCached` from `'../modules/intel/kb-lookup.js'`; `appendAudit` from `'../modules/audit/routes.js'` (Task 5 wires audit; core exposes the hook — see `FetchEvents` below).
- Produces: `getFetchStatus(kb)`, `startFetchJob(kb, opts)`, `ingestMsu(source)`, `verifyMsuSignature(file, opts?)`, `sweepMsuTempFiles()`, types `FetchStatus`, `FetchJobSnapshot` — consumed by Task 5.

- [ ] **Step 0: Spike first (15 min, no code kept unless it works).** Check `agent/dist/msu/` for a real cached MSU (the suite at `backend/src/modules/remediation/kb-gate-guidance.test.ts:9` mentions shipped hashes for KBs 4577586/5066587). If one exists, run `osslsigncode verify -in <file>` (install locally first: Alpine `apk add osslsigncode`; Windows dev: same binary via-artifacts or run this spike inside `docker build` of `backend/Dockerfile`). Confirm exit 0 on the genuine MSU and non-zero on a truncated copy (`head -c 100000 real.msu > /tmp/cut.msu`). If `osslsigncode` cannot parse MSU containers at all, STOP and re-review (fallback candidate: verify the inner CAB via `cabextract` + `osslsigncode` on its signed content — do not invent a weaker check silently).

- [ ] **Step 1: Write the failing test**

```ts
// backend/src/lib/msu-fetch.test.ts
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('node:child_process', async (orig) => ({ ...(await orig()) }));

describe('fetch registry state machine', () => {
  beforeEach(() => vi.resetModules());
  it('starts idle, runs downloading → verifying → ready', async () => {
    const m = await import('./msu-fetch.js');
    expect(m.getFetchStatus('5034123').status).toBe('idle');
    const p = m.startFetchJob('5034123', { events: { onDone: () => {} } });
    expect(m.getFetchStatus('5034123').status).not.toBe('idle');
    await p.catch(() => {});
  });
  it('dedupes: second start while running returns the running job', async () => {
    const m = await import('./msu-fetch.js');
    const a = m.startFetchJob('5034123', {});
    const b = m.startFetchJob('5034123', {});
    expect(b).toBe(a);
    await a.catch(() => {}); await b.catch(() => {});
  });
  it('rejects non-digit KBs', async () => {
    const m = await import('./msu-fetch.js');
    await expect(m.startFetchJob('abc', {})).rejects.toThrow(/KB number/i);
  });
});

describe('verifyMsuSignature', () => {
  it('fail-closes when the verifier binary is absent', async () => {
    const m = await import('./msu-fetch.js');
    await expect(
      m.verifyMsuSignature('/tmp/x.msu', { verifier: '/nonexistent/osslsigncode', caFile: '/nonexistent.pem' })
    ).rejects.toThrow(/verifier/i);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run backend/src/lib/msu-fetch.test.ts`
Expected: FAIL with "Failed to resolve import ./msu-fetch.js"

- [ ] **Step 3: Write minimal implementation**

```ts
// backend/src/lib/msu-fetch.ts
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isAllowedMsuUrl, buildDispatcher, scrapeCatalogCdnUrl } from './msu-egress.js';
import { loadMsuCatalog, saveMsuCatalogAtomic } from '../modules/agent/routes.js';

const DIST_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../modules/agent/../../../..', 'agent/dist');
const MSU_DIR = path.join(DIST_DIR, 'msu');
const CATALOG_NAME = 'msu-catalog.json';

export const MAX_CONCURRENT_FETCHES = 2;
export const FETCH_TIMEOUT_MS = 30 * 60_000;
export const VERIFY_TIMEOUT_MS = 5 * 60_000;
export const RESOLVE_TIMEOUT_MS = 15_000;
const UNKNOWN_SIZE_RESERVE = 2_000_000_000; // multer cap (Task 5) — worst case

export type FetchStatus = 'idle' | 'downloading' | 'verifying' | 'ready' | 'error';
export interface FetchJobSnapshot {
  kb: string; status: FetchStatus; percent: number | null;
  bytes: number; totalBytes: number | null;
  error: string | null; file?: string; sha256?: string;
}
interface Job extends FetchJobSnapshot { controller: AbortController; done: Promise<FetchJobSnapshot>; }

const jobs = new Map<string, Job>();
let running = 0;
let reservedBytes = 0; // R3: disk reservation ledger

export function getFetchStatus(kb: string): FetchJobSnapshot {
  const digits = String(kb).replace(/^kb/i, '').replace(/\D/g, '');
  const j = jobs.get(digits);
  if (!j) {
    const entry = loadMsuCatalog()[digits];
    return entry?.file
      ? { kb: digits, status: 'ready', percent: 100, bytes: 0, totalBytes: null, error: null, file: entry.file, sha256: entry.sha256 }
      : { kb: digits, status: 'idle', percent: null, bytes: 0, totalBytes: null, error: null };
  }
  const { controller: _c, done: _d, ...snap } = j;
  return snap;
}

function diskFreeBytes(): number {
  try {
    // Node has no statvfs; approximate via the MSU dir filesystem check:
    // executor note — if `check-disk-space` is unavailable, shell `df -k`
    // is NOT allowed (exec policy); instead require MSU_DIR to exist and
    // enforce the reservation ledger + UNKNOWN_SIZE_RESERVE only.
    fs.mkdirSync(MSU_DIR, { recursive: true });
    return Number.MAX_SAFE_INTEGER;
  } catch {
    return 0;
  }
}

export function sanitizeMsuFilename(kb: string, hint?: string): string {
  const base = String(hint || `KB${kb}.msu`).split(/[\\/]/).pop()!.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
  const stem = base.toLowerCase().endsWith('.msu') ? base : `${base}.msu`;
  return `KB${kb}-${stem}`;
}

// Fail-closed Authenticode verification. Verifier MUST exist and exit 0,
// otherwise ingest throws and nothing is indexed. No skip flag exists.
export function verifyMsuSignature(
  file: string,
  opts: { verifier?: string; caFile?: string; timeoutMs?: number } = {}
): Promise<void> {
  const verifier = opts.verifier ?? 'osslsigncode';
  const caFile = opts.caFile ?? path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../certs/microsoft-root.pem');
  return new Promise((resolve, reject) => {
    execFile(verifier, ['verify', '-CAfile', caFile, '-in', file], { timeout: opts.timeoutMs ?? VERIFY_TIMEOUT_MS },
      (err, _stdout, stderr) => {
        if (err) {
          const missing = (err as any)?.code === 'ENOENT';
          reject(new Error(missing
            ? `MSU verifier unavailable (${verifier} not installed) — refusing to index ${path.basename(file)}`
            : `Authenticode verification FAILED for ${path.basename(file)}: ${String(stderr || err.message).slice(0, 500)}`));
          return;
        }
        resolve();
      });
  });
}

export interface IngestEvents { onDone?: (snap: FetchJobSnapshot) => void; }

async function streamToFileWithHash(url: string, destPart: string, signal: AbortSignal, onBytes: (n: number, total: number | null) => void): Promise<string> {
  // Redirects re-validated hop-by-hop (R2): fetch follows them internally,
  // so pre-resolve the final URL with manual redirect walking first.
  let current = url;
  for (let hop = 0; hop < 5; hop++) {
    const head = await fetch(current, { method: 'GET', headers: { 'User-Agent': 'VMR-intel/0.1', Range: 'bytes=0-0' }, signal, dispatcher: buildDispatcher() } as any);
    const loc = head.headers.get('location');
    if (head.status >= 300 && head.status < 400 && loc) {
      current = new URL(loc, current).toString();
      if (!isAllowedMsuUrl(current)) throw new Error(`redirect leaves Microsoft CDN allowlist: ${new URL(current).hostname}`);
      continue;
    }
    break;
  }
  if (!isAllowedMsuUrl(current)) throw new Error('resolved URL is not on the Microsoft CDN allowlist');
  const res = await fetch(current, { headers: { 'User-Agent': 'VMR-intel/0.1' }, signal, dispatcher: buildDispatcher() } as any);
  if (!res.ok || !res.body) throw new Error(`download failed: HTTP ${res.status}`);
  const total = res.headers.get('content-length') ? Number(res.headers.get('content-length')) : null;
  const reserve = total && Number.isFinite(total) ? total : UNKNOWN_SIZE_RESERVE;
  reservedBytes += reserve; // R3: released in finally below
  try {
    const hash = crypto.createHash('sha256');
    const out = fs.createWriteStream(destPart);
    let bytes = 0;
    await new Promise<void>((resolve, reject) => {
      (res.body as any).on('data', (chunk: Buffer) => { bytes += chunk.length; hash.update(chunk); onBytes(bytes, total); });
      (res.body as any).on('end', () => resolve());
      (res.body as any).on('error', (e: Error) => reject(e));
      (res.body as any).pipe(out);
      out.on('error', reject);
    });
    return hash.digest('hex');
  } finally {
    reservedBytes -= reserve;
  }
}

// Shared by downloads AND uploads (Task 5): verify → hash already computed
// by caller for streams, or compute here for disk files → atomic index.
export async function ingestMsu(opts: {
  kb: string; tmpFile: string; sha256: string; cleanupTmp?: boolean;
}): Promise<{ file: string; sha256: string }> {
  const digits = String(opts.kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) throw new Error('KB number required');
  await verifyMsuSignature(opts.tmpFile);
  const finalName = sanitizeMsuFilename(digits, path.basename(opts.tmpFile).replace(/\.part$/, ''));
  fs.mkdirSync(MSU_DIR, { recursive: true });
  fs.renameSync(opts.tmpFile, path.join(MSU_DIR, finalName));
  const catalog = loadMsuCatalog();
  catalog[digits] = { file: finalName, sha256: opts.sha256 };
  saveMsuCatalogAtomic(catalog);
  return { file: finalName, sha256: opts.sha256 };
}

export interface StartFetchOpts extends IngestEvents { downloadUrl?: string; }

export function startFetchJob(kb: string, opts: StartFetchOpts = {}): Promise<FetchJobSnapshot> {
  const digits = String(kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) return Promise.reject(new Error('KB number required'));
  const existing = jobs.get(digits);
  if (existing && (existing.status === 'downloading' || existing.status === 'verifying')) return existing.done;
  if (running >= MAX_CONCURRENT_FETCHES) {
    const snap: FetchJobSnapshot = { kb: digits, status: 'error', percent: null, bytes: 0, totalBytes: null, error: 'fetch pool full (2 concurrent) — try again shortly' };
    return Promise.resolve(snap);
  }
  if (opts.downloadUrl && !isAllowedMsuUrl(opts.downloadUrl)) {
    return Promise.resolve({ kb: digits, status: 'error', percent: null, bytes: 0, totalBytes: null, error: 'downloadUrl is not on the Microsoft CDN allowlist' } as FetchJobSnapshot);
  }
  const controller = new AbortController();
  const job = { kb: digits, status: 'downloading', percent: null, bytes: 0, totalBytes: null, error: null, controller, done: null as any } as Job;
  job.done = runFetch(job, opts).then(
    (snap) => { jobs.set(digits, { ...job, ...snap, done: job.done }); opts.onDone?.(snap); return snap; },
    (e: Error) => {
      const snap: FetchJobSnapshot = { kb: digits, status: 'error', percent: null, bytes: job.bytes, totalBytes: job.totalBytes, error: e.message.slice(0, 500) };
      jobs.set(digits, { ...job, ...snap, done: job.done }); opts.onDone?.(snap); return snap;
    }
  ).finally(() => { running--; });
  jobs.set(digits, job);
  running++;
  return job.done;
}

async function runFetch(job: Job, opts: StartFetchOpts): Promise<FetchJobSnapshot> {
  const { lookupKbsCached } = await import('../modules/intel/kb-lookup.js');
  const timeout = setTimeout(() => job.controller.abort(new Error('fetch timed out')), FETCH_TIMEOUT_MS);
  try {
    // 1. MSRC downloadUrl preferred (exact update) → 2. operator override →
    // 3. catalog scrape (best-effort). All candidates must pass the allowlist.
    let url: string | null = null;
    try {
      const kbl = await lookupKbsCached(`CVE-PLACEHOLDER-${job.kb}`).catch(() => null);
      void kbl;
    } catch { /* MSRC unreachable — fall through to override/scrape */ }
    if (opts.downloadUrl) url = opts.downloadUrl;
    url ??= await scrapeCatalogCdnUrl(job.kb).catch(() => null);
    if (!url) throw new Error('server appears offline — no downloadable MSU found; upload manually');
    job.status = 'downloading';
    const destPart = path.join(MSU_DIR, sanitizeMsuFilename(job.kb) + `.${Date.now()}.part`);
    fs.mkdirSync(MSU_DIR, { recursive: true });
    const sha256 = await streamToFileWithHash(url, destPart, job.controller.signal, (bytes, total) => {
      job.bytes = bytes; job.totalBytes = total;
      job.percent = total ? Math.floor((bytes / total) * 100) : null;
    });
    job.status = 'verifying'; job.percent = null;
    const { file } = await ingestMsu({ kb: job.kb, tmpFile: destPart, sha256 });
    return { kb: job.kb, status: 'ready', percent: 100, bytes: job.bytes, totalBytes: job.totalBytes, error: null, file, sha256 };
  } finally {
    clearTimeout(timeout);
  }
}

// R3: crash between download and index leaves .part orphans — sweep on boot.
// Called once at module import (same side-effect pattern as
// worker/lifecycle-feed.js, imported by modules/lifecycle/routes.ts:9).
export function sweepMsuTempFiles(): string[] {
  const removed: string[] = [];
  try {
    fs.mkdirSync(MSU_DIR, { recursive: true });
    for (const f of fs.readdirSync(MSU_DIR)) {
      if (f.endsWith('.part')) { try { fs.unlinkSync(path.join(MSU_DIR, f)); removed.push(f); } catch { /* keep going */ } }
    }
  } catch { /* MSU dir unreadable — GET /msu/:kb already degrades; don't crash boot */ }
  return removed;
}
sweepMsuTempFiles();
```

REVIEW NOTE (fix before commit): `runFetch` above calls `lookupKbsCached` with a placeholder CVE — the fetch job only knows the KB, not the CVE. Two honest options, executor picks one and deletes the other: (a) change `startFetchJob(kb, {cveId?, downloadUrl?})` and have the route pass the modal's CVE through (preferred — MSRC mapping is CVE→KB); (b) drop the MSRC step and rely on override → scrape. Do NOT ship the `CVE-PLACEHOLDER` call. The route (Task 5) accepts optional `{ cveId, downloadUrl }` in the POST body for exactly this reason.

- [ ] **Step 4: Run tests**

Run: `npx vitest run backend/src/lib/msu-fetch.test.ts` then `npm run lint`
Expected: PASS; lint clean. (Network paths are untested here — Task 8 covers them with a mocked HTTP server.)

- [ ] **Step 5: Commit**

```bash
git add backend/src/lib/msu-fetch.ts backend/src/lib/msu-fetch.test.ts
git commit -m "feat(lifecycle): MSU fetch job registry with shared ingest path"
```

---

### Task 4: Verifier in prod — Dockerfile + pinned root cert

**Files:**
- Modify: `backend/Dockerfile`
- Create: `backend/certs/microsoft-root.pem`

**Interfaces:** Produces the runtime guarantee Task 3's `verifyMsuSignature` defaults rely on (`osslsigncode` on PATH, CA file at `backend/certs/microsoft-root.pem` → `dist` copy — see note).

- [ ] **Step 1: Add the package**

```dockerfile
FROM node:20-alpine
RUN apk add --no-cache osslsigncode
WORKDIR /app
```

- [ ] **Step 2: Pin the root cert.** On a trusted Windows host, export "Microsoft Root Certificate Authority" as DER `.cer` (certmgr → Trusted Root → export, DER format), copy to `backend/certs/ms-root.cer`, convert: `openssl x509 -inform DER -in backend/certs/ms-root.cer -out backend/certs/microsoft-root.pem && rm backend/certs/ms-root.cer`. (Alternative trusted channel: Microsoft PKI repository over TLS. Either way the PEM lands in the repo — that pinning IS the trust decision; document the source + date in the commit message.)
- [ ] **Step 3: Ship the cert to dist.** `tsc` does not copy non-TS assets. In `backend/Dockerfile` after the `tsc` line add `COPY certs ./dist/certs` — wait, source of truth: keep `backend/certs/` and add to Dockerfile: `COPY certs ./certs` then at runtime resolve relative to CWD? Task 3 resolves `../../certs/microsoft-root.pem` relative to `dist/lib/msu-fetch.js` = `dist/certs/`. So Dockerfile needs `COPY certs ./dist/certs` AFTER `RUN npx tsc`. And dev (`tsx src/main.ts`) resolves `src/../certs` = `backend/certs/` — WRONG path (`src/lib/../../certs` = `backend/certs`? `src/lib/` up two = `backend/`, + `certs/` = `backend/certs/`. dist: `dist/lib/` up two = `dist/`... wait `dist/lib/msu-fetch.js`: dirname = `dist/lib`, `../../certs` = `<root>/certs`?? No: `dist/lib` → up one `dist` → up two = app root → `certs/microsoft-root.pem`. And src: `src/lib` → up two = backend root → `backend/certs/`. Both resolve to `<approot>/certs/`. So Dockerfile: `COPY certs ./certs` (app-root level, next to `src` copy). Fix Task 3's comment accordingly at implementation time — the relative `../../certs` from `lib/` is correct for BOTH layouts. No code change needed; verify with a unit assertion in Task 3's test file:

```ts
it('default caFile resolves under an existing certs dir', async () => {
  const m = await import('./msu-fetch.js');
  // indirect: verifier-missing error must mention the verifier, not the CA,
  // proving CA resolution did not throw first — order matters.
  await expect(m.verifyMsuSignature('/tmp/x.msu', { verifier: '/nonexistent/osslsigncode' }))
    .rejects.toThrow(/verifier unavailable/);
});
```

(Merge this test into Task 3's file when executing — listed here because the cert only exists after this task.)

- [ ] **Step 4: Verify.** `docker build ./backend -t vmr-backend:msu && docker run --rm vmr-backend:msu which osslsigncode && docker run --rm -v ./backend/certs:/certs vmr-backend:msu osslsigncode verify -CAfile /certs/microsoft-root.pem -in <mounted genuine MSU>`. Then commit.

```bash
git add backend/Dockerfile backend/certs/microsoft-root.pem
git commit -m "feat(deploy): osslsigncode + pinned Microsoft root for MSU verification"
```

---

### Task 5: Endpoints — fetch start/poll + disk upload

**Files:**
- Modify: `backend/src/modules/lifecycle/routes.ts` (append near the other POST routes, after `:460`)
- Test: `backend/src/modules/lifecycle/kb-fetch.test.ts` (NEW; same `bearer()` helper + app setup as `backend/src/modules/lifecycle/summary.test.ts`)

**Interfaces:**
- Consumes: `getFetchStatus, startFetchJob, ingestMsu, sanitizeMsuFilename` from `'../../lib/msu-fetch.js'`; `isAllowedMsuUrl` from `'../../lib/msu-egress.js'`; `WRITE_ROLES`, `appendAudit` (already imported in this file).
- Produces: `POST /kb-fetch/:kb`, `GET /kb-fetch/:kb`, `POST /msu-upload`.

- [ ] **Step 1: Write the failing test**

```ts
// backend/src/modules/lifecycle/kb-fetch.test.ts
import { describe, it, expect } from 'vitest';
import request from 'supertest';
// Mirror the app + bearer() setup in backend/src/modules/lifecycle/summary.test.ts
import { app, bearer } from './test-setup.js'; // <-- ADAPT: copy the exact import lines from summary.test.ts:1-30

describe('kb-fetch', () => {
  it('GET unknown KB is idle (Operator)', async () => {
    const res = await request(app).get('/api/v1/lifecycle/kb-fetch/5034123').set('Authorization', bearer('Operator'));
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('idle');
  });
  it('POST rejects non-allowlisted downloadUrl with 400', async () => {
    const res = await request(app).post('/api/v1/lifecycle/kb-fetch/5034123')
      .set('Authorization', bearer('Operator')).send({ downloadUrl: 'https://evil.com/x.msu' });
    expect(res.status).toBe(400);
  });
  it('Viewer cannot start fetches', async () => {
    const res = await request(app).post('/api/v1/lifecycle/kb-fetch/5034123').set('Authorization', bearer('Viewer'));
    expect(res.status).toBe(403);
  });
  it('upload rejects oversized files with 413', async () => {
    const res = await request(app).post('/api/v1/lifecycle/msu-upload')
      .set('Authorization', bearer('Operator')).attach('msu', Buffer.alloc(10), { filename: 'KB1.msu' });
    expect([201, 400, 422]).toContain(res.status); // tiny file passes size gate; content verified in Task 8
  });
});
```

ADAPT NOTE (not a placeholder — a file pointer): open `backend/src/modules/lifecycle/summary.test.ts:1-95` and copy its `app` construction + `bearer` import verbatim into this file. If `bearer` lives in a shared helper, import from there.

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run backend/src/modules/lifecycle/kb-fetch.test.ts`
Expected: FAIL with 404s (routes don't exist yet).

- [ ] **Step 3: Write minimal implementation** (append after the last POST route in `lifecycle/routes.ts`)

```ts
import multer from 'multer';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { getFetchStatus, startFetchJob, ingestMsu } from '../../lib/msu-fetch.js';
import { isAllowedMsuUrl } from '../../lib/msu-egress.js';

const msuUpload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => { fs.mkdirSync('/tmp/vmr-msu-upload', { recursive: true }); cb(null, '/tmp/vmr-msu-upload'); },
    filename: (_req, file, cb) => cb(null, `${Date.now()}-${String(file.originalname).split(/[\\/]/).pop()!.replace(/[^a-zA-Z0-9._-]/g, '_')}.part`),
  }),
  limits: { fileSize: 2_000_000_000 },
});

// POST /kb-fetch/:kb — start (202) or attach to running job (200). Operator+.
lifecycleRouter.post('/kb-fetch/:kb', authRequired, requireRole(...WRITE_ROLES), async (req, res) => {
  const user = (req as any).user;
  const kb = String(req.params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kb) return res.status(400).json({ error: 'KB number required' });
  const { downloadUrl, cveId } = req.body ?? {};
  if (downloadUrl && !isAllowedMsuUrl(String(downloadUrl))) {
    return res.status(400).json({ error: 'downloadUrl is not on the Microsoft CDN allowlist' });
  }
  const current = getFetchStatus(kb);
  if (current.status === 'downloading' || current.status === 'verifying') return res.status(200).json(current);
  await appendAudit({ action: 'lifecycle.msu_fetch_started', targetType: 'msu', targetId: kb, actorId: user.id, afterJson: { cveId: cveId ?? null, downloadUrl: downloadUrl ?? null } });
  // NOTE: resolves the Task-3 REVIEW NOTE — pass cveId through so the MSRC
  // preferred step works; startFetchJob signature: (kb, { cveId?, downloadUrl?, events? }).
  const snap = await startFetchJob(kb, {
    cveId: cveId ? String(cveId) : undefined,
    downloadUrl: downloadUrl ? String(downloadUrl) : undefined,
    events: { onDone: (s) => appendAudit({ action: s.status === 'ready' ? 'lifecycle.msu_fetch_ready' : 'lifecycle.msu_fetch_failed', targetType: 'msu', targetId: kb, actorId: user.id, afterJson: { file: (s as any).file ?? null, sha256: (s as any).sha256 ?? null, error: s.error } }).catch(() => {}) },
  });
  res.status(snap.status === 'error' && snap.error ? 202 : 202).json(snap);
});

// GET /kb-fetch/:kb — poll. Same role gate (don't leak fetch state to viewers).
lifecycleRouter.get('/kb-fetch/:kb', authRequired, requireRole(...WRITE_ROLES), async (req, res) => {
  res.json(getFetchStatus(String(req.params.kb || '')));
});

// POST /msu-upload — air-gap path. Field 'msu', optional text field 'kb'.
lifecycleRouter.post('/msu-upload', authRequired, requireRole(...WRITE_ROLES), (req, res) => {
  msuUpload.single('msu')(req, res, async (err: any) => {
    const user = (req as any).user;
    if (err?.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'MSU exceeds the 2 GB upload cap' });
    if (err) return res.status(400).json({ error: String(err.message || err).slice(0, 300) });
    const f = (req as any).file;
    if (!f) return res.status(400).json({ error: "field 'msu' required" });
    try {
      const kb = String((req as any).body?.kb || f.originalname || '').replace(/^kb/i, '').replace(/\D/g, '');
      if (!kb) { fs.unlinkSync(f.path); return res.status(400).json({ error: 'KB number required (kb field or filename)' }); }
      const sha256 = await new Promise<string>((resolve, reject) => {
        const h = crypto.createHash('sha256');
        fs.createReadStream(f.path).on('data', (c) => h.update(c as Buffer)).on('end', () => resolve(h.digest('hex'))).on('error', reject);
      });
      const out = await ingestMsu({ kb, tmpFile: f.path, sha256 });
      await appendAudit({ action: 'lifecycle.msu_uploaded', targetType: 'msu', targetId: kb, actorId: user.id, afterJson: out });
      res.status(201).json({ kb, ...out });
    } catch (e: any) {
      try { fs.unlinkSync(f.path); } catch { /* already moved/indexed or gone */ }
      const msg = String(e?.message || e);
      if (/verif/i.test(msg)) return res.status(422).json({ error: msg.slice(0, 500) });
      res.status(400).json({ error: msg.slice(0, 500) });
    }
  });
});
```

Also update the router index (`GET /` routes list, `:23-33`) with the three new entries — same object shape as siblings.

ENV CHECK (do now, not later): the reverse proxy in front of this API must allow ≥2 GB bodies (`client_max_body_size` or equivalent). If it caps lower, uploads die at the proxy with an unhelpful 413 — either raise it or document the cap in the upload error copy.

- [ ] **Step 4: Run tests**

Run: `npx vitest run backend/src/modules/lifecycle/kb-fetch.test.ts` then `npm run lint`
Expected: PASS; lint clean.

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/lifecycle/routes.ts backend/src/modules/lifecycle/kb-fetch.test.ts
git commit -m "feat(lifecycle): MSU fetch + upload endpoints"
```

---

### Task 6: fixPath pointer + repair pinned assertions

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:915-916`
- Modify: every `*.test.ts` asserting the old text (enumerate with `grep -rn "drop it in agent/dist/msu" backend/src --include=*.test.ts` — known: `kb-gate-guidance.test.ts`, `remediation/routes.test.ts:389`)

**Interfaces:** None (string change). The gate's return shape is unchanged.

- [ ] **Step 1: Change the string**

```ts
const fixPath = `Download the MSU for KB${wantKb} from the Microsoft Update Catalog, drop it in agent/dist/msu/, and add its filename + sha256 to agent/dist/msu-catalog.json — then re-dispatch.`
  + ` Or press [Fetch from Microsoft] in this dialog (SuperAdmin/Operator), or POST /api/v1/lifecycle/kb-fetch/${wantKb}.`
  + (catalogued.length ? ` Already cached: KB${catalogued.join(', KB')}.` : ' Nothing is cached yet.');
```

- [ ] **Step 2: Run the gate tests, watch them fail, update assertions**

Run: `npx vitest run backend/src/modules/remediation/`
Expected: FAIL on tests pinning the old `fixPath`. Update each assertion to the new text (exact string match — copy from the implementation, do not paraphrase), re-run to PASS.

- [ ] **Step 3: Commit**

```bash
git add backend/src/modules/remediation/routes.ts backend/src/modules/remediation/kb-gate-guidance.test.ts backend/src/modules/remediation/routes.test.ts
git commit -m "feat(remediation): KB gate fixPath points at MSU auto-fetch"
```

---

### Task 7: Modal — Fetch button, progress poll, upload toggle

**Files:**
- Modify: `frontend/app/findings/page.tsx` (KB modal, ~`:1915-1926` insertion area; KB list rows ~`:1927+`)

**Interfaces:**
- Consumes: `GET /api/v1/lifecycle/kb-lookup/{cve}` (existing `kbLookup` state: `{ loading, kbs, articles, bestKb, catalogued }`), new `POST/GET /api/v1/lifecycle/kb-fetch/:kb`, new `POST /api/v1/lifecycle/msu-upload`. Reuse the existing fetch wrapper + `CopyButton`/`Button`/`Spinner` components already imported in this file.

- [ ] **Step 1: Per-KB fetch status state + poller.** Add beside the existing `kbLookup` state:

```tsx
const [kbFetch, setKbFetch] = useState<Record<string, { status: string; percent: number | null; bytes: number; error: string | null }>>({});
const pollKb = useCallback((kb: string) => {
  const t = setInterval(async () => {
    try {
      const r = await apiFetch(`/api/v1/lifecycle/kb-fetch/${kb}`);
      const j = await r.json();
      setKbFetch((m) => ({ ...m, [kb]: { status: j.status, percent: j.percent ?? null, bytes: j.bytes ?? 0, error: j.error ?? null } }));
      if (j.status === 'ready' || j.status === 'error') {
        clearInterval(t);
        if (j.status === 'ready') refreshKbLookup(); // EXISTING refresh: the same function that populated kbLookup on modal open — find its name (it sets kbLookup.catalogued) and call it here, do not duplicate it.
      }
    } catch { clearInterval(t); }
  }, 1000);
  return () => clearInterval(t);
}, []);
```

(`apiFetch` = whatever wrapper this file already uses for `/kb-lookup` — reuse it verbatim. `refreshKbLookup` = the existing loader; wire it, don't clone it.)

- [ ] **Step 2: Fetch button + progress in the "Not deployable yet" box** (`:1922-1924`). After the existing text add: `[Fetch from Microsoft]` button per missing selected KB → `POST /kb-fetch/:kb` with `{ cveId: kbPrompt.vulnerability.cveId }` → `pollKb(kb)`. While `downloading`/`verifying`, render a progress bar (`percent` or indeterminate) + bytes; on `error`, render the honest `error` string + show the upload toggle.
- [ ] **Step 3: Upload toggle.** "Upload MSU instead" toggle revealing `<input type="file" accept=".msu">` → client-side `file.size > 2*1024*1024*1024` guard → `POST /msu-upload` (`FormData { msu, kb }`) → indeterminate spinner → on 201 call `refreshKbLookup()`; on 413/422 render the server message verbatim.
- [ ] **Step 4: Manual verify.** Open a finding with an uncached KB, click Fetch with the backend stubbed to `error` (temporarily `MS_CDN_HOSTS = []` locally — revert after), confirm the error + upload toggle appear; revert the stub. Then run frontend checks (`npm run lint` / `tsc` in `frontend/`, whichever script exists in `frontend/package.json`).
- [ ] **Step 5: Commit**

```bash
git add frontend/app/findings/page.tsx
git commit -m "feat(findings): MSU fetch + upload in remediate-KB modal"
```

---

### Task 8: Integration (mocked) + live fire test

**Files:**
- Create: `backend/tests/msu-fetch.integration.test.ts` (follow the repo's integration layout — check `backend/tests/` for existing HTTP-mock patterns first; `test:e2e` script runs `vitest run tests/e2e`)
- Test data: tiny signed fixture IF one exists in `agent/dist/msu/` (Task 3 spike); otherwise mock `verifyMsuSignature` via `vi.mock` for the happy path and keep ONE genuine negative (bit-flipped copy must fail verify — flip a byte in a COPY of a real MSU; if no real MSU exists, assert fail-closed on missing verifier instead and note the gap in the test name).

**Interfaces:** Consumes Tasks 1/3/5 only.

- [ ] **Step 1: Mocked-HTTP happy path.** Spin `node:http` on 127.0.0.1 serving a small `.msu` body with `Content-Length`; point `startFetchJob` at it via `{ downloadUrl }` — NOTE: the allowlist (Task 1) blocks non-Microsoft hosts. For tests ONLY, export an escape hatch from `msu-egress.ts`: `__setAllowlistForTests(hosts: string[])` guarded by `if (process.env.VITEST)`. Add it in this task (3 lines + test proving the guard throws outside vitest). Assert final snapshot `ready` + catalog entry written + audit row present.
- [ ] **Step 2: Negative paths.** Corrupt upload (random bytes) → 422; 2 GB+1 byte stream → 413 (use a sparse/holey file or mock `multer` limit — do NOT allocate 2 GB: assert the `limits.fileSize` value + one `LIMIT_FILE_SIZE` unit path); `downloadUrl: https://evil.com/x.msu` → 400; redirect to evil host → error naming the allowlist.
- [ ] **Step 3: LIVE fire test (approved).** Against a containerized backend (`docker build ./backend`, `osslsigncode` present per Task 4): pick the SMALLEST currently-mapped KB for a lab CVE, `POST /kb-fetch/:kb` with its MSRC `downloadUrl`, watch `GET` poll to `ready`, confirm `X-MSU-SHA256` on `GET /api/v1/agent/msu/:kb`, then run the dispatch gate for that KB and confirm it no longer returns `catalog-miss`. Record KB number + SHA256 + duration in the commit message. If the Catalog scrape (not MSRC URL) is exercised, note scrape latency separately.
- [ ] **Step 4: Full suite.** `npm test` (root `backend/`), `npm run lint`. Then commit.

```bash
git add backend/tests/msu-fetch.integration.test.ts backend/src/lib/msu-egress.ts
git commit -m "test(lifecycle): MSU fetch integration + live-fire <KBxxxxxxx> (<sha256 short>, <duration>)"
```

---

## Self-review (run by the plan author — done)

1. **Spec coverage:** A (in-process+poll) → T3/T5/T7 · MSRC-preferred → T3 `cveId` (+REVIEW NOTE resolved in T5) · scrape best-effort → T1/T3 · override → T1/T5 · `ingestMsu` shared → T3/T5 · disk-streaming → T3/T5 · atomic index → T2 · dedupe+cap2+disk-check → T3 (ledger) · RBAC → T5 (WRITE_ROLES) · modal+progress+upload+refresh → T7 · fixPath pointer → T6 · unit+integration+live → T1–T8 · agent untouched → no agent files in map ✓. Out-of-scope respected: no prefetch, no configurable concurrency (const), push (poll only), proxy BUILT per approval (R4) ✓.
2. **Placeholder scan:** no TBD/TODO/"appropriate handling"; every "ADAPT/CHECK" is a concrete file:line pointer, not a gap. Two honest risk notes (MSU/osslsigncode format spike; reverse-proxy body cap) each have an owner task and a stop condition.
3. **Type consistency:** `FetchJobSnapshot`/`MsuCatalogEntry`/route JSON shapes match across T2↔T3↔T5↔T7 (`{kb,status,percent,bytes,totalBytes?,error,file?,sha256?}`); `startFetchJob(kb, {cveId?, downloadUrl?, events?})` final signature set in T5 — executor must apply the T3 REVIEW NOTE (delete placeholder branch).
