import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isAllowedMsuUrl, isDirectMsuFileUrl, buildDispatcher, scrapeCatalogCdnUrl } from './msu-egress.js';
import { msuDir as storeMsuDir } from './msu-store.js';
import { loadMsuCatalog, saveMsuCatalogAtomic } from '../modules/agent/routes.js';
import { loadMsuUrlMap, recordMsuUrl, forgetMsuUrl, MsuUrlSource } from './msu-urls.js';
import { warn } from './errors.js';

// The .msu store root is resolved per call (lib/msu-store.ts) so the
// VMR_TEST_MSU_ROOT test seam can point a suite at its own mirror without any
// module-level caching of the production agent/dist path.
function msuDir(): string {
  return storeMsuDir();
}

export const MAX_CONCURRENT_FETCHES = 2;
export const FETCH_TIMEOUT_MS = 30 * 60_000;
export const VERIFY_TIMEOUT_MS = 5 * 60_000;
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
    fs.mkdirSync(msuDir(), { recursive: true });
    // Real free-space via statfs (Node 19+). Falls back to reservation ledger only.
    try {
      const st: any = (fs as any).statfsSync ? (fs as any).statfsSync(msuDir()) : null;
      if (st && typeof st.bavail === 'number' && typeof st.bsize === 'number') {
        const free = Number(st.bavail) * Number(st.bsize);
        if (Number.isFinite(free) && free > 0) return free;
      }
    } catch {}
    // Fail-closed quota: if we cannot probe, enforce a conservative cap —
    // refuse new 2GB reservations when ledger already holds >4GB outstanding.
    // This prevents unbounded queue growth from filling disk mid-stream.
    const LEDGER_CAP = 4_000_000_000;
    // Return ledger-aware ceiling: callers check reservedBytes+reserve > free.
    // With no probe, report LEDGER_CAP as the ceiling so the gate still bites.
    return LEDGER_CAP;
  } catch {
    return 0;
  }
}

export function getDiskStats(): { free: number; reserved: number; msuDir: string } {
  return { free: diskFreeBytes(), reserved: reservedBytes, msuDir: msuDir() };
}

export function sanitizeMsuFilename(kb: string, hint?: string): string {
  const base = String(hint || `KB${kb}.msu`).split(/[\\/]/).pop()!.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
  const stem = base.toLowerCase().endsWith('.msu') ? base : `${base}.msu`;
  return `KB${kb}-${stem}`;
}

// Fail-closed Authenticode verification. Verifier MUST exist and exit 0,
// otherwise ingest throws and nothing is indexed. No skip flag exists.
//
// Spike findings (2026-09-13, osslsigncode 2.14, genuine KB5066587 + KB4577586):
// - MSU CAB containers parse fine; content digest match is tamper-evident.
// - The SAME pinned bundle serves as -CAfile AND -TSA-CAfile: the TSA chain
//   (Time-Stamp PCA 2010) roots at Microsoft Root CA 2010, and a verified
//   countersignature anchors validation at signing time — so MSUs whose leaf
//   has since expired still verify (both shipped fixtures prove this).
// - -ignore-crl/-ignore-cdp: CRL fetches would otherwise fail-closed offline
//   AND bypass the egress proxy (osslsigncode honors only its own -p flag).
//   Revocation is therefore explicitly NOT checked — documented tradeoff for
//   deterministic air-gap-safe verification. Digest + pinned-chain +
//   timestamp anchoring is what carries the trust.
/**
 * BE-025: the ONE typed way to say "these uploaded bytes are not acceptable".
 *
 * The `/msu-upload` route used to classify its catch with
 * `if (/verif/i.test(String(e.message)))` — a SUBSTRING MATCH against the text
 * of an unknown exception. That is a verdict derived from a string rather than
 * from a type, and it is wrong in both directions: an `fs.renameSync` failure
 * whose path happens to contain "verif" (a mirror directory literally named
 * `verification-kb`) was answered 422 "signature check failed", and a genuine
 * verification failure whose wording ever changed fell through to 400 with 500
 * characters of `execFile` stderr. The class carries the distinction instead,
 * so the route maps a TYPE to a status and never reads the message to decide.
 *
 * The message is deliberately free of absolute paths: it names the BASENAME,
 * which the operator supplied.
 */
export class MsuUploadRejected extends Error {
  readonly rejected = true;
  constructor(message: string) {
    super(message);
    this.name = 'MsuUploadRejected';
  }
}

export function verifyMsuSignature(
  file: string,
  opts: { verifier?: string; caFile?: string; timeoutMs?: number } = {}
): Promise<void> {
  const verifier = opts.verifier ?? 'osslsigncode';
  const caFile = opts.caFile ?? path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../certs/microsoft-root.pem');
  return new Promise((resolve, reject) => {
    execFile(verifier, ['verify', '-CAfile', caFile, '-TSA-CAfile', caFile, '-ignore-crl', '-ignore-cdp', '-in', file], { timeout: opts.timeoutMs ?? VERIFY_TIMEOUT_MS },
      (err, _stdout, stderr) => {
        if (err) {
          const missing = (err as any)?.code === 'ENOENT';
          // Bounded, and the verifier's own stderr is NOT forwarded: it echoes
          // the file it was handed and the CA path, and it is already on the
          // server's own stderr. The basename is enough for the operator to
          // know which upload was refused; the full text is logged, not returned.
          warn('msu/verify', err, 400);
          reject(new MsuUploadRejected(missing
            ? `MSU verifier unavailable (${verifier} not installed) — refusing to index ${path.basename(file)}`
            : `Authenticode verification FAILED for ${path.basename(file)}`));
          return;
        }
        resolve();
      });
  });
}

export interface IngestEvents { onDone?: (snap: FetchJobSnapshot) => void; }

/**
 * Progress/state channel for a job owner that outlives the HTTP request
 * (P2 Task 4 / BE-034). `startFetchJob` used to expose its state only through
 * the module-local `jobs` Map, so a durable owner had nothing to persist and a
 * second process could not see the transfer at all.
 */
export interface FetchStatePatch {
  status?: FetchStatus;
  bytes?: number;
  totalBytes?: number | null;
  percent?: number | null;
  /** Absolute path of the in-flight `.part` file, so the owner can clean it. */
  partFile?: string | null;
}

// Progress is THROTTLED, not emitted per chunk: a 1.5 GB MSU arrives as tens of
// thousands of chunks, and a durable owner persists on every patch, so an
// unthrottled callback turns "bytes arrived" into "one file write per chunk".
// The write count is bounded by bytes/1MiB and by percent changes, not by the
// chunk count the network happens to pick.
const PROGRESS_EMIT_BYTES = 1_048_576;

async function streamToFileWithHash(url: string, destPart: string, signal: AbortSignal, onBytes: (n: number, total: number | null) => void): Promise<string> {
  // Redirects re-validated hop-by-hop (R2): redirect:'manual' EVERYWHERE —
  // the default follow mode would silently chase a 302 off the allowlist and
  // download attacker bytes (the pre-walk alone cannot see them). A 200 ends
  // the walk and its body IS the download (downloaded once, never twice);
  // anything unsigned fails closed later at Authenticode verify.
  if (!isAllowedMsuUrl(url)) throw new Error('resolved URL is not on the Microsoft CDN allowlist');
  let current = url;
  let res: Response;
  for (let hop = 0; ; hop++) {
    const next: Response = await fetch(current, { headers: { 'User-Agent': 'VMR-intel/0.1' }, signal, dispatcher: buildDispatcher(), redirect: 'manual' } as any);
    const loc = next.headers.get('location');
    if (next.status >= 300 && next.status < 400 && loc) {
      const hopUrl = new URL(loc, current).toString();
      await next.body?.cancel().catch(() => {});
      if (hop >= 9) throw new Error('too many redirects resolving MSU download');
      if (!isAllowedMsuUrl(hopUrl)) throw new Error(`redirect leaves Microsoft CDN allowlist: ${new URL(hopUrl).hostname}`);
      current = hopUrl;
      continue;
    }
    res = next;
    break;
  }
  if (!res.ok || !res.body) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`download failed: HTTP ${res.status}`);
  }
  const total = res.headers.get('content-length') ? Number(res.headers.get('content-length')) : null;
  const reserve = total && Number.isFinite(total) ? total : UNKNOWN_SIZE_RESERVE;
  // R3: reservation ledger with teeth — without statvfs the free-space probe
  // is best-effort, but the gate is real: once diskFreeBytes() learns the
  // true free space, over-reservation refuses new downloads instead of
  // filling the disk mid-stream.
  if (reservedBytes + reserve > diskFreeBytes()) {
    await res.body?.cancel().catch(() => {});
    throw new Error('disk reservation exceeded — free space or clear the MSU cache and retry');
  }
  reservedBytes += reserve; // released in finally below
  const hash = crypto.createHash('sha256');
  const out = fs.createWriteStream(destPart);
  let bytes = 0;
  try {
    // NOTE: global fetch bodies are WHATWG streams (no .on/.pipe) — consume
    // via async iteration and backpressure the disk writer explicitly.
    for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
      const buf = Buffer.from(chunk);
      bytes += buf.length;
      hash.update(buf);
      onBytes(bytes, total);
      if (!out.write(buf)) await new Promise<void>((r) => out.once('drain', () => r()));
    }
  } catch (e) {
    try { out.destroy(); } catch { /* already closed */ }
    reservedBytes -= reserve;
    throw e;
  }
  reservedBytes -= reserve;
  await new Promise<void>((resolve, reject) => {
    out.on('error', reject);
    out.end(() => resolve());
  });
  return hash.digest('hex');
}

// Shared by downloads AND uploads (Task 5): verify → hash already computed
// by caller for streams, or compute here for disk files → atomic index.
export async function ingestMsu(opts: {
  kb: string; tmpFile: string; sha256: string; cleanupTmp?: boolean; filename?: string;
}): Promise<{ file: string; sha256: string }> {
  const digits = String(opts.kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) throw new MsuUploadRejected('KB number required');
  try {
    await verifyMsuSignature(opts.tmpFile);
  } catch (e) {
    if (opts.cleanupTmp !== false) {
      try { fs.unlinkSync(opts.tmpFile); } catch { /* already gone */ }
    }
    throw e;
  }
  // Strip our own transfer suffixes (.<epoch>.part from downloads, .part from
  // multer uploads) before deriving the catalogued name — never index the
  // timestamp into the final filename.
  const stem = opts.filename
    ?? path.basename(opts.tmpFile).replace(/\.\d+\.part$/, '').replace(/\.part$/, '');
  const finalName = sanitizeMsuFilename(digits, stem);
  fs.mkdirSync(msuDir(), { recursive: true });
  fs.renameSync(opts.tmpFile, path.join(msuDir(), finalName));
  const catalog = loadMsuCatalog();
  catalog[digits] = { file: finalName, sha256: opts.sha256 };
  saveMsuCatalogAtomic(catalog);
  return { file: finalName, sha256: opts.sha256 };
}

// REVIEW NOTE resolved as option (a): the route passes the modal's CVE
// through so the MSRC preferred step works (MSRC mapping is CVE→KB).
// NOTE: lifecycle completion hooks ride in `events` (not spread flat) —
// this matches the Task-5 route call `startFetchJob(kb, { cveId,
// downloadUrl, events: { onDone } })`.
export interface StartFetchOpts {
  cveId?: string;
  downloadUrl?: string;
  events?: IngestEvents;
  /** P2 Task 4: durable owner's progress/state channel. Never awaited. */
  onState?: (patch: FetchStatePatch) => void;
}

/**
 * Downloads running in this process. The ONE authority for the two-fetch
 * concurrency limit: a durable queue reads it to decide admission instead of
 * keeping a second counter, so a job queue and a direct `startFetchJob` caller
 * can never together exceed `MAX_CONCURRENT_FETCHES`.
 */
export function activeFetchCount(): number {
  return running;
}

export function startFetchJob(kb: string, opts: StartFetchOpts = {}): Promise<FetchJobSnapshot> {
  const digits = String(kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) return Promise.reject(new Error('KB number required'));
  const existing = jobs.get(digits);
  if (existing && (existing.status === 'downloading' || existing.status === 'verifying')) return existing.done;
  if (running >= MAX_CONCURRENT_FETCHES) {
    const snap: FetchJobSnapshot = { kb: digits, status: 'error', percent: null, bytes: 0, totalBytes: null, error: 'fetch pool full (2 concurrent) — try again shortly' };
    return Promise.resolve(snap);
  }
  if (opts.downloadUrl && !isDirectMsuFileUrl(opts.downloadUrl)) {
    return Promise.resolve({ kb: digits, status: 'error', percent: null, bytes: 0, totalBytes: null, error: 'downloadUrl must be a direct https .msu file link on the Microsoft CDN allowlist (catalog search-page links are not downloadable files)' } as FetchJobSnapshot);
  }
  const controller = new AbortController();
  const job = { kb: digits, status: 'downloading', percent: null, bytes: 0, totalBytes: null, error: null, controller, done: null as any } as Job;
  job.done = runFetch(job, opts).then(
    (snap) => { jobs.set(digits, { ...job, ...snap, done: job.done }); opts.events?.onDone?.(snap); return snap; },
    (e: Error) => {
      const snap: FetchJobSnapshot = { kb: digits, status: 'error', percent: null, bytes: job.bytes, totalBytes: job.totalBytes, error: e.message.slice(0, 500) };
      jobs.set(digits, { ...job, ...snap, done: job.done }); opts.events?.onDone?.(snap); return snap;
    }
  ).finally(() => { running--; });
  jobs.set(digits, job);
  running++;
  return job.done;
}

async function runFetch(job: Job, opts: StartFetchOpts): Promise<FetchJobSnapshot> {
  const timeout = setTimeout(() => job.controller.abort(new Error('fetch timed out')), FETCH_TIMEOUT_MS);
  try {
    // Resolution order: 1. MSRC direct file (exact update) → 2. operator
    // override → 3. LEARNED url (taught by a past verified ingest) →
    // 4. catalog scrape (best-effort). MSRC links are search pages in
    // practice and the catalog file list is browser-control mediated (no
    // machine endpoint to drive), so only direct .msu links are usable —
    // anything else falls through instead of downloading HTML. Explicit
    // sources (1/2/4) fail LOUD; the learned entry fails SOFT (evict + fall
    // through) because links rot.
    let url: string | null = null;
    let source: MsuUrlSource = 'scrape';
    if (opts.cveId) {
      try {
        const { lookupKbsCached } = await import('../modules/intel/kb-lookup.js');
        const kbl = await lookupKbsCached(String(opts.cveId)).catch(() => null);
        const art = kbl?.articles?.find((a) => a.kb === job.kb && a.downloadUrl);
        if (art?.downloadUrl && isDirectMsuFileUrl(art.downloadUrl)) { url = art.downloadUrl; source = 'msrc'; }
      } catch { /* MSRC unreachable — fall through */ }
    }
    if (!url && opts.downloadUrl) { url = opts.downloadUrl; source = 'override'; }
    let learnedUrl: string | null = null;
    if (!url) {
      const entry = loadMsuUrlMap()[job.kb]?.url;
      if (entry && isDirectMsuFileUrl(entry)) learnedUrl = entry;
    }
    const attempt = async (u: string, s: MsuUrlSource): Promise<FetchJobSnapshot> => {
      job.status = 'downloading';
      const finalName = sanitizeMsuFilename(job.kb);
      const destPart = path.join(msuDir(), `${finalName}.${Date.now()}.part`);
      fs.mkdirSync(msuDir(), { recursive: true });
      // The owner needs the .part path BEFORE the first byte lands, or a
      // transfer that dies mid-body leaves an orphan nothing knows about.
      opts.onState?.({ status: 'downloading', bytes: 0, totalBytes: null, percent: null, partFile: destPart });
      let lastEmitBytes = 0;
      let lastEmitPercent = -1;
      const sha256 = await streamToFileWithHash(u, destPart, job.controller.signal, (bytes, total) => {
        job.bytes = bytes; job.totalBytes = total;
        job.percent = total ? Math.floor((bytes / total) * 100) : null;
        const pct = job.percent ?? -1;
        if (bytes - lastEmitBytes >= PROGRESS_EMIT_BYTES || pct !== lastEmitPercent) {
          lastEmitBytes = bytes; lastEmitPercent = pct;
          opts.onState?.({ bytes, totalBytes: total, percent: job.percent, partFile: destPart });
        }
      });
      job.status = 'verifying'; job.percent = null;
      opts.onState?.({ status: 'verifying', percent: null, partFile: destPart });
      const { file } = await ingestMsu({ kb: job.kb, tmpFile: destPart, sha256, filename: finalName });
      recordMsuUrl(job.kb, u, s); // teach: every verified ingest improves the next Fetch
      return { kb: job.kb, status: 'ready', percent: 100, bytes: job.bytes, totalBytes: job.totalBytes, error: null, file, sha256 };
    };
    if (url) return attempt(url, source);
    if (learnedUrl) {
      try {
        return await attempt(learnedUrl, 'learned');
      } catch {
        forgetMsuUrl(job.kb); // rotted: evict and fall through to the honest error
      }
    }
    const scraped = await scrapeCatalogCdnUrl(job.kb).catch(() => null);
    if (scraped && isDirectMsuFileUrl(scraped)) return attempt(scraped, 'scrape');
    throw new Error('no direct MSU download found for this KB (the server may be offline) — upload the .msu manually');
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
    fs.mkdirSync(msuDir(), { recursive: true });
    for (const f of fs.readdirSync(msuDir())) {
      if (f.endsWith('.part')) { try { fs.unlinkSync(path.join(msuDir(), f)); removed.push(f); } catch { /* keep going */ } }
    }
  } catch (e) {
    // BE-068: the boot-time orphan sweep reporting `[]` for an MSU directory it
    // could not list is the same clean zero as any other - and this one runs at
    // MODULE IMPORT, so its return value is discarded by the caller and this log
    // is the only trace that the sweep did not run. Not crashing boot stays
    // right: GET /msu/:kb already degrades.
    console.warn(`[msu-fetch] .part orphan sweep SKIPPED - ${msuDir()} could not be listed: ${String((e as any)?.message || e).slice(0, 200)}`);
  }
  return removed;
}
sweepMsuTempFiles();
