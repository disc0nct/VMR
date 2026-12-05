import fs from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { Readable, Transform, Writable } from 'node:stream';
import { createHash } from 'node:crypto';
import { artifactSize } from './archive.js';
import { TRIVY_MAX_MANIFEST_BYTES, fail, type TrivyFailure, type TrivyInstallProgress } from './contracts.js';

/** Per-asset wall clock, including DNS/TLS. */
const ASSET_TIMEOUT_MS = 900 * 1000;
/** Minimum gap between two download progress events, in ms. */
const PROGRESS_EMIT_MS = 150;

export interface TrivyFetchTarget {
  fetch: typeof fetch;
}

export interface TrivyDownloadEnv extends TrivyFetchTarget {
  now: () => number;
  report: (p: TrivyInstallProgress) => void;
  maxAssetBytes: number;
}

/**
 * Fetch one release asset to `destTmp`, refusing anything over the byte cap.
 *
 * The declared length, metered stream and redirect chain are all bounded. The
 * returned SHA-256 is compared by the caller against the release manifest.
 */
export async function downloadAsset(e: TrivyDownloadEnv, url: string, destTmp: string, asset: string): Promise<{ ok: true; sha256: string } | TrivyFailure> {
  const followed = await fetchPinned(e, url, asset);
  if (!followed.ok) return followed;
  const res = followed.res;
  if (!res.ok || !res.body) return fail('download', `${asset}: HTTP ${res.status}`);
  const declared = Number(res.headers?.get?.('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > e.maxAssetBytes) {
    return fail('download', `${asset}: declared ${declared} bytes exceeds the ${e.maxAssetBytes} byte cap`);
  }
  let seen = 0;
  let lastEmit = 0;
  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      seen += chunk.length;
      if (seen > e.maxAssetBytes) return cb(new Error(`exceeded the ${e.maxAssetBytes} byte cap after ${seen} bytes`));
      // Throttled, not per-chunk: the console cannot paint thousands of frames.
      const t = e.now();
      if (t - lastEmit >= PROGRESS_EMIT_MS || seen === declared) {
        lastEmit = t;
        e.report({
          phase: 'download',
          message: `Downloading ${asset}`,
          asset,
          receivedBytes: seen,
          totalBytes: Number.isFinite(declared) && declared > 0 ? declared : null,
          percent: null,
        });
      }
      cb(null, chunk);
    },
  });
  // Metered AND digested in the same pass.
  const hash = createHash('sha256');
  const digest = new Transform({
    transform(chunk: Buffer, _enc, cb) { hash.update(chunk); cb(null, chunk); },
  });
  try {
    await pipeline(Readable.fromWeb(res.body as any), meter, digest, fs.createWriteStream(destTmp));
  } catch (err: any) {
    try { fs.rmSync(destTmp, { force: true }); } catch {}
    return fail('download', `${asset}: download failed: ${String(err?.message || err).slice(0, 120)}`);
  }
  const size = artifactSize(destTmp);
  if (size === null || size === 0) return fail('download', `${asset}: empty download`);
  return { ok: true, sha256: hash.digest('hex') };
}

/**
 * Read a response body as text, refusing anything over `cap` bytes.
 *
 * The declared length is rejected first and the stream is metered anyway for a
 * chunked response that declares nothing or declares a lie.
 */
export async function readBoundedText(
  res: Response,
  name: string,
  cap: number = TRIVY_MAX_MANIFEST_BYTES,
): Promise<{ ok: true; text: string } | TrivyFailure> {
  const declared = Number(res.headers?.get?.('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > cap) {
    return fail('download', `${name}: declared ${declared} bytes exceeds the ${cap} byte cap`);
  }
  let seen = 0;
  const chunks: Buffer[] = [];
  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      seen += chunk.length;
      if (seen > cap) return cb(new Error(`exceeded the ${cap} byte cap after ${seen} bytes`));
      chunks.push(chunk);
      cb(null, chunk);
    },
  });
  try {
    await pipeline(Readable.fromWeb(res.body as any), meter, new Writable({
      write(_c, _e, cb) { cb(); },
    }));
  } catch (err: any) {
    return fail('download', `${name}: read failed: ${String(err?.message || err).slice(0, 120)}`);
  }
  return { ok: true, text: Buffer.concat(chunks).toString('utf8') };
}

/** The hosts a release-asset request may end on. */
export const TRIVY_ASSET_HOSTS = Object.freeze([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

/** A redirect chain longer than this is a loop or a chain, not a CDN hop. */
const MAX_REDIRECTS = 5;

export type PinnedFetch = { ok: true; res: Response } | TrivyFailure;

/** Follow a release-asset URL with EVERY hop pinned to `TRIVY_ASSET_HOSTS`. */
export async function fetchPinned(e: TrivyFetchTarget, url: string, asset: string): Promise<PinnedFetch> {
  let current = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let host: string;
    try { host = new URL(current).hostname.toLowerCase(); } catch {
      return fail('download', `${asset}: unparseable URL`);
    }
    if (!TRIVY_ASSET_HOSTS.includes(host)) {
      return fail('download', `${asset}: refusing to fetch from off-host ${host} (allowed: ${TRIVY_ASSET_HOSTS.join(', ')})`);
    }
    let res: Response;
    try {
      res = await e.fetch(current, { signal: AbortSignal.timeout(ASSET_TIMEOUT_MS), redirect: 'manual' } as any);
    } catch (err: any) {
      return fail('download', `${asset}: request failed: ${String(err?.message || err).slice(0, 120)}`);
    }
    const status = Number(res.status || 0);
    if (status >= 300 && status < 400) {
      const next = String(res.headers?.get?.('location') || '');
      if (!next) return fail('download', `${asset}: HTTP ${status} with no Location`);
      current = new URL(next, current).toString();
      continue;
    }
    return { ok: true, res };
  }
  return fail('download', `${asset}: more than ${MAX_REDIRECTS} redirects`);
}
