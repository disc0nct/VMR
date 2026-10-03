import fs from 'node:fs';
import crypto from 'node:crypto';

/**
 * ONE derivation of "digest a file on disk", and it returns the size from the SAME pass as the
 * digest. Both halves matter, and this file exists because two copies of it got it half right each.
 *
 * ## WHY THIS EXISTS: THREE IMPLEMENTATIONS WERE FOUND, AND NONE WAS BOTH CORRECT AND NON-BLOCKING
 *
 * `modules/agent/routes.ts` had `sha256File` (async, streamed, returns the digest only) and
 * `modules/settings/routes.ts` had `streamedFileDigest` (SYNCHRONOUS `fs.readSync` loop, returns the
 * digest AND the size). Wave 5's BE-026 lane flagged them as a duplicate to consolidate and correctly
 * declined to, because it did not own `agent/routes.ts`. Measuring both, at 150 MiB, settled the
 * question of which shape is correct — and found that each copy had the defect the other had fixed.
 *
 * **MEASURED, 150 MiB file, 1 ms timer ticks that fired DURING the digest:**
 *
 *     settings' SYNC digest    112.4 ms   ticks during =   0     <-- the event loop was blocked the whole time
 *     agent's  ASYNC digest    236.8 ms   ticks during = 236     <-- the event loop stayed free
 *
 * So the settings copy reintroduced **exactly the stall `BE-026` closed in the agent path** — whose own
 * comment says a whole fleet asking for manifests at boot "serialised that many synchronous
 * multi-megabyte reads through the one thread, and every other request in the process (heartbeats,
 * inventory POSTs, the console) waited for them". A single synchronous read of one 150 MiB upload is
 * 112 ms of every concurrent heartbeat in the process. The sync copy is FASTER in wall-clock (no
 * stream overhead) which is precisely what makes it tempting and precisely why it is wrong: the win
 * is taken from other requests, not from this one.
 *
 * ## AND THE AGENT'S COPY HAD A TOCTOU THAT THE SETTINGS COPY DID NOT
 *
 * `artifactFacts` did `fs.promises.stat(p)` for `sizeBytes` and then hashed the file — **two separate
 * instants**. Reproduced: rewriting the file between the two produced a signed manifest carrying
 *
 *     sizeBytes = 157286400     (the earlier stat)
 *     sha256 over 157290496 bytes
 *
 * i.e. `sizeBytes` and `sha256` describing different contents, off by 4096 bytes, on a manifest the
 * agent PINS and the server SIGNS. Size taken from the digest's own pass cannot disagree with the
 * digest, by construction rather than by discipline.
 *
 * ## THE CONTRACT
 *
 * - **Async and streamed.** The event loop is never blocked for the length of the file. This is the
 *   property the sync copy lost and it is not negotiable for a route handler.
 * - **One pass, one source of truth.** `size` is the sum of the chunk lengths that were hashed. There
 *   is no second `stat`, so there is nothing to disagree.
 * - **A digest that cannot complete is an ERROR, never a silent `null` or a partial hash.** An absent
 *   digest must never reach a manifest: an agent that pins nothing pins nothing. A caller that wants
 *   "not available" must catch, because deciding to answer `null` is the caller's judgement about its
 *   own manifest, not this function's.
 * - **Empty file is a real digest**, `e3b0c442...`, not an absence. An empty artifact exists and is
 *   worth pinning; conflating it with a failure is how an empty file becomes an unverified download.
 *
 * ## THE IMPORT SHAPE IS LOAD-BEARING, AND GETTING IT WRONG SILENTLY UNOBSERVES THIS MODULE
 *
 * `import fs from 'node:fs'` — the DEFAULT import, matching `modules/agent/routes.ts`,
 * `modules/settings/routes.ts` and the guard in `src/modules/report/be-026.test.ts`.
 *
 * This was originally written as `import * as fs from 'node:fs'`, and that broke a guard that
 * monkey-patches `(fs as any).createReadStream` to count stream reads: under vitest a namespace
 * import and a default import of the same specifier are **different bindings**, so the patch never
 * reached the calls made here and `be-026.test.ts` failed with `nothing was read through a stream at
 * all: expected 0 to be greater than 0`. Attributed by running the test at this module's parent commit,
 * where it passes — so it was a regression introduced by the CONSOLIDATION, not by anything it
 * consolidated.
 *
 * Recorded because the failure is the worst shape of this defect class: **the guard was still green in
 * every suite that did not patch `fs`, the code was correct, and the only symptom was one unrelated file
 * going red.** It is the mirror of the `vi.spyOn`-on-CJS-exports trap this campaign has hit twice, and the
 * general rule is the same in both directions — **an instrument that patches a module's exports observes
 * only the bindings it shares, so a refactor that changes an import shape can silently remove an observer
 * without changing behaviour.**
 *
 * ## WHAT THIS DOES NOT COVER
 *
 * A NETWORK body with a byte cap is a different job and stays separate — see `digestResBody` in
 * `lib/offline-pkg-sources.ts`. It has to stop mid-stream at a limit, count what it refused, and
 * distinguish a mid-stream abort from a declared oversize; folding that in here would give one
 * function two contracts, and a function with two contracts is a function whose callers disagree
 * about which one they are calling.
 */
export interface FileDigest {
  /** lower-case hex sha256 of the bytes read, over exactly `size` bytes */
  sha256: string;
  /** the count of bytes actually hashed - NOT a stat taken at any other moment */
  size: number;
}

/**
 * Digest a file on disk in one streamed, non-blocking pass.
 *
 * @throws whatever `fs` throws - an unreadable or vanished file is an ERROR, not an absence.
 */
export function streamedFileDigest(filePath: string): Promise<FileDigest> {
  return new Promise<FileDigest>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let size = 0;
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      size += buf.length;
      hash.update(buf);
    });
    stream.on('error', reject);
    stream.on('end', () => resolve({ sha256: hash.digest('hex'), size }));
  });
}
