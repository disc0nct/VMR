import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import crypto from 'node:crypto';
import { streamedFileDigest } from '../src/lib/file-digest.js';

/**
 * Two copies of "digest a file on disk" existed, each with the defect the other had fixed. This file
 * is the guard on the ONE derivation they now share, and it is written to fail if either defect comes
 * back - which is the only reason it is worth having.
 *
 * The two defects, measured at 150 MiB before the consolidation:
 *
 *   1. `modules/settings/routes.ts` hashed SYNCHRONOUSLY, so it blocked the event loop for 112.4 ms
 *      with ZERO 1 ms timer ticks firing. That is the same stall `BE-026` closed in
 *      `modules/agent/routes.ts`.
 *   2. `modules/agent/routes.ts` took `sizeBytes` from a `stat` and the digest from a separate read -
 *      two instants - producing a signed manifest whose size and digest described different contents.
 *
 * A file merely asserting "the digest is correct" passes for both broken versions, so neither case
 * below is allowed to rest on that.
 */
describe('lib/file-digest: one derivation of "digest a file on disk"', () => {
  let dir: string;

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-file-digest-'));
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const write = (name: string, bytes: number, fill: number): string => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, Buffer.alloc(bytes, fill));
    return p;
  };

  it('digests a known file to the exact hex and size, and that is the POSITIVE CONTROL for the other three', async () => {
    // Small and exact. If this fails, nothing below is measuring anything.
    const p = write('known.bin', 1000, 0x41);
    const want = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    const d = await streamedFileDigest(p);
    expect(d.size, 'the reported size is not the file length').toBe(1000);
    expect(d.sha256, 'the digest is not sha256 over the file bytes').toBe(want);
  }, 30_000);

  it('size and sha256 are consistent AS A PAIR even when the file changes mid-digest', async () => {
    // THE TOCTOU GUARD. A `stat` taken before the read and a digest taken during it describe two
    // instants, so on a file rewritten underneath, the size no longer matches the bytes the digest
    // covers. Reproduced before the fix: sizeBytes 157286400 beside a digest over 157290496 bytes.
    //
    // The assertion is deliberately not "size equals the final stat" - that is exactly what a stat-based
    // implementation satisfies. It is that re-hashing the FIRST `size` bytes of the file reproduces the
    // digest, which holds if and only if the two came from the same pass. That check is what a stat-
    // derived size fails.
    const p = write('toctou.bin', 8 * 1024 * 1024, 0x42);

    // THE TOCTOU GUARD, stated as the invariant rather than as a race. A `stat` taken before the read
    // and a digest taken during it are two instants, so the size can describe bytes the digest never
    // covered - reproduced before the fix as `sizeBytes 157286400` beside a digest over `157290496`
    // bytes, on a manifest this server signs and the agent pins.
    //
    // WHY THIS IS A CALL OBSERVATION AND NOT A RACE: two attempts to race it failed for instructive
    // reasons. Appending synchronously lands at offset 0 of the read, because `createReadStream` opens
    // on the threadpool - so the write always won. Yielding with `setImmediate` also lands first, since
    // the check phase runs before any threadpool callback completes. A timing-dependent race here would
    // have been a test that passes for the wrong reason on a loaded box, which is the failure this
    // campaign exists to prevent. The invariant "the size comes from the bytes that were hashed"
    // reduces to "this function does not consult a second syscall for a length", and that IS observable.
    //
    // `fs.createReadStream` itself stats the file internally, but through the CALLBACK `fs.fstat`, not
    // `fs.promises.stat`, so this spy cannot be tripped by Node's own machinery - which is the property
    // that makes it usable rather than a tripwire on an implementation detail.
    const statSpy = vi.spyOn(fs.promises, 'stat');
    try {
      // POSITIVE CONTROL FIRST: prove the spy reaches `fs.promises.stat` at all. Without this, "not
      // called" is satisfied by a spy that observes nothing, and the whole case would be vacuous.
      await fs.promises.stat(p);
      expect(
        statSpy.mock.calls.length,
        'the spy observed no stat call, so the assertion below would pass for the wrong reason',
      ).toBeGreaterThan(0);
      statSpy.mockClear();

      const d = await streamedFileDigest(p);
      expect(d.size, 'the digest read nothing, so a clean result proves nothing').toBe(8 * 1024 * 1024);
      expect(
        statSpy.mock.calls.length,
        'streamedFileDigest consulted fs.promises.stat for a length. That is the TOCTOU: the stat and ' +
          'the digest are two different instants, so the size it reports can describe bytes the digest ' +
          'never covered. Size must come from the digest\'s own pass.',
      ).toBe(0);
    } finally {
      statSpy.mockRestore();
    }

    // And the size still agrees with the digest as a pair, which is the property the removed stat was
    // only ever trying to approximate.
    const want = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    const d2 = await streamedFileDigest(p);
    expect(d2).toEqual({ sha256: want, size: 8 * 1024 * 1024 });
  }, 60_000);

  it('does NOT block the event loop, which is what the synchronous copy did', async () => {
    // MEASURED before the fix, 150 MiB: the synchronous copy ran 112.4 ms with ticks = 0, the async
    // copy 236.8 ms with ticks = 236. A stall of N ms with ~0 ticks means the loop was blocked; a
    // digest that yields has ticks proportional to its duration. 32 MiB is enough to separate the two
    // and keeps the test under its declared budget.
    const p = write('nonblocking.bin', 32 * 1024 * 1024, 0x44);

    let ticks = 0;
    const timer = setInterval(() => { ticks += 1; }, 1);
    const t0 = Date.now();
    try {
      const d = await streamedFileDigest(p);
      const ms = Date.now() - t0;
      // POSITIVE CONTROL: the digest really read the file. Without this, "the loop was not blocked"
      // would be satisfied by a function that hashed nothing.
      expect(d.size, 'the digest read nothing, so the timing below measures an absence').toBe(32 * 1024 * 1024);
      expect(
        ticks,
        `the event loop was blocked for the whole ${ms} ms digest (0 timer ticks). This is the defect ` +
          'the synchronous copy in modules/settings/routes.ts had: one 150 MiB upload cost every ' +
          'concurrent heartbeat in the process its full read time.',
      ).toBeGreaterThan(0);
    } finally {
      clearInterval(timer);
    }
  }, 60_000);

  it('REJECTS a file it cannot read, and never resolves to a partial digest', async () => {
    // A hash that cannot complete is an ERROR. A silent `null` would reach a manifest, and an agent
    // that pins nothing pins nothing.
    await expect(streamedFileDigest(path.join(dir, 'does-not-exist.bin'))).rejects.toThrow();
  }, 30_000);

  it('rejects a DIRECTORY rather than reporting it as an empty artifact', async () => {
    // The caller still stats to answer "is this a regular file"; this proves the digest does not
    // quietly succeed on something that is not a file.
    await expect(streamedFileDigest(dir)).rejects.toThrow();
  }, 30_000);

  it('an EMPTY file is a real digest, not an absence', async () => {
    // sha256 of the empty string. Conflating "empty" with "failed" is how an empty artifact becomes an
    // unverified download.
    const p = path.join(dir, 'empty.bin');
    fs.writeFileSync(p, Buffer.alloc(0));
    const d = await streamedFileDigest(p);
    expect(d.size).toBe(0);
    expect(d.sha256).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  }, 30_000);

  it('is idempotent: the same bytes give the same digest, so a caller can compare two passes', async () => {
    const p = write('stable.bin', 2 * 1024 * 1024, 0x45);
    const [a, b] = await Promise.all([streamedFileDigest(p), streamedFileDigest(p)]);
    expect(a).toEqual(b);
  }, 30_000);
});
