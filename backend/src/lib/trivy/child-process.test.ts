import { describe, it, expect } from 'vitest';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { CHILD_MAX_BUFFER, runChecked, type TrivyExecFile } from './child-process.js';

const NODE = process.execPath;

describe('A. child-exit classification against real child_process', () => {
  const real = execFile as unknown as TrivyExecFile;

  it('treats a clean exit-0 as success', async () => {
    const r = await runChecked(real, NODE, ['-e', 'process.exit(0)'], { timeout: 20_000 });
    expect(r).toMatchObject({ ok: true, childCode: 0, signal: null, timedOut: false });
  });

  it('treats a NONZERO exit as a failure carrying its exit code', async () => {
    const r = await runChecked(real, NODE, ['-e', 'process.exit(3)'], { timeout: 20_000 });
    expect(r.ok).toBe(false);
    expect(r.childCode).toBe(3);
    expect(r.timedOut).toBe(false);
    expect(r.error).toContain('exit 3');
  });

  it('treats a child killed by our own timeout as a failure, not a success', async () => {
    const r = await runChecked(real, NODE, ['-e', 'setTimeout(() => {}, 60000)'], { timeout: 400 });
    expect(r.ok).toBe(false);
    expect(r.timedOut).toBe(true);
    expect(r.signal).toBe('SIGTERM');
    expect(r.childCode).toBeNull();
  });

  it('treats a missing binary (spawn error) as a failure, not a success', async () => {
    const missing = path.join(os.tmpdir(), 'vmr-t23-no-such-binary-9f2a.exe');
    const r = await runChecked(real, missing, ['--version'], { timeout: 20_000 });
    expect(r.ok).toBe(false);
    expect(r.childCode).toBe('ENOENT');
  });

  it('classifies a child whose stdout exceeds maxBuffer as a failure', async () => {
    const r = await runChecked(real, NODE, ['-e', `process.stdout.write("x".repeat(${CHILD_MAX_BUFFER + 4096}))`], { timeout: 30_000 });
    expect(r.ok).toBe(false);
    expect(r.childCode).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
  });

  it('handles an exec that throws synchronously as a failure, not a success', async () => {
    const boom: TrivyExecFile = () => { throw new Error('spawn exploded'); };
    const r = await runChecked(boom, NODE, ['-e', ''], { timeout: 1000 });
    expect(r.ok).toBe(false);
    expect(r.error).toContain('spawn exploded');
  });

  it('runs a verification child with its stdout ignored and still classifies it', async () => {
    const ok = await runChecked(real, NODE, ['-e', 'process.exit(0)'], { timeout: 20_000, stdio: ['ignore', 'ignore', 'pipe'] });
    expect(ok.ok).toBe(true);
    const bad = await runChecked(real, NODE, ['-e', 'process.exit(7)'], { timeout: 20_000, stdio: ['ignore', 'ignore', 'pipe'] });
    expect(bad.ok).toBe(false);
    expect(bad.childCode).toBe(7);
  });
});
