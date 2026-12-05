import path from 'node:path';

/** The callback contract of `child_process.execFile` used by the worker. */
export type TrivyExecFile = (
  file: string,
  args: readonly string[],
  options: TrivyExecOptions,
  callback: (err: TrivyExecError | null, stdout: string, stderr: string) => void,
) => unknown;

export interface TrivyExecOptions {
  timeout?: number;
  maxBuffer?: number;
  /** 'ignore' the child's stdout: used for verification children whose listing can be large. */
  stdio?: Array<'pipe' | 'ignore'>;
  /** Extra environment for the child (merged over the parent's by the caller). */
  env?: Record<string, string>;
}

export interface TrivyExecError extends Error {
  /** Number for an exit status, string for a spawn-level error (e.g. 'ENOENT'). */
  code?: number | string | null;
  signal?: string | null;
  /** True when node killed the child because our own `timeout` elapsed. */
  killed?: boolean;
}

export interface ChildOutcome {
  ok: boolean;
  /** Exit status, spawn error code, or null when the child produced neither. */
  childCode: number | string | null;
  /** Terminating signal, or null. */
  signal: string | null;
  /** True when the child was killed by the timeout we set. */
  timedOut: boolean;
  /** Short human-readable diagnosis. Absent on success. */
  error?: string;
}

/** Generous stdout budget: these children list or stream, they do not chat. */
export const CHILD_MAX_BUFFER = 16 * 1024 * 1024;

/**
 * The single child-process gate.
 *
 * Node's execFile collapses nonzero exits, signals, spawn errors, timeouts and
 * output-cap failures into one non-null error. Every one is a failure; only a
 * clean exit-0 resolves with `ok: true`.
 */
export function runChecked(
  exec: TrivyExecFile,
  file: string,
  args: readonly string[],
  options: TrivyExecOptions = {},
): Promise<ChildOutcome> {
  return new Promise<ChildOutcome>((resolve) => {
    let settled = false;
    const done = (o: ChildOutcome) => { if (!settled) { settled = true; resolve(o); } };
    try {
      exec(file, args, { timeout: options.timeout, maxBuffer: CHILD_MAX_BUFFER, stdio: options.stdio, env: options.env }, (err) => {
        if (!err) return done({ ok: true, childCode: 0, signal: null, timedOut: false });
        const e = err as TrivyExecError;
        const childCode = e.code === undefined ? null : e.code;
        const signal = e.signal ?? null;
        // `killed` is how node reports "we terminated it at the timeout". A
        // child that killed ITSELF reports a numeric exit code instead, which
        // is why a signal alone is not sufficient and `killed` is checked.
        const timedOut = e.killed === true;
        const what = timedOut
          ? `timed out after ${options.timeout ?? 0}ms`
          : signal
            ? `killed by ${signal}`
            : `exit ${childCode === null ? 'unknown' : childCode}`;
        done({ ok: false, childCode, signal, timedOut, error: `${path.basename(file)}: ${what}` });
      });
    } catch (e: any) {
      // execFile itself threw (bad argument shape, or an unexecutable file on
      // Windows). Still a failure, never a silently-resolved success.
      done({ ok: false, childCode: null, signal: null, timedOut: false, error: `${path.basename(file)}: spawn threw: ${String(e?.message || e).slice(0, 120)}` });
    }
  });
}
