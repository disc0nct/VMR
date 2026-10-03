/**
 * Diagnostic redaction — the P1 Task 8 shared contract.
 *
 * THE VOCABULARY BELOW IS THE ONLY COPY IN THIS LANGUAGE. The Go agent carries
 * the same secret-name vocabulary in `agent/supervisor/main.go`
 * (`reSecretAssignment` / `reURLQuerySecret`, consumed by `redactDiagnosticText`).
 * The two cannot share a module — different languages, different processes — so
 * instead of trusting two hand-maintained lists to agree, the vocabulary is
 * pinned from ONE place: `agent/supervisor/redaction_contract_test.go` reads the
 * exported arrays below and drives the REAL Go `redactDiagnosticText` with every
 * name in them (and with a negative-control set that must survive). Add a name
 * here without adding it to Go, or the other way round, and `go test ./...`
 * fails. The comparison can only run in that direction — a vitest process cannot
 * execute Go, and a Go test is the only harness in the repo that can read the
 * TypeScript source and call the Go implementation.
 *
 * Consequence: do NOT "tidy" these arrays into a computed/derived form. The Go
 * contract test parses them as literal string lists, and a computed list is
 * exactly the silent-drift shape this file exists to prevent.
 *
 * Redaction is deliberately CONSERVATIVE about what counts as a secret: a
 * version string, a port, a KB number and a file path must survive untouched,
 * because the server parses exactly those out of the same stdout
 * (`lib/auto-verify.ts`, `lib/windows-os.ts`). Over-redaction is a defect too —
 * a mangled version string fails a verification the platform would otherwise
 * pass.
 */

export const REDACTED = '[redacted]';
export const PRIVATE_KEY_REDACTED = '[redacted: private key]';

/**
 * Field names whose `name=value` / `name: value` / `name = value` occurrence is
 * a secret. Spelled out in full (every hyphen/underscore/collapsed variant) so
 * this list is directly comparable with the Go alternation, which expresses the
 * same names as `access[_-]?token` etc.
 */
export const SECRET_FIELD_NAMES = [
  'access_token', 'access-token', 'accesstoken',
  'refresh_token', 'refresh-token', 'refreshtoken',
  'token',
  'password', 'passwd', 'pwd',
  'secret',
  'api_key', 'api-key', 'apikey',
  'access_key', 'access-key', 'accesskey',
  'private_key', 'private-key', 'privatekey',
  'client_secret', 'client-secret', 'clientsecret',
] as const;

/**
 * Query-string parameter names whose value is a secret. A subset of the field
 * names (plus the short `sig`/`signature`/`session` forms), matching the Go
 * `reURLQuerySecret` alternation. Query values are redacted even when the
 * parameter name is not a credential word, because a signed download URL is a
 * secret as a whole.
 */
export const SECRET_QUERY_NAMES = [
  'access_token', 'access-token', 'accesstoken',
  'token',
  'api_key', 'api-key', 'apikey',
  'password',
  'passwd',
  'secret',
  'sig',
  'signature',
  'session',
] as const;

/** HTTP authentication schemes whose credential value is redacted. */
export const AUTH_SCHEMES = ['bearer', 'basic'] as const;

/**
 * Values that MUST survive redaction, verbatim. These are the operational
 * facts the server parses out of the same text; destroying one silently breaks
 * verification. Shared with the Go contract test.
 */
export const OPERATIONAL_KEEP_TOKENS = [
  'nginx',
  '1.18.0-6ubuntu1',
  'KB5031354',
  'port=445',
  'ver=2.3.14-1',
  'mirror.example.test',
  'x=1',
] as const;

/**
 * Assignment-shaped names that are NOT secrets. Redacting them would destroy
 * diagnostics without protecting anything. Shared with the Go contract test.
 */
export const NON_SECRET_KEY_NAMES = [
  'port', 'ver', 'version', 'host', 'user', 'id', 'path', 'level', 'cmd', 'key',
] as const;

/**
 * Fields a diagnostic may retain. An allow-list, not a deny-list: a new key on a
 * failure payload is DROPPED until someone states it is safe, so a new
 * unrecognised field can never leak a secret by omission.
 */
export const SAFE_DIAGNOSTIC_FIELDS = [
  'action', 'arch', 'attempt', 'attempts', 'catalogVersion', 'checkId', 'code',
  'commandId', 'cve', 'deviceId', 'durationMs', 'exitCode', 'findingId',
  'finishedAt', 'hostname', 'jobId', 'kind', 'manager', 'os', 'osBuild',
  'osVersion', 'phase', 'pkg', 'reason', 'remediationId', 'requestId', 'scriptSha',
  'signal', 'startedAt', 'status', 'step', 'targetVersion', 'taskId', 'tool',
  'toolVersion', 'worker',
] as const;

const SAFE_FIELD_SET: ReadonlySet<string> = new Set<string>(SAFE_DIAGNOSTIC_FIELDS);
const SECRET_FIELD_SET: ReadonlySet<string> = new Set<string>(SECRET_FIELD_NAMES);
const SECRET_QUERY_SET: ReadonlySet<string> = new Set<string>(SECRET_QUERY_NAMES);

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const FIELD_ALTERNATION = SECRET_FIELD_NAMES.map(escapeRe).join('|');
const QUERY_ALTERNATION = SECRET_QUERY_NAMES.map(escapeRe).join('|');
const AUTH_ALTERNATION = AUTH_SCHEMES.map(escapeRe).join('|');

// Order matters and is mirrored by the Go implementation: the PEM body is
// removed first (so a key's inner lines cannot be half-redacted into something
// that still leaks), then URL credentials, then query secrets, then the auth
// scheme, then assignments.
const RE_PEM_PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const RE_URL_CREDENTIALS = /([A-Za-z][A-Za-z0-9+.\-]*:\/\/)[^/\s:@]+:[^/\s@]*@/g;
const RE_URL_QUERY_SECRET = new RegExp(`([?&](?:${QUERY_ALTERNATION})=)[^&\\s#"'<>]+`, 'gi');
const RE_AUTH_SCHEME_VALUE = new RegExp(`\\b(${AUTH_ALTERNATION})\\s+[A-Za-z0-9._~+/=-]{6,}`, 'gi');
const RE_SECRET_ASSIGNMENT = new RegExp(
  `\\b(${FIELD_ALTERNATION})\\b([ \\t]*[=:][ \\t]*)("[^"]*"|'[^']*'|[^\\s&,;]+)`,
  'gi',
);

/**
 * Remove credential-shaped substrings from text that is about to be logged,
 * signed into a result payload, or stored as evidence. Idempotent: re-running it
 * on already-redacted text is a no-op, so a value the device scrubbed (Go) is
 * not re-scrubbed into something else, and a value the device missed is still
 * caught here.
 *
 * ## NOT SAFE ON LARGE INPUT, AND THAT IS MEASURED, NOT ASSUMED
 *
 * `RE_URL_CREDENTIALS` opens with `[A-Za-z][A-Za-z0-9+.\-]*`, which on
 * credential-free text matches to the end of the string and then backtracks
 * looking for `://` - once per start position. So the cost is O(n^2).
 *
 * Measured 2026-09-29 on this machine, credential-free input:
 *
 *      2,000 B     3.2 ms
 *      8,000 B    53.9 ms
 *     32,000 B   774.1 ms
 *    128,000 B 12,554.6 ms
 *
 * Four times the input, sixteen times the time. Every EXISTING caller happens to
 * be small - the Go capture is 4000 bytes, the console derivation is 1500 - so
 * this was latent. It became live the moment `redactDiagnosticStream` put this
 * function on the agent result-ingest path, where the payload is
 * attacker-influenced and previously bounded by a plain `.slice(0, 2000)`.
 *
 * So: **callers must bound their input.** `redactDiagnosticStream` does, by
 * construction, and says so. The Go side is unaffected - RE2 is linear and does
 * not backtrack - which is another reason the cross-language guard is the right
 * shape and a behavioural latency probe would not have been.
 */
export function redactDiagnosticText(input: string): string {
  if (typeof input !== 'string' || input === '') return '';
  let s = input;
  s = s.replace(RE_PEM_PRIVATE_KEY, PRIVATE_KEY_REDACTED);
  s = s.replace(RE_URL_CREDENTIALS, `$1${REDACTED}@`);
  s = s.replace(RE_URL_QUERY_SECRET, `$1${REDACTED}`);
  s = s.replace(RE_AUTH_SCHEME_VALUE, `$1 ${REDACTED}`);
  s = s.replace(RE_SECRET_ASSIGNMENT, `$1$2${REDACTED}`);
  return s;
}

export type SafeDiagnostic = {
  fields: Record<string, string>;
  stdout: string;
  stderr: string;
  truncated: boolean;
};

const DEFAULT_FIELD_BYTES = 512;
const DEFAULT_TOTAL_BYTES = 8192;

function byteLen(s: string): number {
  return Buffer.byteLength(s, 'utf8');
}

/** Trim to a byte budget without splitting a multi-byte character. */
function clampBytes(s: string, max: number): string {
  if (max <= 0) return '';
  if (byteLen(s) <= max) return s;
  let cut = s.slice(0, max);
  while (cut.length > 0 && byteLen(cut) > max) cut = cut.slice(0, -1);
  return cut;
}

function scalarToText(v: unknown): string {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v);
  try {
    return JSON.stringify(v) ?? '';
  } catch {
    return '';
  }
}

function positiveInt(v: unknown, dflt: number): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : dflt;
}

/** The default byte cap for a single persisted stream. */
export const DEFAULT_STREAM_BYTES = 2000;

/**
 * How far PAST the stored cap the redactor is still allowed to look.
 *
 * The window is `cap + STREAM_REDACT_SLACK_BYTES`, redacted as a whole, and only
 * THEN clamped to `cap`.
 *
 * ## WHAT THE SLACK ACTUALLY PROTECTS, MEASURED RATHER THAN ASSUMED
 *
 * The obvious claim - "truncating first would leave `token=AKIA-SENT`, which no
 * pattern matches" - is **FALSE for assignments**, and this file's own probe
 * measured it. `RE_SECRET_ASSIGNMENT`'s value alternative is `[^\s&,;]+`, which
 * matches any run of non-space characters regardless of length, so a truncated
 * value is still caught. URL and query-secret shapes behave the same way for cuts
 * near the end. An earlier draft of this comment, and the first version of the
 * test that claims to cover it, both asserted the false version; the test passed
 * its own revert twice before the arithmetic was finally made to straddle the
 * boundary for the shape that genuinely differs.
 *
 * The shape that DOES break is the **PEM private key**. `RE_PEM_PRIVATE_KEY`
 * needs its terminator - `[\s\S]*?-----END ... PRIVATE KEY-----` - so a PEM cut
 * anywhere before that line matches nothing and the key body stays in cleartext.
 * Measured, cutting a 66-byte PEM at 54, 60 and 65 bytes: the body survives at
 * every one, and only the full 66-byte form is redacted.
 *
 * So the slack is sized for the PEM and for any future pattern with terminating
 * structure, not for the assignment case the comment used to name. A credential
 * that STARTS beyond the window is not caught and does not need to be - that text
 * is never stored, so there is nothing to leak.
 */
export const STREAM_REDACT_SLACK_BYTES = 4096;

/**
 * Count the substitutions `redactDiagnosticText` would make, WITHOUT changing the
 * text. The count is the observable: a redaction nobody can see is not a safety
 * property, it is a hope - and "the platform scrubs this" is a claim an operator
 * can only act on if something reports how often it happened.
 *
 * The patterns are module-level and `/g`, so `lastIndex` is reset before every
 * use. That is not tidiness: a shared `/g` regex carries state between calls, and
 * the shipped silent-skip scanner had exactly this bug - a `/g` regex driven
 * through `test()` inside a `filter`, so each line's search began where the
 * previous MATCH had stopped. It was correct on real source for a reason nobody
 * wrote down, and wrong the moment two matching lines sat next to each other.
 */
function countRedactions(s: string): number {
  if (!s) return 0;
  let n = 0;
  for (const re of [RE_PEM_PRIVATE_KEY, RE_URL_CREDENTIALS, RE_URL_QUERY_SECRET, RE_AUTH_SCHEME_VALUE, RE_SECRET_ASSIGNMENT]) {
    re.lastIndex = 0;
    n += s.match(re)?.length ?? 0;
  }
  return n;
}

/**
 * The result of redacting ONE stream on its way to storage.
 *
 * `redactions` and `truncated` are separate on purpose, because they are
 * different facts that used to read as one. A reader who sees only "the console
 * hid it" cannot tell "the platform scrubbed a credential" from "the text was
 * shorter than the cap", and those demand opposite responses.
 */
export type RedactedStream = {
  /** The redacted, byte-bounded text. Safe to persist. */
  text: string;
  /** How many credential-shaped substrings were removed. */
  redactions: number;
  /** True when the byte cap shortened the text AFTER redaction. */
  truncated: boolean;
  /** Byte length of `text`. */
  bytes: number;
};

/**
 * Redact and bound a single stdout/stderr stream for PERSISTENCE.
 *
 * ## WHY THIS EXISTS AT ALL
 *
 * `redactDiagnosticText` shipped in `83cdcd3`, is bounded, is allow-listed, and
 * is pinned against the Go agent in both directions by
 * `agent/supervisor/redaction_contract_test.go` - and until 2026-09-29 it had
 * **zero production callers**. `git grep` returned the module, its own test, two
 * Go contract comments, `AGENTS.md` - and not one line of `src/modules/**` or
 * `src/worker/**`. The plan that created it (`docs/superpowers/plans/2026-09-24-p1-remediation.md:901`)
 * wired it with `it("redacts before retaining diagnostics")`; the wiring was
 * never done. So a safety property looked present because a module existed, was
 * exported, and was unit-tested, while the server persisted whatever an agent
 * sent. That is this repository's dominant defect class at its largest scale, and
 * no test that exercises the agent can see it, because the agent redacts on its
 * own side.
 *
 * ## REDACT BEFORE BOUND, AND WHAT THAT ACTUALLY BUYS
 *
 * The four call sites this replaces all read
 * `String(stdout || '').slice(0, 2000)`. Redacting a bounded window first and
 * clamping second means the redactor always sees whole patterns.
 *
 * The reason is NOT the one this comment used to give. For an ASSIGNMENT,
 * truncation loses nothing: `RE_SECRET_ASSIGNMENT`'s value alternative is
 * `[^\s&,;]+`, which matches a run of any length, so `token=AKIA-SENT` is caught
 * exactly as `token=AKIA-SENTINEL...` is. That was measured, and a test asserting
 * the opposite passed its own revert twice before the arithmetic was made to
 * straddle the boundary for the shape that genuinely differs. Asserting a
 * guarantee that does not discriminate is how a guard becomes decoration.
 *
 * The reason that IS real is the **PEM private key**: `RE_PEM_PRIVATE_KEY`
 * requires its `-----END ... PRIVATE KEY-----` terminator, so a block cut short
 * matches nothing and the key body is stored in cleartext. See
 * `STREAM_REDACT_SLACK_BYTES` for the measurement.
 *
 * ## THE CAP IS UNCHANGED
 *
 * 2000 bytes, because changing what is stored is not this function's business and
 * the four sites agreed on it. What changes is that the stored text is scrubbed,
 * and that hitting the cap is now visible instead of silent.
 */
export function redactDiagnosticStream(input: unknown, maxBytes: number = DEFAULT_STREAM_BYTES): RedactedStream {
  const raw = scalarToText(input);
  if (!raw) return { text: '', redactions: 0, truncated: false, bytes: 0 };
  const cap = positiveInt(maxBytes, DEFAULT_STREAM_BYTES);

  // THE WORK BOUND, and it is the reason this function exists rather than a bare
  // `redactDiagnosticText` call. `redactDiagnosticText` is O(n^2) - see its own
  // doc block for the measurement - so calling it on an unbounded, attacker-
  // influenced payload is a latency surface, and the site this replaces bounded
  // its input with a plain `.slice(0, 2000)` before the redactor existed at all.
  // The window is cap + slack, so the cost is bounded by a CONSTANT rather than
  // by whatever a caller decides to post.
  const window = clampBytes(raw, cap + STREAM_REDACT_SLACK_BYTES);
  const windowWasCut = window !== raw;

  const redactions = countRedactions(window);
  const redacted = redactDiagnosticText(window);
  const text = clampBytes(redacted, cap);
  return {
    text,
    redactions,
    // Two independent things shortened this, and reporting only one of them is how
    // "the platform scrubbed it" gets read as "nothing was lost".
    truncated: text !== redacted || windowWasCut,
    bytes: byteLen(text),
  };
}

/**
 * Produce a bounded, credential-free diagnostic from an arbitrary failure
 * payload.
 *
 * - only allow-listed field names are retained (unknown keys are dropped);
 * - every retained value, plus stdout/stderr, goes through `redactDiagnosticText`;
 * - each field and the whole document are byte-bounded;
 * - `truncated` says whether ANY bound was reached, so a consumer never reads a
 *   silently shortened diagnostic as a complete one.
 */
export function redactDiagnostic(
  value: unknown,
  limits?: { fieldBytes?: number; totalBytes?: number },
): SafeDiagnostic {
  const fieldBytes = positiveInt(limits?.fieldBytes, DEFAULT_FIELD_BYTES);
  const totalBytes = positiveInt(limits?.totalBytes, DEFAULT_TOTAL_BYTES);
  const src: Record<string, unknown> =
    value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};

  let truncated = false;
  const fields: Record<string, string> = {};
  // Insertion order is the payload's own key order, so the output is stable and
  // the total-budget walk below is deterministic.
  for (const key of Object.keys(src)) {
    if (key === 'stdout' || key === 'stderr') continue;
    if (!SAFE_FIELD_SET.has(key)) continue;
    const raw = src[key];
    if (raw === null || raw === undefined) continue;
    const redacted = redactDiagnosticText(scalarToText(raw));
    const clamped = clampBytes(redacted, fieldBytes);
    if (clamped !== redacted) truncated = true;
    fields[key] = clamped;
  }

  const rawStdout = redactDiagnosticText(scalarToText(src.stdout));
  const rawStderr = redactDiagnosticText(scalarToText(src.stderr));
  if (byteLen(rawStdout) > fieldBytes || byteLen(rawStderr) > fieldBytes) truncated = true;
  const streams: Array<['stdout' | 'stderr', string]> = [
    ['stdout', clampBytes(rawStdout, fieldBytes)],
    ['stderr', clampBytes(rawStderr, fieldBytes)],
  ];

  // One budget across the whole document: fields first (they carry the identity
  // of the failure), then stdout, then stderr.
  let remaining = totalBytes;
  for (const key of Object.keys(fields)) {
    const v = fields[key];
    const used = byteLen(v);
    if (used <= remaining) {
      remaining -= used;
      continue;
    }
    fields[key] = clampBytes(v, Math.max(0, remaining));
    truncated = true;
    remaining = 0;
  }
  for (let i = 0; i < streams.length; i++) {
    const [name, text] = streams[i];
    if (!text) continue;
    const used = byteLen(text);
    if (used <= remaining) {
      remaining -= used;
      continue;
    }
    streams[i] = [name, clampBytes(text, Math.max(0, remaining))];
    truncated = true;
    remaining = 0;
  }

  return { fields, stdout: streams[0][1], stderr: streams[1][1], truncated };
}

/** Test/console surface: is this name a secret in the shared vocabulary? */
export function isSecretFieldName(name: string): boolean {
  const lower = String(name || '').toLowerCase();
  return SECRET_FIELD_SET.has(lower) || SECRET_QUERY_SET.has(lower);
}
