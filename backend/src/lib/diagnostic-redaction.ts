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
