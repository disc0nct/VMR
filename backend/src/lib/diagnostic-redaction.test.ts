/**
 * Behavioural contract for `redactDiagnostic` (P1 Task 8).
 *
 * WHY THIS FILE IS NOT A SOURCE SCAN. The plan's sketch for this task asserted
 * `expect(JSON.stringify(safe)).not.toContain("secret")` against a function the
 * plan also defined, which proves nothing about the production code. Every
 * assertion here calls the real exported function and inspects its OUTPUT.
 *
 * The cross-language half of the contract (the Go agent must remove exactly the
 * same set of names) cannot be asserted here - a vitest process cannot execute
 * Go. It lives in `agent/supervisor/redaction_contract_test.go`, which reads the
 * exported vocabulary below and drives the real Go `redactDiagnosticText` with
 * it. What IS asserted here is that the TypeScript side genuinely applies its
 * own vocabulary, so the Go comparison is comparing a working implementation on
 * both sides rather than two inert lists.
 */
import { describe, expect, it } from 'vitest';
import {
  AUTH_SCHEMES,
  NON_SECRET_KEY_NAMES,
  OPERATIONAL_KEEP_TOKENS,
  PRIVATE_KEY_REDACTED,
  REDACTED,
  SAFE_DIAGNOSTIC_FIELDS,
  SECRET_FIELD_NAMES,
  SECRET_QUERY_NAMES,
  isSecretFieldName,
  redactDiagnostic,
  redactDiagnosticText,
} from './diagnostic-redaction.js';

const PROBE = 'Zq7Probe';

describe('redactDiagnosticText removes credentials and keeps operational values', () => {
  it('removes every name the shared vocabulary calls a secret, in every spelling', () => {
    // Non-vacuity first: a redaction that matches nothing would make the rest of
    // this file pass for the wrong reason.
    expect(redactDiagnosticText(`token=${PROBE}`)).not.toContain(PROBE);

    for (const name of SECRET_FIELD_NAMES) {
      const forms: Array<[string, string]> = [
        ['assignment', `${name}=${PROBE}`],
        ['spaced', `${name} = ${PROBE}`],
        ['colon', `${name}: ${PROBE}`],
        ['quoted', `${name}="${PROBE}"`],
        ['exported', `export ${name}=${PROBE}`],
        ['query-first', `?${name}=${PROBE}`],
        ['query-next', `https://host.test/p?${name}=${PROBE}&x=1`],
      ];
      for (const [form, input] of forms) {
        expect(redactDiagnosticText(input), `${name} (${form})`).not.toContain(PROBE);
      }
    }
    for (const name of SECRET_QUERY_NAMES) {
      for (const input of [
        `https://host.test/p?${name}=${PROBE}`,
        `https://host.test/p?x=1&${name}=${PROBE}&y=2`,
      ]) {
        expect(redactDiagnosticText(input), name).not.toContain(PROBE);
      }
    }
  });

  it('leaves names the vocabulary calls operational exactly as they were', () => {
    for (const name of NON_SECRET_KEY_NAMES) {
      const input = `${name}=${PROBE}`;
      expect(redactDiagnosticText(input), name).toContain(PROBE);
    }
    const line = OPERATIONAL_KEEP_TOKENS.join(' ');
    const out = redactDiagnosticText(line);
    for (const token of OPERATIONAL_KEEP_TOKENS) {
      expect(out, token).toContain(token);
    }
  });

  it('redacts URL credentials, auth schemes and a whole private key', () => {
    // The username AND the password go: the Go implementation replaces the whole
    // `user:pass@` pair with the marker too, and the two must agree.
    expect(redactDiagnosticText('https://svc:hunter2@mirror.test/pkg.deb')).toBe(
      `https://${REDACTED}@mirror.test/pkg.deb`,
    );
    expect(redactDiagnosticText('https://svc:hunter2@mirror.test/pkg.deb')).not.toContain('hunter2');
    expect(redactDiagnosticText(`Authorization: Bearer ${PROBE}`)).not.toContain(PROBE);
    for (const scheme of AUTH_SCHEMES) {
      expect(redactDiagnosticText(`${scheme} ${PROBE}`), scheme).not.toContain(PROBE);
    }
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowSecret\n-----END RSA PRIVATE KEY-----';
    const out = redactDiagnosticText(`before\n${pem}\nafter`);
    expect(out).toContain(PRIVATE_KEY_REDACTED);
    expect(out).not.toContain('MIIEowSecret');
  });

  it('is idempotent, so a value the device already scrubbed is not re-scrubbed', () => {
    const once = redactDiagnosticText(`token=${PROBE} https://u:p@h.test/x?token=${PROBE}`);
    expect(redactDiagnosticText(once)).toBe(once);
    expect(redactDiagnosticText(REDACTED)).toBe(REDACTED);
    expect(redactDiagnosticText(PRIVATE_KEY_REDACTED)).toBe(PRIVATE_KEY_REDACTED);
  });

  it('is total: every input type yields a string and never throws', () => {
    for (const input of ['', 'plain text', 'ünïcödé ✓', '\u0000\u0001', 'a'.repeat(5000)]) {
      expect(typeof redactDiagnosticText(input)).toBe('string');
    }
  });
});

describe('redactDiagnostic bounds and allow-lists', () => {
  it('keeps only allow-listed fields and drops everything else', () => {
    const safe = redactDiagnostic({
      action: 'pkg_update',
      deviceId: 'dev_1',
      exitCode: 0,
      // Not on the allow-list: dropped entirely, whatever it contains.
      enrollToken: 'super-secret-value',
      env: { PATH: '/usr/bin' },
      nested: { anything: 'here' },
    });
    expect(Object.keys(safe.fields).sort()).toEqual(['action', 'deviceId', 'exitCode']);
    // A dropped key's value must not survive anywhere in the document.
    expect(JSON.stringify(safe)).not.toContain('super-secret-value');
    expect(safe.fields.exitCode).toBe('0');
  });

  it('redacts a secret carried inside an allow-listed field', () => {
    const safe = redactDiagnostic({ reason: 'failed with token=abc123 and password=hunter2' });
    expect(safe.fields.reason).not.toContain('abc123');
    expect(safe.fields.reason).not.toContain('hunter2');
    expect(safe.fields.reason).toContain(REDACTED);
  });

  it('separates stdout and stderr, redacting both', () => {
    const safe = redactDiagnostic({ stdout: 'ok', stderr: `token=${PROBE}` });
    expect(safe.stdout).toBe('ok');
    expect(safe.stderr).not.toContain(PROBE);
    expect(safe.truncated).toBe(false);
  });

  it('reports truncation instead of silently shortening', () => {
    const long = 'v'.repeat(200);
    const small = redactDiagnostic({ stdout: long, stderr: long }, { fieldBytes: 50 });
    expect(Buffer.byteLength(small.stdout, 'utf8')).toBeLessThanOrEqual(50);
    expect(Buffer.byteLength(small.stderr, 'utf8')).toBeLessThanOrEqual(50);
    expect(small.truncated).toBe(true);

    const fits = redactDiagnostic({ stdout: 'short' }, { fieldBytes: 4096 });
    expect(fits.truncated).toBe(false);
  });

  it('enforces one budget across the whole document', () => {
    const safe = redactDiagnostic(
      { action: 'a'.repeat(200), deviceId: 'd'.repeat(200), stdout: 's'.repeat(200) },
      { fieldBytes: 4096, totalBytes: 120 },
    );
    const total =
      Object.values(safe.fields).reduce((n, v) => n + Buffer.byteLength(v, 'utf8'), 0) +
      Buffer.byteLength(safe.stdout, 'utf8') +
      Buffer.byteLength(safe.stderr, 'utf8');
    expect(total).toBeLessThanOrEqual(120);
    expect(safe.truncated).toBe(true);
  });

  it('never splits a multi-byte character while clamping', () => {
    const safe = redactDiagnostic({ stdout: '✓'.repeat(50) }, { fieldBytes: 10 });
    expect(Buffer.byteLength(safe.stdout, 'utf8')).toBeLessThanOrEqual(10);
    // A split UTF-8 sequence decodes to U+FFFD; the clamp must not produce one.
    expect(safe.stdout).not.toContain('\uFFFD');
  });

  it('answers for every non-object input instead of throwing', () => {
    for (const input of [null, undefined, 42, 'text', [1, 2, 3], true]) {
      const safe = redactDiagnostic(input);
      expect(safe).toEqual({ fields: {}, stdout: '', stderr: '', truncated: false });
    }
  });

  it('satisfies the plan assertion: a URL token and a bearer token never survive', () => {
    const safe = redactDiagnostic({
      url: 'https://u:p@example.test/x?token=secret',
      stdout: 'Bearer secret',
    });
    expect(JSON.stringify(safe)).not.toContain('secret');
  });
});

describe('the shared vocabulary the Go contract test reads', () => {
  it('is populated and duplicate-free, or the Go comparison is vacuous', () => {
    for (const [name, list] of [
      ['SECRET_FIELD_NAMES', SECRET_FIELD_NAMES],
      ['SECRET_QUERY_NAMES', SECRET_QUERY_NAMES],
      ['AUTH_SCHEMES', AUTH_SCHEMES],
      ['NON_SECRET_KEY_NAMES', NON_SECRET_KEY_NAMES],
      ['OPERATIONAL_KEEP_TOKENS', OPERATIONAL_KEEP_TOKENS],
      ['SAFE_DIAGNOSTIC_FIELDS', SAFE_DIAGNOSTIC_FIELDS],
    ] as const) {
      expect(list.length, name).toBeGreaterThan(0);
      expect(new Set<string>(list).size, `${name} has duplicates`).toBe(list.length);
    }
  });

  it('lists only bare identifiers the cross-language extractor can parse', () => {
    // agent/supervisor/redaction_contract_test.go refuses anything with an
    // escape, a quote or a template literal. Keep the two extractors in step.
    for (const list of [SECRET_FIELD_NAMES, SECRET_QUERY_NAMES, AUTH_SCHEMES]) {
      for (const name of list) {
        expect(name, name).toMatch(/^[a-z0-9_-]+$/);
      }
    }
  });

  it('classifies names the way both implementations do', () => {
    for (const name of SECRET_FIELD_NAMES) expect(isSecretFieldName(name), name).toBe(true);
    for (const name of SECRET_QUERY_NAMES) expect(isSecretFieldName(name), name).toBe(true);
    for (const name of NON_SECRET_KEY_NAMES) expect(isSecretFieldName(name), name).toBe(false);
    expect(isSecretFieldName('')).toBe(false);
    expect(isSecretFieldName('VERSION')).toBe(false);
  });
});
