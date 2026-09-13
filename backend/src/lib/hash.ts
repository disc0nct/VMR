import crypto from 'node:crypto';

/**
 * Canonical sha256-of-JSON helper (single copy — replaces the five local
 * duplicates in remediation/validation, remediation/precheck,
 * remediation/postcheck, scan/validation and report/evidence).
 * Semantics: 'sha256:' + full hex digest of JSON.stringify(v).
 */
export function sha256Json(v: any): string {
  return 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(v)).digest('hex');
}

/** Short command payload hash: sha256: + first 16 hex (Ed25519 payload id). */
export function hashPayloadShort(params: any): string {
  return 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
}

/** Raw hex sha256 of string/buffer (files, pins, reports). */
export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}
