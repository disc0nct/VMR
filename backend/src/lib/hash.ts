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
