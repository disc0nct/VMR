import { describe, it, expect, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { app } from '../../main.js';
import { revokeDeviceCert } from '../../lib/pki.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'operator@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

/**
 * `backend/data/pki/crl.json`, located from THIS FILE and never by a probe.
 *
 * This used to walk six levels up looking for a directory holding both
 * `package.json` and `prisma`, then fall back to `process.cwd()`. Two things are
 * wrong with that, and the second is the one that matters.
 *
 * The first is that a multi-candidate probe is a silent record of not knowing where
 * a file is. This repository has already deleted one for exactly that reason - the
 * four-candidate `resolveTrivyDir` copies in `worker/trivy-release.ts` and
 * `settings/routes.ts` - and fixed another this week in `vuln/lab.test.ts`, whose
 * probe found its file only because vitest happened to be invoked from `backend/`.
 *
 * The second is that this probe's correctness depends on a property of the tree that
 * nothing asserts: it finds `backend/` because that directory has BOTH
 * `package.json` and `prisma`, while the repository root has `package.json` but no
 * `prisma`. The moment a `prisma/` directory appears at the root - a plausible
 * change to someone - the loop stops one level too high, the path it returns does
 * not exist, and it silently falls through to the `process.cwd()` answer, which is
 * wrong from any other launch directory. Nothing reports any of it.
 *
 * The location is knowable and fixed: this file is `backend/src/modules/auth/`, the
 * CRL is `backend/data/pki/crl.json`, and that is three levels up. `import.meta.url`
 * is fixed per module, so the value cannot change with how the process was launched.
 *
 * `fileURLToPath` rather than the `new URL(import.meta.url).pathname` form this used
 * to carry: on Windows the pathname is `/C:/...` and needs a drive-letter strip and a
 * percent-decode, which is a hand-rolled reimplementation of a function that exists.
 */
const BACKEND_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
);

function crlPath(): string {
  // No `existsSync` branch and no fallback: if this file is missing the error must
  // name THIS path, not whatever a probe happened to try.
  return path.join(BACKEND_DIR, 'data', 'pki', 'crl.json');
}

function unrevoke(serial: string): void {
  try {
    const p = crlPath();
    const norm = (s: string) => s.replace(/^0+/, '').toLowerCase();
    const crl: string[] = JSON.parse(fs.readFileSync(p, 'utf8'));
    fs.writeFileSync(p, JSON.stringify(crl.filter((s) => norm(String(s)) !== norm(serial)), null, 2));
  } catch {}
}

describe('POST /api/v1/auth/verify-cert CRL semantics', () => {
  const revokedFp = 'b'.repeat(64);
  const cleanFp = 'a'.repeat(64);

  afterEach(() => {
    unrevoke(revokedFp);
  });

  it('rejects a revoked fingerprint via CRL', async () => {
    revokeDeviceCert(revokedFp);
    const r = await request(app).post('/api/v1/auth/verify-cert').set('Authorization', op()).send({ fingerprint: revokedFp });
    expect(r.status).toBe(401);
    expect(r.body.valid).toBe(false);
    expect(r.body.error).toBe('Certificate revoked');
  });

  it('does NOT treat deviceId as a CRL entry (CRL holds serials/fingerprints only)', async () => {
    // Revoke a value, then pass it as deviceId with a CLEAN fingerprint.
    // Pre-fix code called isRevoked(deviceId) and wrongly 401'd here.
    revokeDeviceCert(revokedFp);
    const r = await request(app).post('/api/v1/auth/verify-cert').set('Authorization', op()).send({ fingerprint: cleanFp, deviceId: revokedFp });
    // Either 200 valid (no DB) or 404 unknown device (DB on) proves the
    // deviceId CRL lookup is gone; 401 revoked proves the bug is still present.
    expect(r.body.error).not.toBe('Certificate revoked');
    expect([200, 404]).toContain(r.status);
  });
});
