import { describe, it, expect, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import path from 'node:path';
import { app } from '../../main.js';
import { revokeDeviceCert } from '../../lib/pki.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'operator@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

function crlPath(): string {
  const here = path.dirname(decodeURIComponent(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, '$1'));
  let dir = here;
  for (let i = 0; i < 6; i++) {
    if (fs.existsSync(path.join(dir, 'package.json')) && fs.existsSync(path.join(dir, 'prisma'))) return path.join(dir, 'data', 'pki', 'crl.json');
    dir = path.dirname(dir);
  }
  return path.join(process.cwd(), 'data', 'pki', 'crl.json');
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
