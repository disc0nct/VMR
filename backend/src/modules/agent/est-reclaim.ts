/**
 * R2-04 possession gate for EST rotations (QA-03): both EST credential paths
 * historically proved only knowledge of bearer values (enroll token, pin
 * fingerprint string, presented cert PEM copy) — a cloned config plus a
 * leaked token could rotate the pin without holding any device private key.
 * When the device has a registered result key, rotation now additionally
 * requires the same declared-reclaim proof as /enroll (old-key signature
 * over challenge|deviceId|csrKeyFingerprint; challenge = token jti on the
 * token path, pinned-cert fingerprint on the cert path). A revoked key
 * blocks outright (never silently downgrades to token-only); keyless rows
 * keep the prior path. Throws 401 ENROLLMENT_RECLAIM_PROOF_REQUIRED —
 * agents fall back per the /enroll contract.
 *
 * Extracted from est.ts (module-size ratchet: baselined modules shrink or
 * split, never grow). The gate logic mirrors assertDeclaredReclaimProof in
 * modules/auth/routes.ts over the shared verifyDeclaredReclaimProof
 * (lib/result-proof.ts); the two call sites cannot share one function
 * because /enroll gates inside an interactive transaction while EST reads
 * through the module client.
 */
import { prisma } from '../../lib/prisma.js';
import { csrPublicKeyFingerprint } from '../../lib/pki.js';
import { verifyDeclaredReclaimProof } from '../../lib/result-proof.js';

export async function assertEstReclaimProof(
  deviceId: string,
  declaredProof: unknown,
  challenge: string | null,
  csrPem: string,
): Promise<void> {
  const storedKey: any = await prisma.deviceResultKey.findFirst({ where: { deviceId } });
  if (!storedKey) return;
  const fail = (): never => {
    throw Object.assign(new Error('declared re-enroll requires proof of possession of the enrolled result key'), {
      status: 401, code: 'ENROLLMENT_RECLAIM_PROOF_REQUIRED',
    });
  };
  if (storedKey.revokedAt) fail();
  if (!challenge) fail();
  const ch = challenge as string; // guarded non-null immediately above
  let csrFp = '';
  try { csrFp = csrPublicKeyFingerprint(csrPem); } catch { fail(); }
  if (!verifyDeclaredReclaimProof({ challenge: ch, deviceId, csrKeyFingerprint: csrFp, publicKeyB64: String(storedKey.publicKeyB64), declaredProof })) fail();
}
