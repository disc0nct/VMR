/**
 * Provision the dedicated audit-checkpoint signing keyring — ONCE.
 *
 * The service never creates this file: a missing ring is a declined worker, not
 * a silent new key after checkpoints may already exist. Run this against the
 * same VMR_CA_DIR the backend uses (default: backend/data/pki), then restart.
 *
 *   npm --prefix backend run checkpoint-keyring
 *   VMR_CA_DIR=/path/to/pki npm --prefix backend run checkpoint-keyring
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  AUDIT_CHECKPOINT_KEYRING_FILE,
  auditCheckpointKeyFingerprint,
  auditCheckpointTrustDir,
  type AuditCheckpointKeyRecord,
  type AuditCheckpointKeyringV1,
} from '../src/lib/pki.js';

const dir = auditCheckpointTrustDir();
const file = path.join(dir, AUDIT_CHECKPOINT_KEYRING_FILE);

fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const pub = publicKey.export({ format: 'jwk' }) as any;
const priv = privateKey.export({ format: 'jwk' }) as any;
const publicKeyB64 = String(pub.x);
const keyId = `acp-${crypto.randomBytes(6).toString('hex')}`;
const record: AuditCheckpointKeyRecord = {
  version: 1,
  keyId,
  publicKeyB64,
  privateKeyB64: String(priv.d),
  keyFingerprint: auditCheckpointKeyFingerprint(publicKeyB64),
  status: 'active',
  retiredAt: null,
};
const keyring: AuditCheckpointKeyringV1 = { version: 1, activeKeyId: keyId, keys: [record] };
try {
  // 'wx' is the refusal: creation is atomic, and an existing ring (or a
  // concurrent provisioner) makes the open fail instead of overwriting keys.
  fs.writeFileSync(file, JSON.stringify(keyring, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
} catch (error: any) {
  if (error?.code === 'EEXIST') {
    console.error(`REFUSING: ${file} already exists. Checkpoint signing keys are never rotated by overwriting this file.`);
    process.exit(2);
  }
  throw error;
}
console.log(`Audit checkpoint keyring created: ${file}`);
console.log(`  keyId: ${keyId}`);
console.log(`  fingerprint: ${record.keyFingerprint}`);
console.log('Back up this file securely; it signs the audit prefix attestations.');
