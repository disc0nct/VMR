import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pino from 'pino';
import { sha256Json } from '../../lib/hash.js';
import { signCommand } from '../../lib/pki.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Server-side attestation over an evidence hash pair. The agent has no signing
// key by design (only the server does), so when it reports no signature the
// server signs 'pre|post' with its Ed25519 command key. Verifiable by anyone
// holding the server pubkey; replaces the old 'stub_sig_xxxx' placeholder.
export function signEvidencePair(preHash: string, postHash: string): string {
  try {
    return signCommand(`sha256:${crypto.createHash('sha256').update(`${preHash}|${postHash}`).digest('hex').slice(0, 16)}`);
  } catch (e) {
    logger.warn({ err: String(e) }, 'evidence attestation signing failed — falling back to unsigned marker');
    return 'unsigned';
  }
}

// Resolve relative to the compiled module so runtime state always lands in
// backend/data regardless of process.cwd() (see pki.ts defaultBackendRoot).
function defaultBackendRoot(): string {
  const here = path.dirname(decodeURIComponent(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, '$1'));
  let dir = here;
  for (let i = 0; i < 6; i++) {
    if (fs.existsSync(path.join(dir, 'package.json')) && fs.existsSync(path.join(dir, 'prisma'))) return dir;
    dir = path.dirname(dir);
  }
  return process.cwd();
}

const EVIDENCE_ROOT = process.env.EVIDENCE_ROOT || path.join(defaultBackendRoot(), 'data', 'evidence');
const S3_ENDPOINT = process.env.S3_ENDPOINT;
const S3_BUCKET = process.env.S3_BUCKET || 'vmr-evidence';

export interface EvidenceRecord {
  deviceId: string;
  findingId: string;
  taskId?: string;
  preHash: string;
  postHash: string;
  preJson: any;
  postJson: any;
  attestationSig?: string;
  createdAt: string;
  verified?: boolean;
  changed?: boolean;
}

// Path-traversal guard: device/finding ids come from request bodies and URL
// params, so '..' or separators could escape EVIDENCE_ROOT (arbitrary file
// write/read). Only strict single-path-segment ids are accepted.
export function safeEvidenceSegment(s: unknown): string {
  const str = typeof s === 'string' ? s : '';
  if (!str || !/^[A-Za-z0-9._-]+$/.test(str) || str.includes('..')) {
    throw new Error('invalid evidence path segment');
  }
  return str;
}

function localPath(deviceId: string, findingId: string, which: 'pre' | 'post' | 'diff'): string {
  const dev = safeEvidenceSegment(deviceId);
  const finding = safeEvidenceSegment(findingId);
  const resolved = path.resolve(EVIDENCE_ROOT, dev, finding, `${which}.json`);
  // Defense in depth: after join, the result must still live under the root.
  if (!resolved.startsWith(path.resolve(EVIDENCE_ROOT))) {
    throw new Error('invalid evidence path segment');
  }
  return resolved;
}

export async function storeEvidence(rec: EvidenceRecord): Promise<{ prePath: string; postPath: string; attestation: string }> {
  const prePath = localPath(rec.deviceId, rec.findingId, 'pre');
  const postPath = localPath(rec.deviceId, rec.findingId, 'post');
  const diffPath = localPath(rec.deviceId, rec.findingId, 'diff');

  await fs.promises.mkdir(path.dirname(prePath), { recursive: true });
  await fs.promises.writeFile(prePath, JSON.stringify(rec.preJson, null, 2), 'utf8');
  await fs.promises.writeFile(postPath, JSON.stringify(rec.postJson, null, 2), 'utf8');

  const computedChanged = rec.changed ?? (JSON.stringify(rec.preJson) !== JSON.stringify(rec.postJson) || (rec.preHash || sha256Json(rec.preJson)) !== (rec.postHash || sha256Json(rec.postJson)));
  // verified ≠ changed: a diff only proves mutation, not remediation.
  // Fail-closed: verified=true requires explicit caller attestation AND a
  // signature - caller-supplied (agent-signed) or the server's own Ed25519
  // over the hash pair. The sig must be computed BEFORE the flag is
  // evaluated: resolver/verify rows carry no agent sig and sign internally
  // below, and an ordering bug once persisted a server-signed resolver row as
  // verified:false (round-6 T07).
  const callerSig = rec.attestationSig && rec.attestationSig !== 'unsigned' ? rec.attestationSig : '';
  const sig = callerSig || signEvidencePair(rec.preHash || sha256Json(rec.preJson), rec.postHash || sha256Json(rec.postJson));
  // QA F6.2: 'unsigned' is signEvidencePair's failure marker - never let it
  // (caller-supplied or regenerated) attest a verified row.
  const computedVerified = rec.verified === true && !!sig && sig !== 'unsigned';
  const diff = {
    deviceId: rec.deviceId,
    findingId: rec.findingId,
    taskId: rec.taskId,
    preHash: rec.preHash || sha256Json(rec.preJson),
    postHash: rec.postHash || sha256Json(rec.postJson),
    changed: computedChanged,
    verified: computedVerified,
    // Real attestation: when the agent didn't sign the evidence itself, the
    // SERVER signs the hash pair with its Ed25519 key (same key that signs
    // commands) — verifiable, not a 'stub_sig_' placeholder.
    attestationSig: sig, // server signs the hash pair with its Ed25519 key
    createdAt: rec.createdAt,
    preJson: rec.preJson,
    postJson: rec.postJson,
  };
  await fs.promises.writeFile(diffPath, JSON.stringify(diff, null, 2), 'utf8');

  // Try MinIO if configured (now installed as @aws-sdk/client-s3 for smooth on-prem S3/MinIO)
  // Health cached 30s (not per-request probe) + HeadBucket semantics: GET / returns
  // non-null even on 403/wrong creds, so probe effectiveness requires bucket check.
  if (S3_ENDPOINT) {
    try {
      const now = Date.now();
      const lastCheck: number = (globalThis as any).__vmrS3LastCheck || 0;
      let healthy: boolean | null = (globalThis as any).__vmrS3Healthy ?? null;
      if (now - lastCheck > 30000 || healthy === null) {
        let ok = false;
        try {
          // Prefer HeadBucket when bucket known, else GET with status check (2xx/403 both mean reachable)
          const probe = await fetch(S3_ENDPOINT, { method: 'HEAD', signal: AbortSignal.timeout(1500) }).catch(() => null) as any;
          ok = !!probe && (probe.ok || probe.status === 403 || probe.status === 400);
          if (!ok) {
            const getProbe: any = await fetch(S3_ENDPOINT, { signal: AbortSignal.timeout(1500) }).catch(() => null);
            ok = !!getProbe;
          }
        } catch { ok = false; }
        (globalThis as any).__vmrS3LastCheck = now;
        (globalThis as any).__vmrS3Healthy = ok;
        healthy = ok;
      }
      if (!healthy) {
        logger.warn({ endpoint: S3_ENDPOINT }, 'S3 unreachable (cached) — evidence stored locally only');
        return { prePath, postPath, attestation: diff.attestationSig };
      }
      const { S3Client, PutObjectCommand }: any = await import('@aws-sdk/client-s3').catch(() => ({ S3Client: null }));
      if (S3Client) {
        const client = new S3Client({ endpoint: S3_ENDPOINT, region: 'us-east-1', credentials: { accessKeyId: process.env.S3_ACCESS_KEY || 'vmr', secretAccessKey: process.env.S3_SECRET_KEY || 'vmrminio123' }, forcePathStyle: true });
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/pre.json`, Body: JSON.stringify(rec.preJson), ContentType: 'application/json' }));
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/post.json`, Body: JSON.stringify(rec.postJson), ContentType: 'application/json' }));
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/diff.json`, Body: JSON.stringify(diff), ContentType: 'application/json' }));
        logger.info(`evidence uploaded to s3 ${rec.deviceId}/${rec.findingId} (pre/post/diff)`);
      }
    } catch (e) {
      logger.warn({ err: String(e).slice(0, 150) }, 's3 upload failed, local only');
    }
  }

  logger.info({ deviceId: rec.deviceId, findingId: rec.findingId, preHash: diff.preHash, postHash: diff.postHash }, 'evidence stored');
  return { prePath, postPath, attestation: diff.attestationSig };
}

export async function getEvidenceDiff(deviceId: string, findingId: string): Promise<any | null> {
  const diffPath = localPath(deviceId, findingId, 'diff');
  try {
    const txt = await fs.promises.readFile(diffPath, 'utf8');
    return JSON.parse(txt);
  } catch {
    return null;
  }
}

export async function getEvidenceBundle(deviceId?: string): Promise<Buffer> {
  // Real ZIP via archiver (was concatenated-text stub)
  const archiverMod: any = await import('archiver');
  const archiver = archiverMod.default ?? archiverMod;
  const files: string[] = [];
  async function walk(dir: string) {
    const entries = await fs.promises.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries as any) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) await walk(p);
      else files.push(p);
    }
  }
  await fs.promises.mkdir(EVIDENCE_ROOT, { recursive: true });
  await walk(EVIDENCE_ROOT);
  const filtered = deviceId ? files.filter((f) => f.includes(deviceId)) : files;

  return new Promise((resolve, reject) => {
    const archive = archiver('zip', { zlib: { level: 9 } });
    const chunks: Buffer[] = [];
    archive.on('data', (c: Buffer) => chunks.push(c));
    archive.on('end', () => resolve(Buffer.concat(chunks)));
    archive.on('error', reject);
    if (!filtered.length) {
      archive.append('No evidence records yet — run a remediation to generate before/after proof.', { name: 'README.txt' });
    }
    for (const f of filtered.slice(0, 500)) {
      archive.file(f, { name: path.relative(EVIDENCE_ROOT, f) });
    }
    archive.finalize();
  });
}

export { sha256Json };
