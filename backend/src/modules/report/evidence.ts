import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

const EVIDENCE_ROOT = process.env.EVIDENCE_ROOT || path.join(process.cwd(), 'data', 'evidence');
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
}

function sha256Json(obj: any): string {
  return 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(obj)).digest('hex').slice(0, 32);
}

function localPath(deviceId: string, findingId: string, which: 'pre' | 'post' | 'diff'): string {
  return path.join(EVIDENCE_ROOT, deviceId, findingId, `${which}.json`);
}

export async function storeEvidence(rec: EvidenceRecord): Promise<{ prePath: string; postPath: string; attestation: string }> {
  const prePath = localPath(rec.deviceId, rec.findingId, 'pre');
  const postPath = localPath(rec.deviceId, rec.findingId, 'post');
  const diffPath = localPath(rec.deviceId, rec.findingId, 'diff');

  await fs.promises.mkdir(path.dirname(prePath), { recursive: true });
  await fs.promises.writeFile(prePath, JSON.stringify(rec.preJson, null, 2), 'utf8');
  await fs.promises.writeFile(postPath, JSON.stringify(rec.postJson, null, 2), 'utf8');

  const diff = {
    deviceId: rec.deviceId,
    findingId: rec.findingId,
    taskId: rec.taskId,
    preHash: rec.preHash || sha256Json(rec.preJson),
    postHash: rec.postHash || sha256Json(rec.postJson),
    changed: JSON.stringify(rec.preJson) !== JSON.stringify(rec.postJson),
    verified: rec.preHash !== rec.postHash,
    attestationSig: rec.attestationSig || 'stub_sig_' + sha256Json(rec.postJson).slice(7, 11),
    createdAt: rec.createdAt,
  };
  await fs.promises.writeFile(diffPath, JSON.stringify(diff, null, 2), 'utf8');

  // Try MinIO if configured
  if (S3_ENDPOINT) {
    try {
      // Lazy import to avoid hard dep — ts-ignore because @aws-sdk/client-s3 is optional for on-prem local-only mode
      // @ts-ignore
      const { S3Client, PutObjectCommand }: any = await import('@aws-sdk/client-s3').catch(() => ({ S3Client: null }));
      if (S3Client) {
        const client = new S3Client({ endpoint: S3_ENDPOINT, region: 'us-east-1', credentials: { accessKeyId: process.env.S3_ACCESS_KEY || 'vmr', secretAccessKey: process.env.S3_SECRET_KEY || 'vmrminio123' }, forcePathStyle: true });
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/pre.json`, Body: JSON.stringify(rec.preJson), ContentType: 'application/json' }));
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/post.json`, Body: JSON.stringify(rec.postJson), ContentType: 'application/json' }));
        logger.info(`evidence uploaded to s3 ${rec.deviceId}/${rec.findingId}`);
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
  // Simple zip stub: concatenate JSONs as tar-like buffer
  // In prod, use archiver to create real zip from MinIO/local
  const files: string[] = [];
  async function walk(dir: string) {
    const entries = await fs.promises.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries as any) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) await walk(p);
      else files.push(p);
    }
  }
  await walk(EVIDENCE_ROOT);
  const filtered = deviceId ? files.filter((f) => f.includes(deviceId)) : files;
  const payload = filtered.slice(0, 100).join('\n');
  return Buffer.from(payload || 'empty bundle');
}

export { sha256Json };
