import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import pino from "pino";

const logger = pino({ level: process.env.LOG_LEVEL || "info" });

/**
 * AWX bridge + Ed25519 playbook signing.
 * - Keeps Windows sqlite fallback (no DB required).
 * - Reuses same Ed25519 key as pki.ts (data/pki/commands.ed25519.json) so that
 *   `python ansible/scripts/sign_playbooks.py` and `awx.ts signPlaybook` are compatible.
 * - Air-gapped: if AWX_URL not set, stub dispatch (no network, no Docker required for dev).
 */

const CANDIDATE_KEY_PATHS = [
  path.join(process.cwd(), "backend", "data", "pki", "commands.ed25519.json"),
  path.join(process.cwd(), "data", "pki", "commands.ed25519.json"),
  // when cwd is backend/
  path.join(process.cwd(), "data", "pki", "commands.ed25519.json"),
  path.resolve("backend/data/pki/commands.ed25519.json"),
  path.resolve("data/pki/commands.ed25519.json"),
];

let cachedKey: { publicKeyB64: string; privateKeyB64: string } | null = null;
// ephemeral fallback for tests without file (still ed25519 valid roundtrip)
let ephemeralKey: { publicKeyB64: string; privateKeyB64: string } | null = null;

function loadSigningKey(): { publicKeyB64: string; privateKeyB64: string } {
  if (cachedKey) return cachedKey;
  for (const p of CANDIDATE_KEY_PATHS) {
    try {
      if (fs.existsSync(p)) {
        const j = JSON.parse(fs.readFileSync(p, "utf-8"));
        if (j.publicKeyB64 && j.privateKeyB64) {
          cachedKey = { publicKeyB64: j.publicKeyB64, privateKeyB64: j.privateKeyB64 };
          return cachedKey;
        }
        // also support JWK style {kty, crv, x, d}
        if (j.x && j.d) {
          cachedKey = { publicKeyB64: j.x, privateKeyB64: j.d };
          return cachedKey;
        }
      }
    } catch {}
  }
  // try pki.ts helper if available (it will generate key if missing)
  try {
    // dynamic import to avoid cycle; use fs path as above already covers main case
    // generate ephemeral as last resort for lab/air-gapped without file
    if (!ephemeralKey) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
      const pub = publicKey.export({ format: "jwk" }) as any;
      const priv = privateKey.export({ format: "jwk" }) as any;
      ephemeralKey = { publicKeyB64: pub.x, privateKeyB64: priv.d };
    }
    return ephemeralKey;
  } catch {
    throw new Error("No Ed25519 signing key found at backend/data/pki/commands.ed25519.json and cannot generate ephemeral");
  }
}

function keyToPrivateObject(j: { publicKeyB64: string; privateKeyB64: string }): crypto.KeyObject {
  const jwk = { kty: "OKP", crv: "Ed25519", x: j.publicKeyB64, d: j.privateKeyB64 } as any;
  return crypto.createPrivateKey({ key: jwk, format: "jwk" });
}

function keyToPublicObject(j: { publicKeyB64: string; privateKeyB64: string }): crypto.KeyObject {
  const jwk = { kty: "OKP", crv: "Ed25519", x: j.publicKeyB64 } as any;
  return crypto.createPublicKey({ key: jwk, format: "jwk" });
}

/**
 * Sign arbitrary playbook content (UTF-8 bytes) with Ed25519.
 * Returns sig as `ed25519:<base64url>` (compatible with pki.ts signCommand) plus raw base64 for file `.sig`.
 */
export async function signPlaybook(content: string): Promise<{ sig: string; rawB64: string; publicKeyB64: string }> {
  const key = loadSigningKey();
  const priv = keyToPrivateObject(key);
  const sigBytes = crypto.sign(null, Buffer.from(content, "utf8"), priv);
  const rawB64 = sigBytes.toString("base64");
  const b64url = sigBytes.toString("base64url");
  const sig = `ed25519:${b64url}`;
  return { sig, rawB64, publicKeyB64: key.publicKeyB64 };
}

/**
 * Verify playbook content against sig.
 * Accepts both `ed25519:<base64url>` and plain base64 (as written by sign_playbooks.py).
 */
export async function verifyPlaybookSignature(content: string, sig: string): Promise<boolean> {
  try {
    if (!sig || !content) return false;
    const key = loadSigningKey();
    const pub = keyToPublicObject(key);
    let b: Buffer;
    if (sig.startsWith("ed25519:")) {
      b = Buffer.from(sig.slice(8), "base64url");
    } else {
      // try base64 then base64url fallback
      try {
        b = Buffer.from(sig.trim(), "base64");
        // if base64 decode yields 0 or suspicious, try base64url
        if (b.length === 0) b = Buffer.from(sig.trim(), "base64url");
      } catch {
        b = Buffer.from(sig.trim(), "base64url");
      }
    }
    return crypto.verify(null, Buffer.from(content, "utf8"), pub, b);
  } catch {
    return false;
  }
}

/**
 * Synchronous helper for scripts (not async needed but kept compatible).
 */
export function signPlaybookSync(content: string): { sig: string; rawB64: string } {
  const key = loadSigningKey();
  const priv = keyToPrivateObject(key);
  const sigBytes = crypto.sign(null, Buffer.from(content, "utf8"), priv);
  return { sig: `ed25519:${sigBytes.toString("base64url")}`, rawB64: sigBytes.toString("base64") };
}

export function verifyPlaybookSignatureSync(content: string, sig: string): boolean {
  try {
    const key = loadSigningKey();
    const pub = keyToPublicObject(key);
    const b = sig.startsWith("ed25519:") ? Buffer.from(sig.slice(8), "base64url") : Buffer.from(sig.trim(), "base64");
    return crypto.verify(null, Buffer.from(content, "utf8"), pub, b);
  } catch {
    return false;
  }
}

// --- AWX dispatch ---

export interface TriggerAwxJobOpts {
  playbook: string;
  limit: string;
  extraVars: Record<string, any>;
  templateId?: string | number;
}

export interface TriggerAwxJobResult {
  stub: boolean;
  jobId: string;
  url?: string;
  playbook?: string;
  limit?: string;
  status?: number;
  ok?: boolean;
}

export async function triggerAwxJob(opts: TriggerAwxJobOpts): Promise<TriggerAwxJobResult> {
  const playbook = opts.playbook;
  const limit = opts.limit;
  const extraVars = opts.extraVars || {};
  // Air-gapped / dev stub: no AWX_URL -> no network. Explicit stub shape so callers
  // never mistake it for a real launch: stub:true + Warning + ok:true (dev) vs ok:false (error).
  if (!process.env.AWX_URL) {
    const jobId = `awx-stub-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    logger.info({ playbook, limit, extraVars, jobId }, "AWX stub dispatched (no AWX_URL) — set AWX_URL for real orchestration");
    return { stub: true, jobId, playbook, limit, ok: true, warning: 'AWX_URL not configured — agent push path used (awx-stub)' } as any;
  }
  const awxUrl = process.env.AWX_URL.replace(/\/+$/, "");
  // P3: templateId rides into the URL path — whitelist digits so ../../
  // cannot reach unintended AWX endpoints with the server's credentials.
  const rawTemplateId = String(opts.templateId ?? process.env.AWX_TEMPLATE_ID ?? process.env.AWX_JOB_TEMPLATE_ID ?? "1");
  const templateId = /^\d+$/.test(rawTemplateId) ? rawTemplateId : "1";
  const token = process.env.AWX_TOKEN || process.env.AWX_API_TOKEN || "";
  const endpoint = `${awxUrl}/api/v2/job_templates/${templateId}/launch/`;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  // AWX expects extra_vars as object or JSON string; we send object and also string variant
  const body: any = {
    limit,
    extra_vars: extraVars,
  };
  // also include playbook hint for callback workflows
  if (playbook) body.extra_vars = { ...extraVars, vmr_playbook: playbook };

  logger.info({ playbook, limit, templateId, endpoint }, "AWX launch");

  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    clearTimeout(t);
    const text = await res.text().catch(() => "");
    let j: any = {};
    try {
      j = JSON.parse(text);
    } catch {
      j = { raw: text.slice(0, 500) };
    }
    const jobId = String(j.job ?? j.id ?? j.job_id ?? `awx-${Date.now()}`);
    const url = `${awxUrl}/#/jobs/playbook/${jobId}`;
    logger.info({ playbook, limit, jobId, status: res.status, ok: res.ok }, "AWX job launched");
    return { stub: false, jobId, url, status: res.status, ok: !!res.ok, playbook, limit };
  } catch (e: any) {
    logger.warn({ playbook, limit, err: String(e).slice(0, 200) }, "AWX launch failed — returning error stub (ok:false, stub:true)");
    // fail-open to stub so dev not blocked, but explicit error shape (never silent success)
    return { stub: true, jobId: `awx-error-stub-${Date.now()}`, playbook, limit, ok: false, warning: 'AWX unreachable — fell back to agent push (awx-error-stub)' } as any;
  }
}

// Back-compat aliases for legacy import names
export const verifyPlaybookSig = verifyPlaybookSignature;
export const sign = signPlaybook;
