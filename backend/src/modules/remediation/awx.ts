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
 *
 * AG-001: this module is the ONE AWX launch path. The remediation route, the
 * integration route, and the policy route all call `triggerAwxJob` with values
 * the SERVER resolved (template, target, variables). The adapter therefore has
 * no notion of a caller-supplied template: it whitelists what it is given to
 * digits and otherwise falls back to the operator-configured template, and it
 * returns an explicit receipt that never echoes the extra_vars payload.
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
  /**
   * AG-002: the SIGNED dry-run value, copied from the verified command
   * envelope (or the task row the store proved equal to it). This is the ONLY
   * input that decides whether a job is launched. A `dryRun` key inside
   * `extraVars` - which is caller-influenced data, not a signed field - is
   * overwritten below and can neither launch a job nor suppress one.
   */
  dryRun?: boolean;
}

/**
 * The explicit AWX launch receipt (AG-001). An operator needs to see WHICH
 * server-resolved template and target a job was launched against; the receipt
 * must never echo the extra_vars payload, which routinely carries package
 * names, credentials, and playbook hints.
 */
export interface AwxLaunchReceipt {
  version: 1;
  templateId: string;
  playbook: string;
  limit: string;
  jobId: string;
  url: string;
  status: number;
  ok: boolean;
  stub: boolean;
  /** sha256 of the extra_vars actually sent - an audit handle, not the values. */
  extraVarsHash: string;
  dispatchedAt: string;
  /** AG-002: the signed dry-run decision this launch (or non-launch) came from. */
  dryRun: boolean;
  simulated: boolean;
  resultKind: string;
}

export interface TriggerAwxJobResult {
  stub: boolean;
  jobId: string;
  /** The AWX job id as a number when AWX returned a numeric one (routes echo it). */
  jobIdNumber: number | null;
  url?: string;
  playbook?: string;
  limit?: string;
  templateId?: string;
  status?: number;
  ok?: boolean;
  warning?: string;
  /** AG-002: true when nothing was launched and the call was a simulation. */
  dryRun?: boolean;
  simulated?: boolean;
  resultKind?: string;
  exitCode?: number;
  receipt: AwxLaunchReceipt;
}

/**
 * Server-bound template selection. The template id rides into the URL path, so
 * it is whitelisted to digits (a `../../` in the path would reach unintended
 * AWX endpoints with the server's credentials). A non-numeric candidate is
 * SKIPPED in favour of the operator-configured template rather than silently
 * defaulting to template 1, which would launch somebody else's playbook.
 */
function resolveAwxTemplateId(raw: unknown): string {
  for (const candidate of [raw, process.env.AWX_TEMPLATE_ID, process.env.AWX_JOB_TEMPLATE_ID, "1"]) {
    const text = String(candidate ?? "").trim();
    if (/^\d{1,12}$/.test(text)) return text;
  }
  return "1";
}

/** Deterministic digest of the launch variables; the values stay out of the receipt. */
function awxExtraVarsHash(extraVars: Record<string, any>): string {
  try {
    return crypto.createHash("sha256").update(JSON.stringify(extraVars ?? {}), "utf8").digest("hex");
  } catch {
    return crypto.createHash("sha256").update("{}", "utf8").digest("hex");
  }
}

function awxReceipt(input: {
  templateId: string;
  playbook: string;
  limit: string;
  jobId: string;
  url: string;
  status: number;
  ok: boolean;
  stub: boolean;
  extraVarsHash: string;
  dryRun: boolean;
  simulated: boolean;
  resultKind: string;
}): AwxLaunchReceipt {
  return {
    version: 1,
    templateId: input.templateId,
    playbook: input.playbook,
    limit: input.limit,
    jobId: input.jobId,
    url: input.url,
    status: input.status,
    ok: input.ok,
    stub: input.stub,
    extraVarsHash: input.extraVarsHash,
    dispatchedAt: new Date().toISOString(),
    dryRun: input.dryRun,
    simulated: input.simulated,
    resultKind: input.resultKind,
  };
}

/**
 * AG-002: the local, offline result a signed dry run returns. There is no
 * network request, no job id (an empty string, never a fabricated
 * `awx-stub-*`), and no fallback agent command - a simulation that quietly
 * turned into a real agent push would be worse than no simulation at all.
 */
function awxDryRunResult(opts: { playbook: string; limit: string; templateId: string; extraVarsHash: string }): TriggerAwxJobResult {
  const { playbook, limit, templateId, extraVarsHash } = opts;
  logger.info({ playbook, limit, templateId, extraVarsHash }, "AWX dry run: no job launched");
  return {
    stub: true,
    dryRun: true,
    simulated: true,
    resultKind: "dry_run",
    exitCode: 0,
    jobId: "",
    jobIdNumber: null,
    playbook,
    limit,
    templateId,
    ok: true,
    warning: 'Signed dry run: no AWX job was launched, no job id exists, and no agent command was issued',
    receipt: awxReceipt({
      templateId, playbook, limit, jobId: "", url: "awx://dry-run", status: 0, ok: true, stub: true,
      extraVarsHash, dryRun: true, simulated: true, resultKind: "dry_run",
    }),
  };
}

function awxJobIdNumber(raw: unknown): number | null {
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

export async function triggerAwxJob(opts: TriggerAwxJobOpts): Promise<TriggerAwxJobResult> {
  const playbook = opts.playbook;
  const limit = opts.limit;
  // AG-002: `dryRun` is the SIGNED decision and nothing else may set it. The
  // copy is forced AFTER the caller-supplied vars are spread, so a `dryRun`
  // key smuggled in through task params / policy vars / a request body is
  // ordinary data: it can neither launch a job for a signed dry run nor put a
  // real job into check mode.
  const dryRun = opts.dryRun === true;
  const extraVars: Record<string, any> = { ...(opts.extraVars || {}) };
  extraVars.dryRun = dryRun;
  const templateId = resolveAwxTemplateId(opts.templateId);
  const extraVarsHash = awxExtraVarsHash(extraVars);
  // The dry-run branch is FIRST: before the air-gapped stub, before the AWX URL
  // is built, before any socket is opened, and before any job id exists.
  if (dryRun) return awxDryRunResult({ playbook, limit, templateId, extraVarsHash });
  // Air-gapped / dev stub: no AWX_URL -> no network. Explicit stub shape so callers
  // never mistake it for a real launch: stub:true + Warning + ok:true (dev) vs ok:false (error).
  if (!process.env.AWX_URL) {
    const jobId = `awx-stub-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    logger.info({ playbook, limit, templateId, extraVarsHash, jobId }, "AWX stub dispatched (no AWX_URL) - set AWX_URL for real orchestration");
    return {
      stub: true,
      jobId,
      jobIdNumber: null,
      playbook,
      limit,
      templateId,
      dryRun: false,
      simulated: false,
      resultKind: "execution",
      exitCode: 0,
      ok: true,
      warning: 'AWX_URL not configured - agent push path used (awx-stub)',
      receipt: awxReceipt({ templateId, playbook, limit, jobId, url: `awx://stub/${templateId}`, status: 0, ok: true, stub: true, extraVarsHash, dryRun: false, simulated: false, resultKind: "execution" }),
    } as any;
  }
  const awxUrl = process.env.AWX_URL.replace(/\/+$/, "");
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
    return {
      stub: false,
      jobId,
      jobIdNumber: awxJobIdNumber(j.job ?? j.id ?? j.job_id),
      url,
      status: res.status,
      ok: !!res.ok,
      playbook,
      limit,
      templateId,
      dryRun: false,
      simulated: false,
      resultKind: "execution",
      exitCode: 0,
      receipt: awxReceipt({ templateId, playbook, limit, jobId, url, status: res.status, ok: !!res.ok, stub: false, extraVarsHash, dryRun: false, simulated: false, resultKind: "execution" }),
    };
  } catch (e: any) {
    logger.warn({ playbook, limit, err: String(e).slice(0, 200) }, "AWX launch failed - returning error stub (ok:false, stub:true)");
    // fail-open to stub so dev not blocked, but explicit error shape (never silent success)
    const jobId = `awx-error-stub-${Date.now()}`;
    return {
      stub: true,
      jobId,
      jobIdNumber: null,
      playbook,
      limit,
      templateId,
      dryRun: false,
      simulated: false,
      resultKind: "execution",
      exitCode: 0,
      ok: false,
      warning: 'AWX unreachable - fell back to agent push (awx-error-stub)',
      receipt: awxReceipt({ templateId, playbook, limit, jobId, url: `awx://error/${templateId}`, status: 0, ok: false, stub: true, extraVarsHash, dryRun: false, simulated: false, resultKind: "execution" }),
    } as any;
  }
}

// Back-compat aliases for legacy import names
export const verifyPlaybookSig = verifyPlaybookSignature;
export const sign = signPlaybook;
