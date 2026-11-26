import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import pino from "pino";
import {
  approvedPlaybookHint,
  sanitizeLaunchVars,
  type AwxLaunchState,
} from "./awx-receipt.js";
import { readIntegrationConfig } from "../../lib/integration-credentials.js";

const logger = pino({ level: process.env.LOG_LEVEL || "info" });

/**
 * AWX bridge + Ed25519 playbook signing.
 * - Keeps Windows sqlite fallback (no DB required).
 * - Reuses same Ed25519 key as pki.ts (data/pki/commands.ed25519.json) so that
 *   `python ansible/scripts/sign_playbooks.py` and `awx.ts signPlaybook` are compatible.
 * - Air-gapped: if AWX_URL not set, this module reports `state: "not-configured"`
 *   and NEVER invents a job. It is a refusal, not a launch (P1 Task 12 / BE-020).
 *
 * AG-001: this module is the ONE AWX launch path. The remediation route, the
 * integration route, and the policy route all call `triggerAwxJob` with values
 * the SERVER resolved (template, target, variables). The adapter therefore has
 * no notion of a caller-supplied template: it whitelists what it is given to
 * digits and otherwise falls back to the operator-configured template, and it
 * returns an explicit receipt that never echoes the extra_vars payload.
 *
 * P1 Task 12 (BE-019): the adapter is also where `extra_vars` is finally
 * projected onto the approved schema (`awx-receipt.ts`). It is the choke point
 * every caller passes through, so a key the schema does not approve is dropped
 * here regardless of which route merged it in.
 *
 * P1 Task 12 (BE-020): the adapter REPORTS the launch state on every path and
 * never manufactures a job id. `awx-receipt.ts#classifyAwxLaunch` re-derives
 * acceptance independently; this module's job is to be honest, not to be
 * believed.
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
  /**
   * P1 Task 12 / BE-020: HOW this attempt ended, recorded in the audit trail
   * itself. `job` is the only value that means AWX created a job; every other
   * value is a refusal or a simulation, and each has its own operator action.
   */
  state: AwxLaunchState;
  /**
   * P1 Task 12 / BE-019: the extra_vars KEY NAMES the approved schema rejected.
   * Names only — a value can carry a package name or a credential, and this
   * record is read by humans and exported to the console.
   */
  droppedVarKeys: string[];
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
  /** P1 Task 12: the launch state. `job` only when a real job id exists. */
  state: AwxLaunchState;
  /** P1 Task 12: extra_vars key names the approved schema dropped. */
  droppedKeys: string[];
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
  state: AwxLaunchState;
  droppedVarKeys: string[];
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
    state: input.state,
    droppedVarKeys: input.droppedVarKeys,
  };
}

/**
 * AG-002: the local, offline result a signed dry run returns. There is no
 * network request, no job id (an empty string, never a fabricated
 * `awx-stub-*`), and no fallback agent command - a simulation that quietly
 * turned into a real agent push would be worse than no simulation at all.
 */
function awxDryRunResult(opts: { playbook: string; limit: string; templateId: string; extraVarsHash: string; droppedKeys: string[] }): TriggerAwxJobResult {
  const { playbook, limit, templateId, extraVarsHash, droppedKeys } = opts;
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
    state: "simulated",
    droppedKeys,
    warning: 'Signed dry run: no AWX job was launched, no job id exists, and no agent command was issued',
    receipt: awxReceipt({
      templateId, playbook, limit, jobId: "", url: "awx://dry-run", status: 0, ok: true, stub: true,
      extraVarsHash, dryRun: true, simulated: true, resultKind: "dry_run", state: "simulated", droppedVarKeys: droppedKeys,
    }),
  };
}

function awxJobIdNumber(raw: unknown): number | null {
  // P1 Task 12: only a POSITIVE, safe-integer id counts as a job. `>= 0` let a
  // literal 0 through, and `Number(undefined)` is NaN so a missing id was
  // already excluded - but a caller must never have to re-derive that.
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

export async function triggerAwxJob(opts: TriggerAwxJobOpts): Promise<TriggerAwxJobResult> {
  // P1 Task 12 (BE-019): the playbook travels as a HINT in `vmr_playbook` and is
  // only forwarded when it is on the approved list. An unlisted value (a task
  // param naming an arbitrary .yml) is DROPPED here rather than handed to a
  // privileged template. The caller is expected to fall back to its own
  // action-derived default; this adapter never invents one and never forwards
  // an unapproved name.
  const requestedPlaybook = String(opts.playbook || '').trim();
  const playbook = approvedPlaybookHint(requestedPlaybook);
  const limit = String(opts.limit || '');
  // AG-002: `dryRun` is the SIGNED decision and nothing else may set it. The
  // copy is forced AFTER the caller-supplied vars are projected, so a `dryRun`
  // key smuggled in through task params / policy vars / a request body is
  // ordinary data: it can neither launch a job for a signed dry run nor put a
  // real job into check mode.
  const dryRun = opts.dryRun === true;
  // P1 Task 12 (BE-019): project onto the approved schema. This is the choke
  // point every caller passes through, so an unapproved key cannot be smuggled
  // in by a route that merged a whole paramsJson or a policy extraVars bag.
  const projected = sanitizeLaunchVars(opts.extraVars);
  // ...then FORCE the server-owned values, so a policy/task that names them
  // cannot move the target or forge the dry-run decision.
  const extraVars: Record<string, any> = { ...projected.vars };
  extraVars.dryRun = dryRun;
  extraVars.vmr_dry_run = dryRun;
  // The playbooks read `vmr_limit`; AWX's own `limit` field is the launch-level
  // restriction. Both name the SAME server-resolved host.
  extraVars.vmr_limit = limit;
  if (playbook) extraVars.vmr_playbook = playbook;
  const templateId = resolveAwxTemplateId(opts.templateId);
  const extraVarsHash = awxExtraVarsHash(extraVars);
  if (projected.droppedKeys.length) {
    logger.info({ playbook, limit, templateId, droppedKeys: projected.droppedKeys }, "AWX launch: extra_vars keys dropped by the approved schema (names only)");
  }
  // The dry-run branch is FIRST: before the not-configured refusal, before the
  // AWX URL is built, before any socket is opened, and before any job id exists.
  if (dryRun) return awxDryRunResult({ playbook, limit, templateId, extraVarsHash, droppedKeys: projected.droppedKeys });
  // P1 Task 12 / BE-020: no AWX_URL means the call is NEVER MADE. The old form
  // minted an `awx-stub-<timestamp>` job id, reported ok:true, and told the
  // caller "agent push path used" - while no agent command was ever issued and
  // no job existed. A task marked dispatched on that string waits forever for a
  // result that cannot arrive. It is now an explicit, non-retryable refusal with
  // no job id at all.
  const cfg = await readIntegrationConfig('awx');
  const awxUrlRaw = (cfg.url || '').trim();
  if (!awxUrlRaw) {
    logger.info({ playbook, limit, templateId, extraVarsHash }, "AWX not configured (no AWX_URL) - refusing the launch instead of minting a stub job id");
    return {
      stub: true,
      jobId: "",
      jobIdNumber: null,
      url: `awx://not-configured/${templateId}`,
      playbook,
      limit,
      templateId,
      status: 0,
      dryRun: false,
      simulated: false,
      resultKind: "execution",
      exitCode: 0,
      ok: false,
      state: "not-configured",
      droppedKeys: projected.droppedKeys,
      warning: 'AWX_URL not configured - NO job was launched and no agent command was issued',
      receipt: awxReceipt({ templateId, playbook, limit, jobId: "", url: `awx://not-configured/${templateId}`, status: 0, ok: false, stub: true, extraVarsHash, dryRun: false, simulated: false, resultKind: "execution", state: "not-configured", droppedVarKeys: projected.droppedKeys }),
    };
  }
  const awxUrl = awxUrlRaw.replace(/\/+$/, "");
  const token = cfg.token || "";
  const endpoint = `${awxUrl}/api/v2/job_templates/${templateId}/launch/`;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  // AWX expects extra_vars as an object; `limit` is the launch-level target
  // restriction and `vmr_limit` carries the same server-resolved host to the
  // playbooks that read it.
  const body: any = {
    limit,
    extra_vars: extraVars,
  };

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
    // P1 Task 12 / BE-020: the job id exists ONLY if AWX reported one. The old
    // `?? \`awx-${Date.now()}\`` fabricated a plausible-looking id for a 500,
    // which the route then persisted as `awxJobId` and answered
    // `dispatched:true` with - a task permanently waiting on a job that does
    // not exist.
    const rawJobId = j.job ?? j.id ?? j.job_id;
    const jobIdNumber = awxJobIdNumber(rawJobId);
    // An ERROR-SHAPED 2xx (a body carrying ok:false under HTTP 200, which is what a proxy in front of AWX returns) is a refusal even though the status says success. The old code only ever read the HTTP status, so this shape was reported as a completed launch.
    const bodyOk = typeof j.ok === 'boolean' ? j.ok : null;
    // `ok` is the UPSTREAM's verdict ("AWX reported the launch succeeded") and
    // `state`+`jobIdNumber` is OURS ("a job exists"). Keeping them separate is
    // what lets the classifier tell "AWX said yes but there is no job" from
    // "AWX's answer was an error in a success envelope" - two different faults
    // with two different operator actions, which the old single `ok` flag could
    // not express.
    const upstreamOk = res.ok && res.status >= 200 && res.status < 300 && bodyOk !== false;
    const accepted = upstreamOk && jobIdNumber !== null;
    const jobId = accepted ? String(jobIdNumber) : '';
    const url = accepted ? `${awxUrl}/#/jobs/playbook/${jobId}` : `${awxUrl}/#/jobs/playbook`;
    logger.info(
      { playbook, limit, templateId, status: res.status, ok: res.ok, jobIdNumber, accepted },
      accepted ? "AWX job launched" : "AWX answered but created no job - refused",
    );
    return {
      stub: false,
      jobId,
      jobIdNumber,
      url,
      status: res.status,
      ok: upstreamOk,
      playbook,
      limit,
      templateId,
      dryRun: false,
      simulated: false,
      resultKind: "execution",
      exitCode: 0,
      state: accepted ? "job" : "rejected",
      droppedKeys: projected.droppedKeys,
      receipt: awxReceipt({ templateId, playbook, limit, jobId, url, status: res.status, ok: upstreamOk, stub: false, extraVarsHash, dryRun: false, simulated: false, resultKind: "execution", state: accepted ? "job" : "rejected", droppedVarKeys: projected.droppedKeys }),
    };
  } catch (e: any) {
    // P1 Task 12 / BE-020: unreachable is its OWN outcome and gets no job id.
    // The old form returned `ok:false, stub:true` with an `awx-error-stub-*` id
    // AND a warning claiming a fallback to the agent push that this code path
    // never performed - so a down AWX read as a completed dispatch.
    logger.warn({ playbook, limit, err: String(e).slice(0, 200) }, "AWX unreachable - no job launched, no job id minted");
    return {
      stub: true,
      jobId: "",
      jobIdNumber: null,
      url: `awx://unreachable/${templateId}`,
      playbook,
      limit,
      templateId,
      status: 0,
      dryRun: false,
      simulated: false,
      resultKind: "execution",
      exitCode: 0,
      ok: false,
      state: "unreachable",
      droppedKeys: projected.droppedKeys,
      warning: 'AWX unreachable - NO job was launched and no agent command was issued',
      receipt: awxReceipt({ templateId, playbook, limit, jobId: "", url: `awx://unreachable/${templateId}`, status: 0, ok: false, stub: true, extraVarsHash, dryRun: false, simulated: false, resultKind: "execution", state: "unreachable", droppedVarKeys: projected.droppedKeys }),
    };
  }
}

// Back-compat aliases for legacy import names
export const verifyPlaybookSig = verifyPlaybookSignature;
export const sign = signPlaybook;
