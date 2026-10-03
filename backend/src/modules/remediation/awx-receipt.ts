/**
 * P1 Task 12 (BE-019 + BE-020) — the ONE AWX launch contract.
 *
 * Two questions, one answer each, and both of them used to be answered by
 * "the promise resolved":
 *
 *   1. WHAT MAY BE SENT.  `triggerAwxJob` is the single AWX launch path
 *      (AG-001), so this module owns the schema of `extra_vars`: the keys a
 *      server-resolved launch may carry, the values it may carry, and the
 *      playbook HINT vocabulary. Everything else is dropped, loudly, with the
 *      dropped KEY NAMES recorded (never the values) so an operator can see
 *      what was stripped. Dropping is the safe direction: an unread key cannot
 *      move the target, and it never blocks a legitimate launch.
 *
 *   2. WHETHER A JOB EXISTS.  A launch is only a launch if AWX answered 2xx,
 *      reported ok, and returned a POSITIVE NUMERIC job id. `classifyAwxLaunch`
 *      is a pure function over the adapter's result and is deliberately
 *      distrustful: it re-derives all three conditions itself rather than
 *      trusting an `ok` flag or a `state` the adapter set, so a regression in
 *      the adapter cannot become a false "dispatched".
 *
 * WHY THE OUTCOMES ARE A CLOSED SET
 *
 * An error body a client cannot tell apart from success is a defect, and this
 * path has shipped three of them (a 200 with `dispatched:true` over an AWX 500,
 * a fabricated `awx-<timestamp>` job id, a 200 `triggered:true` over a refused
 * launch). The outcomes an operator must never confuse are each a distinct
 * value here, with its own HTTP status and its own `retryable`:
 *
 *   not-configured        the call was NEVER MADE (no AWX_URL)           502
 *   unreachable           the call was made and did not come back        503
 *   rejected-<class>      the call was made and AWX REFUSED it        409/502/503
 *   error-shaped-response AWX said 2xx but the body is an error          502
 *   no-job-receipt        AWX said 2xx but no positive job id exists     502
 *
 * A caller can switch on `awx.outcome` / `awx.reason`; nobody has to infer
 * "nothing to do" from an absent field.
 */

/** How the adapter's launch attempt ended. Set by `awx.ts`, re-checked here. */
export type AwxLaunchState = 'job' | 'simulated' | 'not-configured' | 'unreachable' | 'rejected';

/** Every distinct way a launch can fail to become a job. Closed set. */
export const AWX_REFUSAL_REASONS = [
  'not-configured',
  'unreachable',
  'rejected-unauthorized',
  'rejected-forbidden',
  'rejected-conflict',
  'rejected-throttled',
  'rejected-server',
  'rejected-other',
  'error-shaped-response',
  'no-job-receipt',
] as const;
export type AwxRefusalReason = (typeof AWX_REFUSAL_REASONS)[number];

/**
 * The approved `extra_vars` schema.
 *
 * Server-derived identity (`vmr_task_id`, `vmr_limit`, `deviceId`) and the
 * signed dry-run decision are here so the adapter can FORCE them after
 * filtering, which is what makes them unforgeable. The rest is the vocabulary
 * the shipped playbooks in `ansible/playbooks/` actually read
 * (`pkg`/`app_name`/`kb`/`targetVersion`/`snap_channel`/`minDiskMb`).
 *
 * Deliberately ABSENT, and the reason matters: `vmr_token` and `vmr_api` are
 * read by the playbooks (`lookup('env','VMR_TOKEN')` defaults) and would let a
 * policy or a task param hand a privileged template a bearer token and an
 * alternate API origin. `url`/`sha256`/`bundleId`/`kind` are the offline-bundle
 * contract, which is server-pinned and refused for an AWX launch, so accepting
 * them here would re-open it. `script`/`config` are written to disk and run by
 * the agent, not by a playbook.
 */
export const APPROVED_LAUNCH_VAR_KEYS: ReadonlySet<string> = new Set([
  // server-derived target identity
  'vmr_task_id',
  'vmr_limit',
  'deviceId',
  // the signed dry-run decision (adapter-forced)
  'dryRun',
  'vmr_dry_run',
  // task contract: what to patch
  'pkg',
  'name',
  'app_name',
  'kb',
  'targetVersion',
  'version',
  'oldVersion',
  'snap',
  'snap_channel',
  'purge',
  'service',
  // precheck threshold
  'minDiskMb',
  // the adapter's own playbook HINT
  'vmr_playbook',
]);

/**
 * The playbook HINT vocabulary (P1 Task 12 step 3.2). `vmr_playbook` is a
 * hint a deployed template may choose to read; it is NOT arbitrary playbook
 * selection, and nothing here claims it is. A value outside this set is
 * dropped rather than forwarded, so a task param can never name a file the
 * operator did not install.
 */
export const APPROVED_PLAYBOOK_HINTS: ReadonlySet<string> = new Set([
  'linux_patch.yml',
  'windows_patch.yml',
  'application_update.yml',
  'precheck.yml',
  'postcheck.yml',
  'rollback.yml',
  'validation.yml',
]);

/** Longest launch-variable value forwarded. Enough for any real param. */
export const MAX_LAUNCH_VAR_VALUE_CHARS = 512;

/**
 * A launch variable is a primitive of a sane size, not a nested structure.
 * Returns null for anything else, which the caller records as DROPPED.
 */
function approvedLaunchValue(value: unknown): string | number | boolean | null {
  if (value === null) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') return value.length <= MAX_LAUNCH_VAR_VALUE_CHARS ? value : null;
  return null; // objects/arrays/functions are never a launch variable
}

export interface SanitizedLaunchVars {
  vars: Record<string, string | number | boolean | null>;
  /** Key NAMES that were not forwarded. Never the values. */
  droppedKeys: string[];
}

/**
 * Project an arbitrary variable bag onto the approved schema.
 *
 * Used by the adapter, so it applies to EVERY caller — the remediation route,
 * the policy trigger and the integration route alike. A route cannot opt out.
 */
export function sanitizeLaunchVars(raw: unknown): SanitizedLaunchVars {
  const vars: Record<string, string | number | boolean | null> = {};
  const droppedKeys: string[] = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { vars, droppedKeys };
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!APPROVED_LAUNCH_VAR_KEYS.has(key)) {
      droppedKeys.push(key);
      continue;
    }
    if (value === null) {
      vars[key] = null;
      continue;
    }
    const ok = approvedLaunchValue(value);
    if (ok === null) {
      droppedKeys.push(key);
      continue;
    }
    vars[key] = ok;
  }
  return { vars, droppedKeys };
}

/**
 * Resolve the playbook HINT. Returns the allow-listed hint, or '' when the
 * proposed value is not on the list (the caller then keeps its own
 * action-derived default — this function never invents a playbook).
 */
export function approvedPlaybookHint(proposed: unknown): string {
  const text = String(proposed ?? '').trim();
  return APPROVED_PLAYBOOK_HINTS.has(text) ? text : '';
}

/* -------------------------------------------------------------------------- */
/* The launch decision                                                        */
/* -------------------------------------------------------------------------- */

export interface AwxLaunchAccepted {
  outcome: 'accepted';
  /** 2xx AND ok AND a positive safe-integer job id. Nothing less is accepted. */
  jobId: number;
  /** The job id exactly as AWX spelled it, for the audit trail. */
  jobIdText: string;
  templateId: string;
  limit: string;
  awxStatus: number;
  stub: false;
  simulated: false;
  dryRun: false;
  retryable: false;
  reason: null;
  message: string;
  /** sha256 of the variables actually sent — an audit handle, not the values. */
  extraVarsHash: string | null;
  droppedKeys: string[];
  receipt: any;
}

export interface AwxLaunchSimulated {
  outcome: 'simulated';
  jobId: null;
  jobIdText: null;
  templateId: string;
  limit: string;
  awxStatus: number | null;
  stub: boolean;
  simulated: true;
  dryRun: true;
  retryable: false;
  reason: null;
  message: string;
  extraVarsHash: string | null;
  droppedKeys: string[];
  receipt: any;
}

export interface AwxLaunchRefused {
  outcome: 'refused';
  /** null on EVERY refusal. A refused launch has no job id to converge on. */
  jobId: null;
  jobIdText: null;
  templateId: string;
  limit: string;
  /** The upstream's status, or null when the call never completed. */
  awxStatus: number | null;
  stub: boolean;
  simulated: false;
  dryRun: false;
  /** Whether an identical retry can succeed without an operator changing something. */
  retryable: boolean;
  reason: AwxRefusalReason;
  message: string;
  extraVarsHash: string | null;
  droppedKeys: string[];
  receipt: any;
}

export type AwxLaunchDecision = AwxLaunchAccepted | AwxLaunchSimulated | AwxLaunchRefused;

/** Stable codes a client can branch on. Umbrella + the two deployment codes. */
export const AWX_LAUNCH_REFUSED_CODE = 'AWX_LAUNCH_REFUSED';
export const AWX_NOT_CONFIGURED_CODE = 'AWX_NOT_CONFIGURED';
export const AWX_NO_RECEIPT_CODE = 'AWX_NO_JOB_RECEIPT';
export const AWX_ERROR_SHAPED_CODE = 'AWX_ERROR_SHAPED_RESPONSE';

/** The minimum an adapter result must carry to be classified at all. */
export interface RawAwxResult {
  state?: unknown;
  ok?: unknown;
  status?: unknown;
  stub?: unknown;
  simulated?: unknown;
  dryRun?: unknown;
  jobId?: unknown;
  jobIdNumber?: unknown;
  templateId?: unknown;
  limit?: unknown;
  receipt?: any;
  droppedKeys?: unknown;
}

const AWX_MESSAGES: Record<AwxRefusalReason, { status: number; code: string; retryable: boolean; text: string }> = {
  'not-configured': {
    status: 502,
    code: AWX_NOT_CONFIGURED_CODE,
    retryable: false,
    text:
      'AWX is not configured on this server (AWX_URL is unset), so no launch was attempted and no job exists. ' +
      'Set AWX_URL/AWX_TOKEN, or remove the AWX routing from the policy to dispatch to the agent instead.',
  },
  unreachable: {
    status: 503,
    code: AWX_LAUNCH_REFUSED_CODE,
    retryable: true,
    text: 'AWX did not answer the launch request (connection failed or timed out). Nothing was launched; retrying may succeed.',
  },
  'rejected-unauthorized': {
    status: 502,
    code: AWX_LAUNCH_REFUSED_CODE,
    retryable: false,
    text:
      'AWX rejected the server credentials (HTTP 401). No job was created. The caller own session is fine — ' +
      'AWX_TOKEN/AWX_API_TOKEN must be corrected on the server; retrying will not clear it.',
  },
  'rejected-forbidden': {
    status: 502,
    code: AWX_LAUNCH_REFUSED_CODE,
    retryable: false,
    text: 'AWX refused the launch as forbidden (HTTP 403). No job was created. The server AWX account is not permitted to launch this template.',
  },
  'rejected-conflict': {
    status: 409,
    code: AWX_LAUNCH_REFUSED_CODE,
    retryable: false,
    text: 'AWX refused the launch as a conflict (HTTP 409). No job was created — usually a duplicate or concurrent launch of the same template.',
  },
  'rejected-throttled': {
    status: 503,
    code: AWX_LAUNCH_REFUSED_CODE,
    retryable: true,
    text: 'AWX is throttling launches (HTTP 429). No job was created; retrying later may succeed.',
  },
  'rejected-server': {
    status: 503,
    code: AWX_LAUNCH_REFUSED_CODE,
    retryable: true,
    text: 'AWX failed to launch the job (HTTP 5xx). No job was created; retrying may succeed.',
  },
  'rejected-other': {
    status: 502,
    code: AWX_LAUNCH_REFUSED_CODE,
    retryable: false,
    text: 'AWX answered with a non-success status. No job was created.',
  },
  'error-shaped-response': {
    status: 502,
    code: AWX_ERROR_SHAPED_CODE,
    retryable: false,
    text:
      'AWX answered with a success status but an error-shaped body, so this is not a launch. No job was created. ' +
      'Retrying could double-launch, so fix the AWX endpoint/proxy in front of it.',
  },
  'no-job-receipt': {
    status: 502,
    code: AWX_NO_RECEIPT_CODE,
    retryable: false,
    text:
      'AWX answered success but returned no usable job id, so there is nothing to converge on. ' +
      'Treating this as a launch would leave the task waiting for a result that can never arrive.',
  },
};

function text(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

function num(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function refusalReasonFor(status: number): AwxRefusalReason {
  if (status === 401) return 'rejected-unauthorized';
  if (status === 403) return 'rejected-forbidden';
  if (status === 409) return 'rejected-conflict';
  if (status === 429) return 'rejected-throttled';
  if (status >= 500) return 'rejected-server';
  return 'rejected-other';
}

function droppedKeysOf(raw: RawAwxResult): string[] {
  return Array.isArray(raw.droppedKeys) ? raw.droppedKeys.filter((k): k is string => typeof k === 'string') : [];
}

/**
 * THE decision. Pure, total, and distrustful of the adapter.
 *
 * The acceptance test is re-derived here from first principles — HTTP 2xx, an
 * ok flag that is not false, and a POSITIVE NUMERIC job id — so an adapter that
 * reports `state: job` with a fabricated id is still refused. That is the whole
 * point: the previous code inferred success from a resolved promise and an
 * ignored `ok` field, and a `jobId` that was really a timestamp got persisted
 * as if AWX had created a job.
 *
 * The order of the rules is load-bearing. A 2xx that carries no usable job id
 * must be `no-job-receipt`, NOT `rejected-other` — "AWX said yes but there is no
 * job" and "AWX said no" are different facts and the first one is the more
 * dangerous, because the old code answered it with a fabricated id.
 */
export function classifyAwxLaunch(raw: RawAwxResult | null | undefined): AwxLaunchDecision {
  const r = (raw ?? {}) as RawAwxResult;
  const templateId = text(r.templateId);
  const limit = text(r.limit);
  const receipt = r.receipt ?? null;
  const extraVarsHash = receipt && typeof receipt === 'object' ? (receipt as any).extraVarsHash ?? null : null;
  const droppedKeys = droppedKeysOf(r);
  const stub = r.stub === true;
  const jobIdNumber = num(r.jobIdNumber);
  const status = num(r.status);
  const httpOk = status !== null && status >= 200 && status < 300;
  const okFlag = r.ok !== false;

  // 1. A signed dry run is a SIMULATION, not a launch and not a refusal. It has
  //    no job id and must never be reported as one.
  if (r.simulated === true) {
    return {
      outcome: 'simulated',
      jobId: null,
      jobIdText: null,
      templateId,
      limit,
      awxStatus: status,
      stub,
      simulated: true,
      dryRun: true,
      retryable: false,
      reason: null,
      message: 'Signed dry run: no AWX job was launched and no job id exists.',
      extraVarsHash,
      droppedKeys,
      receipt,
    };
  }

  const refuse = (reason: AwxRefusalReason): AwxLaunchRefused => {
    const spec = AWX_MESSAGES[reason];
    return {
      outcome: 'refused',
      jobId: null,
      jobIdText: null,
      templateId,
      limit,
      awxStatus: reason === 'not-configured' || reason === 'unreachable' ? null : status,
      stub,
      simulated: false,
      dryRun: false,
      retryable: spec.retryable,
      reason,
      message: spec.text,
      extraVarsHash,
      droppedKeys,
      receipt,
    };
  };

  // 2. The call was NEVER MADE. Distinct from every kind of refusal, because
  //    "we did not try" and "we tried and were told no" need different operator
  //    actions.
  if (r.state === 'not-configured' || (status === null && !okFlag && stub && r.state !== 'unreachable')) {
    return refuse('not-configured');
  }
  // 3. The call was made and never came back.
  if (r.state === 'unreachable') return refuse('unreachable');

  // 4. AWX answered with a status that is not success.
  if (!httpOk) {
    if (status === null) return refuse('unreachable');
    return refuse(refusalReasonFor(status));
  }
  // 5. A success status carrying an error-shaped body (what a proxy in front of
  //    AWX returns). The old code read only the status, so this was a launch.
  if (r.ok === false) return refuse('error-shaped-response');

  // 6. 2xx and ok — but a launch needs a job to converge on.
  if (jobIdNumber === null || !Number.isSafeInteger(jobIdNumber) || jobIdNumber <= 0) {
    return refuse('no-job-receipt');
  }

  return {
    outcome: 'accepted',
    jobId: jobIdNumber,
    jobIdText: text(r.jobId) || String(jobIdNumber),
    templateId,
    limit,
    awxStatus: status as number,
    stub: false,
    simulated: false,
    dryRun: false,
    retryable: false,
    reason: null,
    message: `AWX accepted the launch: job ${jobIdNumber} on template ${templateId || '(unset)'} for ${limit || '(unset)'}.`,
    extraVarsHash,
    droppedKeys,
    receipt,
  };
}

/**
 * The HTTP answer for a refusal: the flat `{ error, code }` envelope the
 * terminal funnel produces, plus an `awx` block carrying the discriminator.
 *
 * The block is what makes the outcomes separable by a client. `error` is a
 * sentence that says what did NOT happen; `code` is stable; `awx.reason` is the
 * closed-set value; `awx.retryable` is the operator's next action.
 */
export function awxRefusalResponse(
  decision: AwxLaunchRefused,
  extra?: Record<string, unknown>,
): { status: number; body: Record<string, unknown> } {
  const spec = AWX_MESSAGES[decision.reason];
  return {
    status: spec.status,
    body: {
      error: decision.message,
      code: spec.code,
      dispatched: false,
      triggered: false,
      awx: {
        outcome: decision.outcome,
        reason: decision.reason,
        retryable: decision.retryable,
        requestSent: decision.reason !== 'not-configured',
        awxStatus: decision.awxStatus,
        jobId: null,
        templateId: decision.templateId || null,
        limit: decision.limit || null,
        extraVarsHash: decision.extraVarsHash,
        droppedVarKeys: decision.droppedKeys,
      },
      ...(extra || {}),
    },
  };
}

/** The refusal's stable code without building the whole body (for audits). */
export function awxRefusalCode(reason: AwxRefusalReason): string {
  return AWX_MESSAGES[reason].code;
}

/* -------------------------------------------------------------------------- */
/* The ladder, opened up                                                        */
/* -------------------------------------------------------------------------- */

/**
 * One row of the refusal ladder: which HTTP status an upstream refusal of this
 * class answers with, and whether an identical retry can succeed without an
 * operator changing something.
 *
 * WHY THIS IS EXPORTED (BE-045)
 *
 * `status` + `retryable` per upstream class is a fact about HTTP, not about
 * AWX, and the integration delivery receipt (`modules/integration/provider-receipt.ts`)
 * has to answer the same "which class of refusal is this" question for a SIEM,
 * a ticketing system and a dashboard push. Restating the table there is how
 * this repo produced the evidence-verdict drift, the attestation vocabulary
 * drift, the second `resolveTrivyDir` and the second `stop-windows` inside a
 * `.bat` — four restatements that all agreed on the day they were written. So
 * the table below is defined ONCE, and both receipts read it.
 *
 * Purely additive: `classifyAwxLaunch` and `awxRefusalResponse` are untouched.
 */
export interface AwxRefusalSpec {
  reason: AwxRefusalReason;
  /** The HTTP status this class of upstream refusal answers with. */
  status: number;
  /** The stable code the AWX surfaces use. */
  code: string;
  /** Whether an identical retry can succeed without an operator changing something. */
  retryable: boolean;
  /** The AWX-flavoured sentence. A caller with a different upstream writes its own. */
  text: string;
}

export function refusalSpec(reason: AwxRefusalReason): AwxRefusalSpec {
  return { reason, ...AWX_MESSAGES[reason] };
}

/**
 * Classify an upstream HTTP status into a refusal reason. The SINGLE mapping
 * from "what did the far end answer" to "what does that mean", shared by the
 * AWX launch receipt and the integration delivery receipt.
 */
export function refusalReasonForUpstreamStatus(status: number): AwxRefusalReason {
  return refusalReasonFor(status);
}
