/**
 * BE-045 — the DELIVERY receipt for the integration provider probes.
 *
 * `POST /api/v1/integrations/:provider/dispatch` and
 * `POST /api/v1/integrations/webhooks/:id/test` used to answer `200
 * { delivered: true }` for a target that was never configured, and
 * `{ delivered: true, status: 200, id: '<fabricated>' }` for an upstream that
 * had just answered 404. The boolean was produced by the promise resolving, or
 * by a stub arm the adapter wrote, or — for OCS and Tactical RMM — by a `404`
 * branch that reported the refusal as a simulated success. It was never
 * produced by a receipt.
 *
 * This is a DIFFERENT decision from `remediation/awx-receipt.ts`, not a second
 * copy of it. An AWX launch is judged on "does a JOB exist to converge on"
 * (`no-job-receipt` is a refusal reason there and is deliberately absent here: a
 * SIEM event has no job id). A delivery is judged on "did anything arrive, and
 * where". So this module does NOT re-derive the launch decision — it reuses the
 * parts that ARE the same decision:
 *
 *   - which upstream HTTP class a refusal is       -> `refusalReasonForUpstreamStatus`
 *   - the status + retryable pair for that class   -> `refusalSpec`
 *
 * both imported from `awx-receipt.ts`, so an operator learns one ladder: 401 ->
 * 502 not retryable, 409 -> 409, 429 -> 503 retryable, 5xx -> 503 retryable.
 * Only the two LOCAL reasons and the delivery/no-delivery outcome are new here.
 *
 * ---------------------------------------------------------------------------
 * THE ONE PLACE THIS DIVERGES FROM THE REMEDIATION ROUTE, AND WHY
 * ---------------------------------------------------------------------------
 *
 * `not-configured` is a 502 on `POST /integrations/awx/dispatch`,
 * `POST /remediation/:id/dispatch` and `POST /policies/:id/trigger`, and a
 * **200** here. That is a decision, not an oversight:
 *
 *   - On the AWX routes the launch is the START of a persisted convergence
 *     target. A task row is waiting on a job id; a 502 that says "no job exists"
 *     is the only thing that stops an SLA clock burning on work that will never
 *     run. Silence there is expensive, so it is loud.
 *   - Here the call is an ad-hoc operator probe with nothing persisted, no row
 *     waiting, no SLA attached. Its sibling `GET /:provider/test` already
 *     answers `200 { ok: true, stub: true, url: 'stub://wazuh' }` for exactly
 *     this state, and the default Windows-native install this repo ships (no
 *     Docker, no `--profile lab-full`) has NO WAZUH_URL / GLPI_URL /
 *     GRAFANA_URL / TACTICAL_URL / OCS_URL set. A 502 here would fail the
 *     documented default path out of the box, and a probe whose only answer
 *     matters is "is my link alive, and what does it say" would be unreadable.
 *
 * What the divergence must NEVER become is a dispatch. So the 200 arm still
 * says, in the closed set and not only in prose:
 *
 *     delivered: false, simulated: true, requestSent: false,
 *     integration: { outcome: 'not-delivered', reason: 'not-configured' }
 *
 * `delivered: false` is derived from something that did not happen, which is
 * the one direction that is honest. `delivered: true` was the defect.
 */

import {
  refusalReasonForUpstreamStatus,
  refusalSpec,
  type AwxRefusalReason,
} from '../remediation/awx-receipt.js';

/**
 * Every distinct way a delivery did not happen. A closed set: a caller can
 * switch on it, and nobody has to infer "nothing left the box" from an absent
 * field.
 *
 * `no-job-receipt` is deliberately NOT here — see the header.
 */
export const PROVIDER_NOT_DELIVERED_REASONS = [
  /** The provider has no endpoint configured, so no request was ever made. */
  'not-configured',
  /** A target matched, but only a demo/stub one: nothing left the box. */
  'delivered-to-stub-only',
  /** A request was made and never came back. */
  'unreachable',
  /** A request was made and the upstream REFUSED it, by class. */
  'rejected-unauthorized',
  'rejected-forbidden',
  'rejected-conflict',
  'rejected-throttled',
  'rejected-server',
  'rejected-other',
  /** A success status carrying an error-shaped body (a proxy in front). */
  'error-shaped-response',
] as const;
export type ProviderNotDeliveredReason = (typeof PROVIDER_NOT_DELIVERED_REASONS)[number];

/** The two reasons that are NOT a verdict of an upstream HTTP response. */
const LOCAL_REASONS: ReadonlySet<ProviderNotDeliveredReason> = new Set<ProviderNotDeliveredReason>([
  'not-configured',
  'delivered-to-stub-only',
]);

/** Codes are stable and provider-agnostic; the provider name is in the body. */
export const INTEGRATION_NOT_CONFIGURED_CODE = 'INTEGRATION_NOT_CONFIGURED';
export const INTEGRATION_STUB_ONLY_CODE = 'INTEGRATION_STUB_ONLY';
export const INTEGRATION_DELIVERY_REFUSED_CODE = 'INTEGRATION_DELIVERY_REFUSED';
export const INTEGRATION_ERROR_SHAPED_CODE = 'INTEGRATION_ERROR_SHAPED_RESPONSE';

/**
 * The HTTP status for a not-delivered outcome.
 *
 * For an upstream refusal this is `refusalSpec(reason).status` — the shared
 * ladder, never a second table. The two LOCAL reasons answer 200: see the
 * divergence note in the header. A 200 here is not leniency, because the body
 * carries `delivered: false` and a closed-set reason; a 200 with
 * `delivered: true` is what this whole change removed.
 */
export function notDeliveredStatus(reason: ProviderNotDeliveredReason): number {
  if (LOCAL_REASONS.has(reason)) return 200;
  return refusalSpec(reason as AwxRefusalReason).status;
}

export function notDeliveredCode(reason: ProviderNotDeliveredReason): string {
  if (reason === 'not-configured') return INTEGRATION_NOT_CONFIGURED_CODE;
  if (reason === 'delivered-to-stub-only') return INTEGRATION_STUB_ONLY_CODE;
  if (reason === 'error-shaped-response') return INTEGRATION_ERROR_SHAPED_CODE;
  return INTEGRATION_DELIVERY_REFUSED_CODE;
}

/** The minimum an adapter's dispatch result must carry to be judged at all. */
export interface ProviderDispatchRaw {
  delivered?: unknown;
  status?: unknown;
  stub?: unknown;
  error?: unknown;
  /** `true` ONLY on the adapter arm that made no request because nothing is configured. */
  notConfigured?: unknown;
  /** `false` when a 2xx body says the operation failed (a proxy's error envelope). */
  bodyOk?: unknown;
  id?: unknown;
  provider?: unknown;
}

export interface ProviderDeliveryReceipt {
  outcome: 'delivered' | 'not-delivered';
  /** The authoritative boolean. It is the outcome, never a spread-through field. */
  delivered: boolean;
  reason: ProviderNotDeliveredReason | null;
  retryable: boolean;
  /** Whether a request actually went to a real endpoint. */
  requestSent: boolean;
  providerStatus: number | null;
  provider: string | null;
  /** The id the UPSTREAM returned. Never a locally minted one. */
  providerId: string | null;
  /** Nothing left the box: the target was unconfigured, or it was a demo/stub. */
  simulated: boolean;
  error: string | null;
  message: string;
}

function num(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/**
 * The subset of the AWX ladder that means something for a DELIVERY. Identical
 * names, identical status/retryable — `no-job-receipt` is the one that cannot
 * apply, because a delivery has nothing to converge on. Declared here so the
 * shared classifier's wider return type cannot leak a reason this module has no
 * message for.
 */
type ProviderUpstreamReason = Exclude<AwxRefusalReason, 'no-job-receipt'>;

function upstreamReasonFor(status: number): ProviderUpstreamReason {
  // `refusalReasonForUpstreamStatus` maps an upstream HTTP status onto a class;
  // `no-job-receipt` is decided by a MISSING JOB ID and can never be produced by
  // this function. The cast records that; it is not a widening of behaviour.
  return refusalReasonForUpstreamStatus(status) as ProviderUpstreamReason;
}

function text(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

function providerLabel(provider: string | null): string {
  return provider ? provider : 'The integration provider';
}

const MESSAGES: Record<ProviderNotDeliveredReason, (provider: string | null) => string> = {
  'not-configured': (p) =>
    `${providerLabel(p)} is not configured on this server, so no request was made and nothing was delivered. ` +
    'Set the provider environment variables, or treat this as a deliberate air-gapped deployment: no alert left this host.',
  'delivered-to-stub-only': (p) =>
    `${providerLabel(p)} was matched, but only against a demo/stub endpoint, so nothing left this host. ` +
    'Point the target at a real server before treating a delivery as evidence.',
  unreachable: (p) =>
    `${providerLabel(p)} did not answer (connection failed or timed out). Nothing was delivered; retrying may succeed.`,
  'rejected-unauthorized': (p) =>
    `${providerLabel(p)} rejected the server credentials (HTTP 401). Nothing was delivered, and retrying will not clear it — fix the server-side token.`,
  'rejected-forbidden': (p) =>
    `${providerLabel(p)} refused the delivery as forbidden (HTTP 403). Nothing was delivered; the server account is not permitted to post here.`,
  'rejected-conflict': (p) =>
    `${providerLabel(p)} refused the delivery as a conflict (HTTP 409). Nothing was delivered — usually a duplicate submission.`,
  'rejected-throttled': (p) =>
    `${providerLabel(p)} is throttling deliveries (HTTP 429). Nothing was delivered; retrying later may succeed.`,
  'rejected-server': (p) =>
    `${providerLabel(p)} failed to accept the delivery (HTTP 5xx). Nothing was delivered; retrying may succeed.`,
  'rejected-other': (p) =>
    `${providerLabel(p)} answered with a non-success status. Nothing was delivered.`,
  'error-shaped-response': (p) =>
    `${providerLabel(p)} answered with a success status but an error-shaped body, so this is not a delivery. ` +
    'Retrying could double-post, so fix the endpoint or the proxy in front of it.',
};

function notDelivered(
  reason: ProviderNotDeliveredReason,
  raw: ProviderDispatchRaw,
  provider: string | null,
  status: number | null,
  requestSent: boolean,
): ProviderDeliveryReceipt {
  const upstream = LOCAL_REASONS.has(reason) ? null : refusalSpec(reason as AwxRefusalReason);
  return {
    outcome: 'not-delivered',
    delivered: false,
    reason,
    retryable: upstream ? upstream.retryable : false,
    requestSent,
    providerStatus: LOCAL_REASONS.has(reason) ? null : status,
    provider,
    providerId: null,
    simulated: LOCAL_REASONS.has(reason),
    error: text(raw.error) || null,
    message: MESSAGES[reason](provider),
  };
}

/**
 * THE decision. Pure, total, and distrustful of the adapter — the same posture
 * `classifyAwxLaunch` takes.
 *
 * It re-derives the verdict from the FACTS (was a request made, was a response
 * obtained, what status, does the body disagree, did the adapter itself report a
 * delivery) instead of reading the adapter's `delivered` flag as the answer. That
 * is what makes it work against the two arms that were the worst of the lot:
 * OCS and Tactical RMM answered a real HTTP 404 with
 * `{ delivered: true, stub: true, status: 200 }`, so trusting `delivered` would
 * have kept reporting a refusal as a success.
 *
 * The order is load-bearing. `stub` is checked before the status, because a stub
 * arm reports a SUCCESS status (`status: 200`) over a request that was never
 * made — that is precisely the shape that made this route lie. And a 2xx that
 * delivered nothing is `error-shaped-response`, not `delivered`, for the same
 * reason `no-job-receipt` is not `accepted` on the AWX path.
 */
export function classifyProviderDelivery(
  raw: ProviderDispatchRaw | null | undefined,
  provider?: string | null,
): ProviderDeliveryReceipt {
  const r = (raw ?? {}) as ProviderDispatchRaw;
  const p = provider ?? (typeof r.provider === 'string' && r.provider ? r.provider : null);
  const status = num(r.status);
  const httpOk = status !== null && status >= 200 && status < 300;
  const bodyOk = r.bodyOk !== false;
  const stub = r.stub === true;

  // 1. The adapter made NO request because nothing is configured. Only the arm
  //    that made that decision can say so, and it says so in `notConfigured`.
  if (r.notConfigured === true) {
    return notDelivered('not-configured', r, p, null, false);
  }
  // 2. A target matched but it was a demo/stub one. Also no real request — the
  //    dispatcher's stub branch never opens a socket.
  if (stub) {
    return notDelivered('delivered-to-stub-only', r, p, null, false);
  }
  // 3. A success status.
  if (httpOk) {
    // 3a. The body disagrees, or the adapter itself did not report a delivery.
    //     A 2xx that produced nothing is the most dangerous shape here: it is
    //     what a proxy in front of the provider returns, and it read as a
    //     delivery for as long as this route trusted `res.ok`.
    if (!bodyOk || r.delivered !== true) {
      return notDelivered('error-shaped-response', r, p, status, true);
    }
    const idRaw = r.id;
    return {
      outcome: 'delivered',
      delivered: true,
      reason: null,
      retryable: false,
      requestSent: true,
      providerStatus: status,
      provider: p,
      providerId: idRaw === undefined || idRaw === null || idRaw === '' ? null : String(idRaw),
      simulated: false,
      error: null,
      message: `${providerLabel(p)} accepted the delivery (HTTP ${status}).`,
    };
  }
  // 4. A request went out and nothing came back. Distinct from every kind of
  //    refusal: "we did not get an answer" and "we got told no" need different
  //    operator actions, and a status of 0 is the only honest report of the first.
  if (status === null || status === 0) {
    return notDelivered('unreachable', r, p, null, true);
  }
  // 5. The upstream answered and refused. The class comes from the shared ladder.
  return notDelivered(upstreamReasonFor(status), r, p, status, true);
}

/**
 * The HTTP answer for a not-delivered outcome: the FLAT `{ error, code }`
 * envelope the one error funnel produces, plus an `integration` block carrying
 * the discriminator. `error` is a sentence that says what did NOT happen; `code`
 * is stable; `integration.reason` is the closed-set value; `integration.retryable`
 * is the operator's next action.
 */
export function notDeliveredResponse(
  receipt: ProviderDeliveryReceipt,
  extra?: Record<string, unknown>,
): { status: number; body: Record<string, unknown> } {
  const reason = receipt.reason ?? 'not-configured';
  const status = notDeliveredStatus(reason);
  return {
    status,
    body: {
      error: receipt.message,
      code: notDeliveredCode(reason),
      delivered: false,
      ...(receipt.error ? { detail: receipt.error.slice(0, 200) } : {}),
      integration: {
        outcome: receipt.outcome,
        reason,
        retryable: receipt.retryable,
        requestSent: receipt.requestSent,
        simulated: receipt.simulated,
        provider: receipt.provider,
        providerStatus: receipt.providerStatus,
        providerId: receipt.providerId,
        error: receipt.error,
      },
      ...(extra || {}),
    },
  };
}

/** The `integration` block on a DELIVERED answer, so every arm speaks one shape. */
export function deliveredBlock(receipt: ProviderDeliveryReceipt): Record<string, unknown> {
  return {
    outcome: receipt.outcome,
    reason: null,
    retryable: false,
    requestSent: receipt.requestSent,
    simulated: receipt.simulated,
    provider: receipt.provider,
    providerStatus: receipt.providerStatus,
    providerId: receipt.providerId,
    error: null,
  };
}

/**
 * The webhook FAN-OUT (`dispatcher.dispatch()`'s `{ delivered: n, results[] }`),
 * expressed in the same receipt.
 *
 * This exists so the fact-extraction lives here instead of being restated in the
 * two route arms that consume a fan-out. It is the one place that knows a
 * dispatcher's result row shape: `ok` is the endpoint's verdict, `stub` is set by
 * the branch that deliberately did NOT open a socket, and `status` is the real
 * HTTP status (or `0` when no response was obtained — which the dispatcher also
 * uses for a request VMR itself refused to make, and that is a genuinely
 * different operator action from an outage).
 *
 * The pre-fix route decided `delivered` from the COUNT alone. The count is
 * incremented by the stub branch too, so `delivered: 2` over two demo webhooks
 * and `delivered: 1` over one real endpoint were the same number of "successes"
 * to the caller.
 */
export function classifyWebhookFanout(
  result: { delivered?: unknown; results?: unknown } | null | undefined,
  provider?: string | null,
): ProviderDeliveryReceipt {
  const rows: any[] = Array.isArray(result?.results) ? (result!.results as any[]) : [];
  // A real delivery: a row the endpoint answered for, which was not a stub arm.
  const real = rows.find((r) => r?.ok === true && r?.stub !== true);
  if (real) {
    return classifyProviderDelivery({
      delivered: true,
      status: num(real.status),
      error: null,
      id: real.id,
    }, provider);
  }
  if (!rows.length) {
    // Nothing matched: no endpoint, so nothing was even attempted.
    return classifyProviderDelivery({ delivered: false, notConfigured: true, stub: true, status: null }, provider);
  }
  // Every matched row failed. Report the FIRST failure's real status so "the
  // endpoint refused" and "the endpoint never answered" stay separable, and so a
  // VMR-side refusal is not read as an outage.
  const first = rows[0];
  return classifyProviderDelivery({
    delivered: false,
    stub: rows.every((r) => r?.stub === true),
    status: num(first?.status),
    error: typeof first?.error === 'string' ? first.error : (typeof first?.body === 'string' ? first.body.slice(0, 200) : null),
  }, provider);
}
