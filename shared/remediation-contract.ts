/**
 * AG-002/AG-003 — the cross-boundary REMEDIATION RESULT contract.
 *
 * This module is the readable, dependency-free statement of what the server
 * says about a remediation RESULT, and of what a DISPATCH actually did. It is
 * the vocabulary both sides derive from:
 *
 *   - the server derives every value it emits from
 *     `backend/src/lib/remediation-contract.ts` (the mirror of this file; the
 *     backend CANNOT import `shared/` because its tsconfig pins rootDir=src);
 *   - the console derives every label it renders from
 *     `frontend/lib/remediation-contract.ts` (which imports THIS file).
 *
 * Why this file exists: the P0 wave changed the emitted vocabulary and the
 * console was not updated, so a device-signed, proof-verified success rendered
 * as a grey "Unverified" chip with the tooltip "the result was never verified"
 * — a false statement about the security state of the system, on the page whose
 * job is provenance. Every frontend spec mocked the API, so all 21 went green
 * while the two sides disagreed on every field. One shared declaration, plus a
 * contract test that drives the console with the server's real output, is what
 * makes that class of drift fail the build instead of shipping.
 *
 * The three facts this file pins:
 *
 *   1. ATTESTATION is a CLOSED vocabulary of three values with three different
 *      meanings, and they are not interchangeable:
 *        `device`          a fresh, command-bound, device-signed Ed25519 proof
 *                          verified by the server against the enrolled result
 *                          key, with a CommandResultReceipt recorded. This is
 *                          the only value that is device evidence.
 *        `none`            a real device posted it, but WITHOUT a signed proof
 *                          (a failure - it fixes nothing - or a device that
 *                          could not produce one). Honest, not evidence.
 *        `operator-claimed` a human with a write-role JWT typed it. The platform
 *                          cannot verify what a human typed; it is a claim.
 *      There is deliberately no "server" attestation any more: the old
 *      server-signed fallback (the server notarising a caller's success) is
 *      the exact hole AG-003 closed.
 *
 *   2. A SIGNED DRY RUN dispatches nothing. It answers with
 *      `dispatched:false, simulated:true, dryRun:true, resultKind:'dry_run'`
 *      and no AWX job id, and when the orchestrator cannot even evaluate the
 *      simulation it refuses with 503 DRY_RUN_UNAVAILABLE - still
 *      `simulated:true`, still nothing launched. A dry run that could not be
 *      evaluated is a REFUSAL, not a success.
 *
 *   3. The PROOF evidence a receipt leaves on the task row is
 *      `resultReceiptId` + `proofVerifiedAt` (plus the `attestation` itself).
 *      Without them an auditor cannot tell a device-signed receipt from an
 *      operator post, which is the whole control.
 */

/** Domain separator for this contract, so a future revision is explicit. */
export const REMEDIATION_CONTRACT_VERSION = 1 as const;

/** The two terminal result kinds. Mirrors RESULT_PROOF_RESULT_KINDS. */
export const DISPATCH_RESULT_KINDS = ["execution", "dry_run"] as const;
export type DispatchResultKind = (typeof DISPATCH_RESULT_KINDS)[number];

export const RESULT_ATTESTATIONS = ["device", "none", "operator-claimed"] as const;
export type ResultAttestation = (typeof RESULT_ATTESTATIONS)[number];

/**
 * A device-signed proof verified against the enrolled result key.
 * Literal-typed on purpose: widening these to `ResultAttestation` would make a
 * keyed `Record<ResultAttestation, …>` accept a computed index signature
 * instead of FAILING on a missing member when the vocabulary grows.
 */
export const ATTESTATION_DEVICE = "device" as const;
/** A real device posted it unsigned (a failure, or a device that cannot sign). */
export const ATTESTATION_NONE = "none" as const;
/** A write-role operator typed it. A claim, never evidence. */
export const ATTESTATION_OPERATOR_CLAIMED = "operator-claimed" as const;

/** The attestation a result carries, derived from HOW it arrived. */
export function attestationFor(input: { deviceProven: boolean; deviceIdentity: boolean }): ResultAttestation {
  if (input.deviceProven) return ATTESTATION_DEVICE;
  return input.deviceIdentity ? ATTESTATION_NONE : ATTESTATION_OPERATOR_CLAIMED;
}

/** Narrowing guard for a value read off the wire (resultJson.attestation). */
export function asResultAttestation(value: unknown): ResultAttestation | null {
  return (RESULT_ATTESTATIONS as readonly string[]).includes(String(value)) ? (String(value) as ResultAttestation) : null;
}

/**
 * The refusal a signed dry run answers with when the orchestrator cannot even
 * evaluate the simulation. 503, and STILL simulated - nothing was launched.
 */
export const DRY_RUN_UNAVAILABLE_CODE = "DRY_RUN_UNAVAILABLE";
export const DRY_RUN_UNAVAILABLE_ERROR = "Signed dry run could not be evaluated - nothing was launched";

/** The HTTP status the dry-run refusal is served with. */
export const DRY_RUN_UNAVAILABLE_STATUS = 503;

/**
 * The fields every SIGNED DRY RUN dispatch response carries. `dispatched:false`
 * plus `simulated:true` plus `resultKind:'dry_run'` is the triple that makes a
 * simulation a simulation; a caller that reads only `task` cannot tell.
 */
export const SIGNED_DRY_RUN_RESPONSE_FIELDS = [
  "task",
  "dispatched",
  "simulated",
  "dryRun",
  "resultKind",
  "exitCode",
  "orchestrator",
] as const;

/** The orchestrator for a simulated AWX dispatch (no job is ever created). */
export const DRY_RUN_ORCHESTRATOR = "awx" as const;

/** What a simulation reports as the AWX job id. There is no job: null, not 0. */
export const DRY_RUN_AWX_JOB_ID = null;

/**
 * The proof evidence a verified receipt leaves on the task row. `attestation`
 * says WHICH kind of provenance; the receipt id and the verification instant
 * are the artifact an auditor checks against the audit chain.
 */
export const RESULT_PROOF_EVIDENCE_FIELDS = ["attestation", "resultReceiptId", "proofVerifiedAt"] as const;

/** The signed proof body the device itself sends with a result. */
export const RESULT_PROOF_FIELD = "resultProof" as const;

/**
 * Task states that mean WORK IS QUEUED OR RUNNING for a finding.
 *
 * This is the "open task" class the server's create guard refuses on
 * (`DUPLICATE_OPEN_TASK`), and it is declared HERE so the console can answer
 * the same question instead of carrying a fifth hand-typed copy of a list the
 * server owns. It was `['pending_approval','scheduled','dispatched','executing']`
 * living only in `backend/src/lib/remediation-dedupe.ts`, which the console
 * cannot import (it pulls in `VmrError`, i.e. server code). The honest
 * alternatives were both bad: restate the four literals, or let the console
 * classify "is this task still live" with its own invented rule. This is the
 * established remedy for a vocabulary both sides need - the `shared/` module
 * plus a server mirror, set-compared by `frontend/lib/remediation-contract.contract.test.ts`.
 *
 * Everything OUTSIDE this list is a settled task (succeeded, failed, rejected,
 * cancelled, rolled_back), and a settled task is not a reason to refuse a
 * fresh one - that is the "re-run a failed remediation" case the server
 * deliberately allows.
 */
export const OPEN_TASK_STATUSES = ["pending_approval", "scheduled", "dispatched", "executing"] as const;
export type OpenTaskStatus = (typeof OPEN_TASK_STATUSES)[number];

/** True for a task status in the open class. Reads the shape off the wire. */
export function isOpenTaskStatus(status: unknown): boolean {
  return (OPEN_TASK_STATUSES as readonly string[]).includes(String(status));
}

/**
 * The two codes a REFUSED remediation create answers with, and the ROOT both
 * sides re-state.
 *
 * "Root", not "only place": `backend/src/lib/errors.ts` still spells both
 * strings, in its `ErrorCode` union and in `CODE_STATUS`, and it cannot import
 * this file (rootDir). So the spelling exists in three files by construction —
 * here, the server mirror, and the taxonomy — and what this declaration buys is
 * that the two sides that must AGREE (the emitter and the console) share one
 * name for the vocabulary instead of one each.
 *
 * The same shape as `OPEN_TASK_STATUSES` above, and for the same reason. The
 * emitter is `backend/src/lib/remediation-dedupe.ts`, which reaches `VmrError`
 * (server code), so the console cannot import it; both strings were therefore
 * spelled out as literals in four files across the two workspaces, and this
 * contract exists to stop a restated expression from drifting. A drift here is
 * silent on BOTH sides: a create the server still refuses stops rendering as
 * "approve or cancel the open task" and falls through to a generic failure
 * sentence, which is the whole point of FE-002.
 *
 * The STATUS each one answers with is deliberately NOT restated here. That is
 * `VmrError.CODE_STATUS` (`backend/src/lib/errors.ts`) and it is derived from
 * the code when the error is constructed, so a second declaration of "409" here
 * would be a second answer to a question that already has one, and one more
 * place for it to be wrong. The SPELLING is held by
 * `frontend/lib/remediation-contract.contract.test.ts`, which drives the real
 * emitter and reads the code off the refusal it returns; the STATUS is held
 * there as the literal the emitter actually answers with, because reading it
 * back out of `VmrError.CODE_STATUS` inside that test would compare X with X —
 * the emitter builds the error from the code and the constructor derives the
 * status from the same table.
 */
export const CREATE_REFUSAL_DUPLICATE = "DUPLICATE_OPEN_TASK" as const;
export const CREATE_REFUSAL_NOT_REMEDIABLE = "FINDING_NOT_REMEDIABLE" as const;

/**
 * The refused-create vocabulary, closed, and ordered as the create guard checks
 * it: the open task first, then the terminal finding.
 */
export const CREATE_REFUSAL_CODES = [CREATE_REFUSAL_DUPLICATE, CREATE_REFUSAL_NOT_REMEDIABLE] as const;
export type CreateRefusalCode = (typeof CREATE_REFUSAL_CODES)[number];

/** Shape of a signed dry-run dispatch response (200). */
export interface SignedDryRunDispatchResponse {
  task: unknown;
  dispatched: false;
  simulated: true;
  dryRun: true;
  resultKind: "dry_run";
  exitCode: number;
  orchestrator: string;
  awx?: unknown;
  [key: string]: unknown;
}

/** Shape of a dry-run refusal (503). */
export interface DryRunUnavailableResponse {
  error: string;
  code: typeof DRY_RUN_UNAVAILABLE_CODE;
  simulated: true;
  dryRun: true;
  resultKind: "dry_run";
}

/**
 * Build the body a SIGNED DRY RUN dispatch answers 200 with. The server calls
 * this, so a caller (and the contract test) never has to re-type the shape.
 */
export function signedDryRunDispatchResponse<T, E extends Record<string, unknown> = Record<string, never>>(input: {
  task: T;
  exitCode?: number;
  orchestrator?: string;
  extra?: E;
}): { task: T } & SignedDryRunDispatchResponse & E {
  const { task, exitCode = 0, orchestrator = DRY_RUN_ORCHESTRATOR, extra } = input;
  return {
    task,
    dispatched: false,
    simulated: true,
    dryRun: true,
    resultKind: "dry_run",
    exitCode,
    orchestrator,
    ...(extra || ({} as E)),
  } as { task: T } & SignedDryRunDispatchResponse & E;
}

/** Build the body a dry run that could not be evaluated answers 503 with. */
export function dryRunUnavailableResponse(): DryRunUnavailableResponse {
  return {
    error: DRY_RUN_UNAVAILABLE_ERROR,
    code: DRY_RUN_UNAVAILABLE_CODE,
    simulated: true,
    dryRun: true,
    resultKind: "dry_run",
  };
}

/**
 * True when a dispatch response says the work was SIMULATED rather than sent.
 * Reads the server's own flags, never the caller's own `dryRun` request field.
 */
export function isSimulatedDispatch(body: unknown): boolean {
  if (!body || typeof body !== "object") return false;
  const b = body as Record<string, unknown>;
  return b.simulated === true || b.resultKind === "dry_run" || b.dryRun === true;
}
