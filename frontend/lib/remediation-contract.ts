import {
  asResultAttestation,
  ATTESTATION_DEVICE,
  ATTESTATION_NONE,
  ATTESTATION_OPERATOR_CLAIMED,
  CREATE_REFUSAL_CODES,
  CREATE_REFUSAL_DUPLICATE,
  CREATE_REFUSAL_NOT_REMEDIABLE,
  DRY_RUN_UNAVAILABLE_CODE,
  isOpenTaskStatus,
  isSimulatedDispatch,
  OPEN_TASK_STATUSES,
  RESULT_ATTESTATIONS,
  RESULT_PROOF_EVIDENCE_FIELDS,
  RESULT_PROOF_FIELD,
  type ResultAttestation,
} from "../../shared/remediation-contract";
import { statusChipColor, type StatusChipColor } from "../components/format";

// The console's half of the AG-002/AG-003 remediation-result contract.
//
// The VOCABULARY is not restated here: it is imported from
// `shared/remediation-contract.ts`, the ROOT declaration. The server does NOT
// import that root — its tsconfig pins rootDir=src — so it derives from the
// MIRROR at `backend/src/lib/remediation-contract.ts`, and the edge is
// shared/ -> mirror -> emitter, never shared/ -> emitter. That is the whole
// point of the file — the P0 wave changed the server's vocabulary and the
// console kept its own copy, so a device-signed success rendered as
// "Unverified" while 21 mocked specs went green. A caller that adds a fourth
// attestation to `RESULT_ATTESTATIONS` now fails the build here, in the
// `ATTESTATION_CHIP` table, until this file says what to render.
//
// `OPEN_TASK_STATUSES` joins that list for the same reason, and it is the one
// the REMEDIATION ELIGIBILITY rule depends on (lib/remediation-eligibility.ts):
// "is there already work in flight for this finding?" is the server's
// `DUPLICATE_OPEN_TASK` question, and a console that spelled the four open
// states out itself would be answering it with a restatement.
export {
  ATTESTATION_DEVICE,
  ATTESTATION_NONE,
  ATTESTATION_OPERATOR_CLAIMED,
  CREATE_REFUSAL_CODES,
  CREATE_REFUSAL_DUPLICATE,
  CREATE_REFUSAL_NOT_REMEDIABLE,
  DRY_RUN_UNAVAILABLE_CODE,
  OPEN_TASK_STATUSES,
  RESULT_ATTESTATIONS,
  RESULT_PROOF_EVIDENCE_FIELDS,
  RESULT_PROOF_FIELD,
  asResultAttestation,
  isOpenTaskStatus,
  isSimulatedDispatch,
};
export type { ResultAttestation };

/* ── N01: what a result row claims about its own provenance ─────────────── */

export type ResultChip = {
  label: string;
  color: StatusChipColor;
  tip: string | null;
};

/**
 * One chip per attestation value, keyed by the SHARED vocabulary.
 *
 * `Record<ResultAttestation, …>` is the drift alarm: adding a fourth value to
 * `RESULT_ATTESTATIONS` makes this file fail to COMPILE until it says what to
 * render, instead of silently falling through to a default that reads "nothing
 * was verified" for a result the server just cryptographically verified.
 */
const ATTESTATION_CHIP: Record<ResultAttestation, ResultChip> = {
  [ATTESTATION_DEVICE]: {
    label: "Pending verify",
    color: "warning",
    tip: "Command succeeded with a device-signed proof the server verified — awaiting verification of the finding.",
  },
  [ATTESTATION_NONE]: {
    label: "Unverified",
    color: "default",
    tip: "Device reported this unsigned — no proof was verified, so it is not device evidence.",
  },
  [ATTESTATION_OPERATOR_CLAIMED]: {
    label: "Operator-claimed",
    color: "warning",
    tip: "Posted by an operator, not signed by the device — a claim, not verified evidence.",
  },
};

/** The chip for ONE attestation value; null for a value outside the vocabulary. */
export function attestationChip(attestation: ResultAttestation | null): ResultChip | null {
  return attestation ? { ...ATTESTATION_CHIP[attestation] } : null;
}

/** The attestation vocabulary this module can render — derived, not restated. */
export const RENDERED_ATTESTATIONS: readonly ResultAttestation[] = RESULT_ATTESTATIONS;

/**
 * The status chip for one remediation row.
 *
 * `verified`/`verified_fixed` outrank everything (the finding was checked on
 * the host). Otherwise a `success` row is described by what the server
 * actually recorded about provenance: a device-verified result, an unsigned
 * device report and an operator post are three different facts and get three
 * different renderings. A result that proves nothing says so plainly — it
 * never gets a success look it has not earned.
 */
export function resultStatusChip(input: { status: string; statusLabel: string; resultJson: any }): ResultChip {
  const { status, statusLabel, resultJson } = input;
  const attestation = asResultAttestation(resultJson?.attestation);
  const taskVerified = status === "verified" || status === "verified_fixed";

  let chip: ResultChip = { label: statusLabel, color: statusChipColor(status), tip: null };
  if (taskVerified) {
    chip = { ...chip, color: "success" };
  } else if (status === "success") {
    chip = attestationChip(attestation) ?? {
      label: "Unverified",
      color: "default",
      tip: "No attestation recorded - the result was never verified",
    };
  }
  return chip;
}

/**
 * The STATUS cell chip for a queue row.
 *
 * A finding-less success (`run_scan`, `snapshot_create`, `precheck`) has no
 * finding to verify, so `resultStatusChip`'s device-attested "Pending verify"
 * is a dead end: the row offers no Verify action and would read as unfinished
 * forever. It is COMPLETED, and the cell says so. Verifiable tasks keep the
 * exact attestation vocabulary (one derivation, not a second copy).
 */
export function remediationStatusChip(input: { status: string; statusLabel: string; resultJson: any; verifyTarget: boolean }): ResultChip {
  if (input.status === "success" && !input.verifyTarget) {
    return {
      label: "Completed",
      color: "success",
      tip: "Command succeeded. This task names no finding, so there is nothing to verify.",
    };
  }
  return resultStatusChip(input);
}

/* ── N03: the proof a receipt leaves behind ──────────────────────────────── */

export type ResultProofView = {
  /** The attestation vocabulary value, or null when none was recorded. */
  attestation: ResultAttestation | null;
  /** True only for a device-signed, server-verified proof. */
  deviceSigned: boolean;
  /** The CommandResultReceipt id, when one was recorded. */
  receiptId: string | null;
  /** When the server verified the signature, ISO string or null. */
  verifiedAt: string | null;
  /** One honest sentence for the row. Never claims proof that is absent. */
  summary: string;
};

/**
 * Read the P0 proof evidence off a stored resultJson.
 *
 * `attestation` says WHICH kind of provenance; `resultReceiptId` +
 * `proofVerifiedAt` are the artifact an auditor checks against the audit
 * chain. A device-signed receipt and an operator post are different facts and
 * must read differently.
 */
export function resultProofView(resultJson: any): ResultProofView {
  const rj = resultJson && typeof resultJson === "object" ? resultJson : {};
  const attestation = asResultAttestation(rj.attestation);
  const receiptId = typeof rj.resultReceiptId === "string" && rj.resultReceiptId.trim() ? rj.resultReceiptId : null;
  const verifiedAt = typeof rj.proofVerifiedAt === "string" && rj.proofVerifiedAt.trim() ? rj.proofVerifiedAt : null;
  const deviceSigned = attestation === ATTESTATION_DEVICE;
  let summary: string;
  if (deviceSigned && receiptId) {
    summary = `Device-signed proof verified by the server — receipt ${receiptId}${verifiedAt ? ` verified ${verifiedAt}` : ""}.`;
  } else if (deviceSigned) {
    summary = "Device-signed proof accepted, but no result receipt id was recorded on this row.";
  } else if (attestation === ATTESTATION_OPERATOR_CLAIMED) {
    summary = "Operator-claimed result — posted by a user, not signed by the device. No proof exists to check.";
  } else if (attestation === ATTESTATION_NONE) {
    summary = "Device reported this unsigned — no proof was verified, so it is not device evidence.";
  } else {
    summary = "No provenance recorded — this result was never attested by anyone.";
  }
  return { attestation, deviceSigned, receiptId, verifiedAt, summary };
}

/* ── N04: a REFUSED remediation create (FE-002) ───────────────────────────── */

/**
 * What the server says when it refuses to queue a second task for a finding.
 *
 * The codes are NOT restated here, and that is now true rather than aspirational:
 * `CREATE_REFUSAL_DUPLICATE` / `CREATE_REFUSAL_NOT_REMEDIABLE` /
 * `CREATE_REFUSAL_CODES` above are RE-EXPORTS of `shared/remediation-contract.ts`
 * — the ROOT declaration. Two things re-state it, and it is worth being exact
 * about which is which, because claiming more than this is the defect this file
 * exists to fix:
 *   - `backend/src/lib/remediation-contract.ts` MIRRORS it (the backend cannot
 *     import `shared/`: its tsconfig pins rootDir=src), and
 *     `backend/src/lib/remediation-dedupe.ts` — the emitter — derives from that
 *     mirror, not from `shared/` directly.
 *   - `backend/src/lib/errors.ts` still SPELLS both strings, in its `ErrorCode`
 *     union and in `CODE_STATUS`. It is the authority for what the server can
 *     emit, and it cannot reach `shared/` either; the mirror's agreement with it
 *     is a COMPILE-TIME fact, because the mirror's literal union is what
 *     `new VmrError(…)` is checked against.
 *
 * They were spelled out as literals in this file until the shared declaration
 * existed, and a frontend suite mocks the API, so nothing but a shared
 * declaration pins the console to the server.
 * `frontend/lib/remediation-contract.contract.test.ts` is that pin: it drives the
 * real emitter and reads the code off the refusal it returns.
 */

export type CreateRefusalKind = "duplicate" | "not-remediable" | "other";

export type CreateRefusal = {
  kind: CreateRefusalKind;
  /** The server's own sentence, when it sent one. Never invented here. */
  message: string;
  /** The open task the server named, when it named one. */
  existingTaskId: string | null;
  existingTaskStatus: string | null;
  findingStatus: string | null;
};

/**
 * Classify a refused `POST /remediations`.
 *
 * A refusal is a refusal whatever status a proxy turned it into, and the
 * message the operator reads must NAME the thing to go and look at (the open
 * task, the terminal decision) rather than "request failed". The server's
 * `error` string already says it; this only decides how the console presents
 * it and pulls out the identifiers for any follow-up action.
 */
export function createRefusal(body: unknown, status: number): CreateRefusal {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, any>;
  const code = String(b?.code || "");
  const details = (b?.details && typeof b.details === "object" ? b.details : {}) as Record<string, any>;
  const existing = (details?.existingTask && typeof details.existingTask === "object" ? details.existingTask : {}) as Record<string, any>;
  const kind: CreateRefusalKind =
    code === CREATE_REFUSAL_DUPLICATE ? "duplicate"
      : code === CREATE_REFUSAL_NOT_REMEDIABLE ? "not-remediable"
        : "other";
  const fallback =
    kind === "duplicate"
      ? "This finding already has a remediation task open. Approve or cancel that task instead of queueing a second one - two open tasks mean two patch attempts on the host."
      : kind === "not-remediable"
        ? "This finding is closed, so no remediation task will be queued for it. Reopen it first if it still needs work."
        : `The server refused to create the task${status ? ` (${status})` : ""}. Nothing was queued.`;
  return {
    kind,
    // Prefer the server's own words - they name the task id and the state.
    message: typeof b?.error === "string" && b.error.trim() ? b.error : fallback,
    existingTaskId: typeof existing?.id === "string" && existing.id.trim() ? existing.id : null,
    existingTaskStatus: typeof existing?.status === "string" && existing.status.trim() ? existing.status : null,
    findingStatus: typeof details?.findingStatus === "string" && details.findingStatus.trim() ? details.findingStatus : null,
  };
}

/* ── N02: what a dispatch actually did ───────────────────────────────────── */

export type DispatchOutcomeKind = "live" | "simulated" | "refused" | "unknown";

export type DispatchOutcome = {
  kind: DispatchOutcomeKind;
  /** Operator-facing sentence. NEVER says work started when nothing did. */
  message: string;
};

/**
 * Classify the answer to POST /remediations/:id/schedule.
 *
 * The server tells the truth in three places: `dispatched`, `simulated` and
 * `resultKind`. A signed dry run answers 200 with all of them saying "nothing
 * was launched"; a dry run the orchestrator could not evaluate answers 503
 * DRY_RUN_UNAVAILABLE, which is a REFUSAL and not a success. Reading only the
 * 2xx is what produced "Dispatch started" over a simulation.
 */
export function dispatchOutcome(body: unknown, status: number): DispatchOutcome {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, any>;
  const unverified = b?.precheck?.unverified === true;
  const unverifiedNote = unverified
    ? " Note: host disk space is unverified (no recent agent report) — dispatched on default; check the host if the task stalls."
    : "";
  // A refusal is a refusal whatever the HTTP status a proxy handed us: the
  // body names DRY_RUN_UNAVAILABLE, and "the orchestrator could not evaluate
  // the simulation" is not a success.
  if (b.code === DRY_RUN_UNAVAILABLE_CODE) {
    const why = typeof b.error === "string" && b.error.trim() ? b.error : DRY_RUN_UNAVAILABLE_CODE;
    return { kind: "refused", message: `Dry run REFUSED — nothing was launched, nothing was simulated: ${why}.` };
  }
  if (isSimulatedDispatch(b)) {
    const via = typeof b.orchestrator === "string" && b.orchestrator ? b.orchestrator : "the orchestrator";
    return {
      kind: "simulated",
      message: `Dry run SIMULATED — no command was sent to the host (${via} answered ${status} with simulated:true / resultKind:${String(b.resultKind || "dry_run")}).`,
    };
  }
  if (b.dispatched === true) {
    return { kind: "live", message: `Dispatch started.${unverifiedNote}` };
  }
  return {
    kind: "unknown",
    message: "Dispatch response carried no dispatched/simulated flag — check the task row before assuming work is running.",
  };
}
