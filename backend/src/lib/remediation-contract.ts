/**
 * AG-002/AG-003 — SERVER mirror of `shared/remediation-contract.ts`.
 *
 * The backend cannot import `shared/` (its tsconfig pins `rootDir: "src"`, and
 * a sibling-workspace import would fall outside `outDir`), so the vocabulary is
 * mirrored here exactly as `lib/result-proof.ts` and `lib/command-envelope.ts`
 * mirror their `shared/` originals. The mirror is only safe while it agrees
 * with the original, so `frontend/lib/remediation-contract.test.ts` (contract
 * test) asserts the two are identical AND drives the console with the values
 * THIS file produces — change one without the other and the build goes red.
 *
 * The remediation route derives every attestation and every dispatch/dry-run
 * response body from the functions below, so what the contract test feeds the
 * console is what the route actually emits.
 */

export const REMEDIATION_CONTRACT_VERSION = 1 as const;

export const DISPATCH_RESULT_KINDS = ["execution", "dry_run"] as const;
export type DispatchResultKind = (typeof DISPATCH_RESULT_KINDS)[number];

export const RESULT_ATTESTATIONS = ["device", "none", "operator-claimed"] as const;
export type ResultAttestation = (typeof RESULT_ATTESTATIONS)[number];

export const ATTESTATION_DEVICE = "device" as const;
export const ATTESTATION_NONE = "none" as const;
export const ATTESTATION_OPERATOR_CLAIMED = "operator-claimed" as const;

/** The one attestation derivation. `device` requires a VERIFIED proof. */
export function attestationFor(input: { deviceProven: boolean; deviceIdentity: boolean }): ResultAttestation {
  if (input.deviceProven) return ATTESTATION_DEVICE;
  return input.deviceIdentity ? ATTESTATION_NONE : ATTESTATION_OPERATOR_CLAIMED;
}

export const DRY_RUN_UNAVAILABLE_CODE = "DRY_RUN_UNAVAILABLE";
export const DRY_RUN_UNAVAILABLE_ERROR = "Signed dry run could not be evaluated - nothing was launched";
export const DRY_RUN_UNAVAILABLE_STATUS = 503;

export const SIGNED_DRY_RUN_RESPONSE_FIELDS = [
  "task",
  "dispatched",
  "simulated",
  "dryRun",
  "resultKind",
  "exitCode",
  "orchestrator",
] as const;

export const DRY_RUN_ORCHESTRATOR = "awx" as const;
export const DRY_RUN_AWX_JOB_ID = null;

export const RESULT_PROOF_EVIDENCE_FIELDS = ["attestation", "resultReceiptId", "proofVerifiedAt"] as const;
export const RESULT_PROOF_FIELD = "resultProof" as const;

/**
 * SERVER MIRROR of `shared/remediation-contract.ts`'s `OPEN_TASK_STATUSES` —
 * the states that mean work is queued or running for a finding.
 *
 * It is MIRRORED (not imported) for the reason at the top of this file: the
 * backend's tsconfig pins `rootDir: "src"`, so a `../../../shared/` import
 * falls outside `outDir`. The mirror is only safe while it agrees, so
 * `frontend/lib/remediation-contract.contract.test.ts` set-compares the two —
 * a literal added on one side only turns the build red.
 *
 * `lib/remediation-dedupe.ts` re-exports this, so every existing backend
 * importer keeps working against the shared vocabulary's server half.
 */
export const OPEN_TASK_STATUSES = ["pending_approval", "scheduled", "dispatched", "executing"] as const;
export type OpenTaskStatus = (typeof OPEN_TASK_STATUSES)[number];

/** True for a task status in the open class. */
export function isOpenTaskStatus(status: unknown): boolean {
  return (OPEN_TASK_STATUSES as readonly string[]).includes(String(status));
}

/**
 * SERVER MIRROR of `shared/remediation-contract.ts`'s `CREATE_REFUSAL_*` — the
 * two codes a refused remediation create answers with.
 *
 * Mirrored for the reason at the top of this file. `lib/remediation-dedupe.ts`
 * used to spell both strings itself, which put a fourth literal in the
 * repository for two codes the console also had to spell; it now derives them
 * from HERE, so the emitter and the console read one declaration each from the
 * same two files.
 *
 * `frontend/lib/remediation-contract.contract.test.ts` set-compares these three
 * against the shared declaration AND drives the real emitter, so a rename on
 * either side is a red build rather than a console that quietly stops naming
 * the open task.
 *
 * The status is not mirrored: `VmrError.CODE_STATUS` owns it, and the emitter
 * reads the status off the `VmrError` it constructs.
 */
export const CREATE_REFUSAL_DUPLICATE = "DUPLICATE_OPEN_TASK" as const;
export const CREATE_REFUSAL_NOT_REMEDIABLE = "FINDING_NOT_REMEDIABLE" as const;
export const CREATE_REFUSAL_CODES = [CREATE_REFUSAL_DUPLICATE, CREATE_REFUSAL_NOT_REMEDIABLE] as const;

/**
 * The body a SIGNED DRY RUN answers 200 with. `dispatched:false` +
 * `simulated:true` + `resultKind:'dry_run'` + `awx.jobId:null`: a simulation
 * that cannot be mistaken for a launch, even by a caller that only reads
 * `task`. Never falls back to an agent command — simulating through AWX must
 * not become running it on the agent.
 */
export function signedDryRunDispatchResponse<T, E extends Record<string, unknown> = Record<string, never>>(input: {
  task: T;
  exitCode?: number;
  orchestrator?: string;
  extra?: E;
}): { task: T; dispatched: false; simulated: true; dryRun: true; resultKind: "dry_run"; exitCode: number; orchestrator: string } & E {
  const { task, exitCode = 0, orchestrator = DRY_RUN_ORCHESTRATOR, extra } = input;
  return { task, dispatched: false, simulated: true, dryRun: true, resultKind: "dry_run", exitCode, orchestrator, ...(extra || ({} as E)) } as { task: T; dispatched: false; simulated: true; dryRun: true; resultKind: "dry_run"; exitCode: number; orchestrator: string } & E;
}

/** The body a dry run that could not be evaluated answers 503 with. */
export function dryRunUnavailableResponse() {
  return {
    error: DRY_RUN_UNAVAILABLE_ERROR,
    code: DRY_RUN_UNAVAILABLE_CODE,
    simulated: true as const,
    dryRun: true as const,
    resultKind: "dry_run" as const,
  };
}

/**
 * The agent-path dispatch body. A signed dry run on the agent path still puts
 * the ENVELOPE on the wire (that is what the device answers with), so `dryRun`
 * there is the envelope's signed field and `simulated` says what the device
 * did with it — both are reported verbatim rather than collapsed.
 */
export function agentDispatchResponse<T, E extends Record<string, unknown> = Record<string, never>>(input: {
  task: T;
  signedDryRun: boolean;
  orchestrator?: string;
  extra?: E;
}) {
  const { task, signedDryRun, orchestrator = "agent", extra } = input;
  return {
    task,
    dispatched: true as const,
    simulated: signedDryRun,
    dryRun: signedDryRun,
    resultKind: signedDryRun ? ("dry_run" as const) : ("execution" as const),
    orchestrator,
    ...(extra || ({} as E)),
  };
}
