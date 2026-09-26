import type { EvidenceDiffProps } from "../components/evidence-diff";

/**
 * The ONE derivation from a stored evidence record to the props
 * `<EvidenceDiff>` renders. FE-001.
 *
 * Why this file exists. Two surfaces read the same server record —
 * `GET /reports/evidence/:deviceId/:findingId/diff` answers
 * `{ evidence: <diff.json> }` — and each one restated the prop mapping in
 * its own JSX. The Findings queue (the primary triage surface) passed
 * THREE of the fifteen props, so `hashValid` fell through to the
 * component's `hashValid ?? false` and every evidence modal rendered a
 * hardcoded vermilion "NOT FIXED" badge over a record the server had
 * marked `verified: true`, while the device page — same record, full
 * mapping — rendered "FIXED". Two surfaces, identical data, opposite
 * conclusions.
 *
 * The attestation vocabulary drift (backend emitted `device`, the console
 * checked `agent`) shipped from exactly this cause: a response shape held
 * in two places. The remedy is not "be careful", it is one derivation
 * both call sites import. `widgets.tsx` is the third reader and already
 * delegates here; adding a fourth caller must go through
 * `evidenceDiffProps`, never a fresh inline mapping.
 *
 * The record shape the server writes is `backend/src/modules/report/
 * evidence.ts` (`storeEvidence`): deviceId, findingId, taskId, action,
 * preHash, postHash, changed, verified, verifiedReason,
 * resultKeyFingerprint, attestationSig, claimedAttestationSig, createdAt,
 * preJson, postJson. `pre|post|hashValid|method|verifiedAt` are read as
 * legacy aliases so an older on-disk record still renders.
 */
export type EvidenceRecord = Record<string, any> | null | undefined;

/** First value that is neither undefined, null nor empty string. */
function pick(...vals: unknown[]): any {
  for (const v of vals) {
    if (v !== undefined && v !== null && v !== "") return v;
  }
  return undefined;
}

/**
 * The fields that make a record worth RENDERING.
 *
 * This used to be an inline `preJson || pre || postJson || post ||
 * prePath || postPath || preHash || postHash` in the findings page, which
 * counted only diff CONTENT and threw away every field that carries the
 * VERDICT (`verified`, `changed`) or the provenance (`taskId`, `method`,
 * `verifiedAt`). A record that said "verified" with nothing to compare
 * was therefore reported as "No evidence recorded yet — run a
 * remediation", which is the worst possible answer: it tells the operator
 * to re-run work that already ran and already verified.
 */
export const EVIDENCE_RECORD_FIELDS = [
  // diff content
  "preJson", "pre", "postJson", "post", "prePath", "postPath", "preHash", "postHash",
  // recorded verdict — a record that only carries these is STILL a record
  "verified", "hashValid", "changed", "verifiedReason", "verifiedAt",
  // provenance / attribution
  "taskId", "method", "action", "createdAt", "resultKeyFingerprint",
] as const;

/**
 * True when the server actually stored a diff for this finding.
 *
 * A caller decides between "show the diff" and "nothing has been recorded
 * here yet" with this and NOTHING else — never with its own
 * content-only expression.
 */
export function hasEvidenceRecord(ev: unknown): boolean {
  if (!ev || typeof ev !== "object") return false;
  const rec = ev as Record<string, unknown>;
  return EVIDENCE_RECORD_FIELDS.some((f) => {
    const v = rec[f];
    return v !== undefined && v !== null && v !== "";
  });
}

/**
 * The recorded verification verdict, as the ONLY three states.
 *
 * `undefined` means the record says NOTHING about verification and must
 * not be reported as a negative result — the bug `evidence-diff.tsx`'s
 * `hashValid ?? false` had baked in for every caller that omitted the
 * prop.
 */
export type EvidenceVerdict = "fixed" | "not-fixed" | "unknown";

/**
 * The verdict a recorded boolean carries — and nothing else.
 *
 * `undefined` is a REAL third state, not a missing value: the record says
 * nothing about verification and must not be reported as a negative result.
 * `evidence-diff.tsx` renders this function's output; it does not restate
 * the mapping, for the same reason this file exists at all.
 */
export function verdictForFlag(flag: boolean | null | undefined): EvidenceVerdict {
  if (flag === true) return "fixed";
  if (flag === false) return "not-fixed";
  return "unknown";
}

/** The verdict a record carries: `verified`, else its legacy `hashValid`. */
export function evidenceVerdict(ev: EvidenceRecord): EvidenceVerdict {
  const rec = (ev && typeof ev === "object" ? ev : {}) as Record<string, any>;
  return verdictForFlag(rec.verified ?? rec.hashValid);
}

/**
 * Map a stored evidence record to `<EvidenceDiff>` props.
 *
 * `opts.hostname` is the CALLER's own name for the host (the findings
 * queue has a device-name map; the device page has the row) and wins over
 * anything inside the record, so the "still runs the vulnerable version"
 * banner can name the machine instead of saying "this host".
 */
export function evidenceDiffProps(
  ev: EvidenceRecord,
  opts: { hostname?: unknown; taskId?: unknown } = {},
): EvidenceDiffProps {
  const rec = (ev && typeof ev === "object" ? ev : {}) as Record<string, any>;
  return {
    // The server records a SHA over each side, not a path; the component
    // only shortens and reveals it, so the slot is the same one.
    prePath: pick(rec.preHash, rec.prePath),
    postPath: pick(rec.postHash, rec.postPath),
    preJson: pick(rec.preJson, rec.pre),
    postJson: pick(rec.postJson, rec.post),
    // `claimedAttestationSig` is deliberately NOT read: the server labels
    // it as a caller's unverified claim, and showing it in the
    // "Attestation:" slot would assert a proof that does not exist.
    attestationSig: pick(rec.attestationSig, rec.attestation),
    // `undefined` (not `false`) when the record carries no verdict — the
    // component renders that as "no result recorded", never "NOT FIXED".
    hashValid: rec.verified ?? rec.hashValid,
    // The server's own account of the verdict. It writes this field
    // specifically so a reader does not have to infer provenance from the
    // shape of a signature string; dropping it left the component inventing
    // a host-level conclusion ("still runs the vulnerable version") for rows
    // whose recorded reason is about the platform's own bookkeeping — a
    // proof naming a command nonce the store never issued never got as far
    // as looking at the host.
    verifiedReason: pick(rec.verifiedReason, rec.verificationReason, rec.reason),
    taskId: pick(opts.taskId, rec.taskId),
    hostname: pick(opts.hostname, rec.hostname, rec.deviceHostname),
  };
}
