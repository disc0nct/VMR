import { describe, it, expect } from "vitest";
import { renderToString } from "react-dom/server";
import React from "react";

/**
 * ═══════════════════════════════════════════════════════════════════════════
 *  CROSS-BOUNDARY CONTRACT TEST — AG-002 / AG-003 remediation result shapes.
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * This is the test that was missing when the P0 wave shipped. Every other
 * frontend spec in this repo MOCKS the API, so 21 files went green while the
 * console and the server disagreed on every field of every result: a
 * device-cryptographically-verified success rendered as a grey "Unverified"
 * chip reading "the result was never verified", and a signed DRY RUN — which
 * by design never executes — was toasted as "Dispatch started."
 *
 * Verifying each side in isolation proves nothing about the boundary, so this
 * spec drives the CONSOLE with what the SERVER actually produces:
 *
 *   • `shared/remediation-contract.ts`   the one vocabulary declaration
 *   • `backend/src/lib/remediation-contract.ts`  the server's mirror — the
 *       functions the remediation ROUTE calls, so `attestationFor(...)` and
 *       `signedDryRunDispatchResponse(...)` are the real emissions, not a
 *       re-typed copy of them
 *   • `frontend/lib/remediation-contract.ts`     what the console renders
 *   • `frontend/components/remediation-proof.tsx` the DOM it produces
 *
 * Every assertion below is BEHAVIOURAL: it calls a function and reads a value
 * or a rendered string. There is not one source-substring assertion in this
 * file, because a substring test for this bug class has already shipped in
 * this campaign and passed vacuously.
 */

import * as shared from "../../shared/remediation-contract";
import * as server from "../../backend/src/lib/remediation-contract";
import { VmrError } from "../../backend/src/lib/errors";
import { duplicateTaskRefusal } from "../../backend/src/lib/remediation-dedupe";
import {
  ATTESTATION_DEVICE,
  ATTESTATION_NONE,
  ATTESTATION_OPERATOR_CLAIMED,
  CREATE_REFUSAL_CODES,
  CREATE_REFUSAL_DUPLICATE,
  CREATE_REFUSAL_NOT_REMEDIABLE,
  isOpenTaskStatus,
  OPEN_TASK_STATUSES,
  RESULT_ATTESTATIONS,
  RESULT_PROOF_EVIDENCE_FIELDS,
  asResultAttestation,
  dispatchOutcome,
  resultProofView,
  resultStatusChip,
  remediationStatusChip,
} from "./remediation-contract";
import { ResultAttestationChip, ResultProofSummary } from "../components/remediation-proof";

const html = (node: React.ReactElement) => renderToString(node);

/**
 * The bare minimum `duplicateTaskRefusal` reads: two `findFirst` calls. It is
 * a plain duck-typed parameter ("Prisma or a transaction client"), so the REAL
 * emitter can be driven from a frontend suite with no database at all.
 */
type FakeGuardDb = Parameters<typeof duplicateTaskRefusal>[0];

/**
 * A guard db that RECORDS the status filter the emitter asked for, and honours
 * it when it answers.
 *
 * A fake that returned its row unconditionally would make every "allowed"
 * assertion a statement about the fake rather than about the rule — and would
 * pass just as happily for a guard that refuses everything.
 */
function guardDb(
  openTask: { id: string; status: string; action: string } | null,
  finding: { id: string; status: string } | null,
): { db: FakeGuardDb; askedFor: string[][] } {
  const askedFor: string[][] = [];
  return {
    askedFor,
    db: {
      remediationTask: {
        findFirst: async (args: any) => {
          const wanted: readonly string[] = args?.where?.status?.in ?? [];
          askedFor.push([...wanted]);
          return openTask && wanted.includes(openTask.status) ? { ...openTask } : null;
        },
      },
      finding: { findFirst: async () => (finding ? { ...finding } : null) },
    },
  };
}

/** The full truth table of how a result can arrive, in the server's own words. */
const ARRIVALS = [
  { deviceProven: true, deviceIdentity: true },
  { deviceProven: true, deviceIdentity: false },
  { deviceProven: false, deviceIdentity: true },
  { deviceProven: false, deviceIdentity: false },
] as const;

describe("contract: the server mirror and the shared declaration agree", () => {
  it("RESULT_ATTESTATIONS is the same closed vocabulary on both sides", () => {
    expect([...server.RESULT_ATTESTATIONS]).toEqual([...shared.RESULT_ATTESTATIONS]);
    expect([...RESULT_ATTESTATIONS]).toEqual([...shared.RESULT_ATTESTATIONS]);
  });

  it("OPEN_TASK_STATUSES is the same open-task class on all three sides", () => {
    // The console's remediation-eligibility rule asks "is there already work in
    // flight for this finding?" by asking this list. If the server mirror and
    // the shared declaration drift, the console starts answering the server's
    // DUPLICATE_OPEN_TASK question with a DIFFERENT set of states - silently,
    // because both lists are four plausible-looking status strings.
    expect([...server.OPEN_TASK_STATUSES]).toEqual([...shared.OPEN_TASK_STATUSES]);
    expect([...OPEN_TASK_STATUSES]).toEqual([...shared.OPEN_TASK_STATUSES]);
    // A non-vacuity floor: an emptied list would satisfy the three
    // set-comparisons above.
    expect(OPEN_TASK_STATUSES.length).toBeGreaterThan(0);
  });

  it("the open-task predicate agrees on both sides, for every task status there is", () => {
    // Every status the server can put on a task, plus a junk value: the two
    // implementations must classify identically, not merely hold equal arrays.
    const everyStatus = [
      "pending_approval", "scheduled", "dispatched", "executing",
      "success", "failed", "rejected", "cancelled", "rolled_back", "verified", "", "nonsense",
    ];
    for (const status of everyStatus) {
      expect(server.isOpenTaskStatus(status), `server classification of ${status}`).toBe(isOpenTaskStatus(status));
    }
    // And the class is what the server's own guard means by "open".
    expect(isOpenTaskStatus("pending_approval")).toBe(true);
    expect(isOpenTaskStatus("success")).toBe(false);
    expect(isOpenTaskStatus(undefined)).toBe(false);
  });

  it("the dry-run refusal code, message and status agree", () => {
    expect(server.DRY_RUN_UNAVAILABLE_CODE).toBe(shared.DRY_RUN_UNAVAILABLE_CODE);
    expect(server.DRY_RUN_UNAVAILABLE_ERROR).toBe(shared.DRY_RUN_UNAVAILABLE_ERROR);
    expect(server.DRY_RUN_UNAVAILABLE_STATUS).toBe(shared.DRY_RUN_UNAVAILABLE_STATUS);
  });

  it("the dry-run response field list and the proof-evidence field list agree", () => {
    expect([...server.SIGNED_DRY_RUN_RESPONSE_FIELDS]).toEqual([...shared.SIGNED_DRY_RUN_RESPONSE_FIELDS]);
    expect([...server.RESULT_PROOF_EVIDENCE_FIELDS]).toEqual([...shared.RESULT_PROOF_EVIDENCE_FIELDS]);
    expect([...server.DISPATCH_RESULT_KINDS]).toEqual([...shared.DISPATCH_RESULT_KINDS]);
  });

  it("both sides derive the SAME attestation for every arrival (truth table)", () => {
    for (const arrival of ARRIVALS) {
      expect(server.attestationFor(arrival)).toBe(shared.attestationFor(arrival));
    }
  });
});

describe("contract: the refused create (FE-002) is ONE vocabulary, on both sides", () => {
  it("the two refusal codes are the shared declaration, and the mirror and the console agree", () => {
    // These two strings were literals in four files (the server emitter, the
    // server's `ErrorCode` taxonomy, and two console modules) with nothing that
    // could fail if one side renamed. They are one declaration now, and this is
    // the comparison that would have caught it.
    expect(shared.CREATE_REFUSAL_CODES).toEqual(["DUPLICATE_OPEN_TASK", "FINDING_NOT_REMEDIABLE"]);
    expect([...server.CREATE_REFUSAL_CODES]).toEqual([...shared.CREATE_REFUSAL_CODES]);
    expect([...CREATE_REFUSAL_CODES]).toEqual([...shared.CREATE_REFUSAL_CODES]);
    // Spelled, not merely aliased: the console's two names are the shared two.
    expect(CREATE_REFUSAL_DUPLICATE).toBe(shared.CREATE_REFUSAL_DUPLICATE);
    expect(CREATE_REFUSAL_NOT_REMEDIABLE).toBe(shared.CREATE_REFUSAL_NOT_REMEDIABLE);
  });

  it("the REAL emitter answers an open task and a terminal finding with those codes", async () => {
    // Not a comparison of two constants: this calls
    // `backend/src/lib/remediation-dedupe.ts`'s own `duplicateTaskRefusal`, so
    // what is asserted is the refusal the server actually returns. Change the
    // code it constructs and this goes red.
    const live = guardDb({ id: "task_a", status: "pending_approval", action: "pkg_update" }, null);
    const duplicate = await duplicateTaskRefusal(live.db, "f_1");
    expect(duplicate?.body.code).toBe(CREATE_REFUSAL_DUPLICATE);
    // The status is a LITERAL 409 on purpose. Reading it back out of
    // `VmrError.CODE_STATUS[code]` here would be a tautology — the emitter
    // builds the error from the code and the constructor derives the status from
    // the same table, so `X === X` would pass, and a WRONG hardcoded status in
    // the emitter would pass with it. The literal catches that; the taxonomy
    // lookup beside it catches the other direction (a code that has left the
    // taxonomy, whose status would come back undefined).
    expect(duplicate?.status).toBe(409);
    expect(VmrError.CODE_STATUS[CREATE_REFUSAL_DUPLICATE]).toBe(409);
    expect(duplicate?.body.details).toMatchObject({ findingId: "f_1" });

    for (const terminal of ["dismissed", "false_positive", "risk_accepted", "verified_fixed"]) {
      const closed = await duplicateTaskRefusal(guardDb(null, { id: "f_2", status: terminal }).db, "f_2");
      expect(closed?.body.code, terminal).toBe(CREATE_REFUSAL_NOT_REMEDIABLE);
      expect(closed?.status, terminal).toBe(409);
    }
  });

  it("the same rule still ALLOWS the two legitimate re-runs, so the refusals above are not vacuous", async () => {
    // A negative claim needs its positive control: if the guard refused
    // everything, the two tests above would still be green.
    expect(await duplicateTaskRefusal(guardDb(null, { id: "f_3", status: "open" }).db, "f_3")).toBeNull();

    // A `failed` task is not an open one, so a re-run after a failure is legal.
    // It is legal because of WHICH statuses the emitter asked for — and that
    // filter is the shared open-task class, not a private list restated here.
    const settled = guardDb({ id: "t_done", status: "failed", action: "pkg_update" }, { id: "f_4", status: "open" });
    expect(await duplicateTaskRefusal(settled.db, "f_4")).toBeNull();
    expect(settled.askedFor).toEqual([[...shared.OPEN_TASK_STATUSES]]);

    // The same query shape, same row set, one status that IS open: refused. So
    // the two results above are the rule's answer, not the fake's.
    const running = guardDb({ id: "t_live", status: "executing", action: "pkg_update" }, null);
    expect((await duplicateTaskRefusal(running.db, "f_5"))?.body.code).toBe(CREATE_REFUSAL_DUPLICATE);

    // A task with no finding at all (a device-level run_scan) has nothing to
    // duplicate, and must keep being served.
    expect(await duplicateTaskRefusal(guardDb(null, null).db, null)).toBeNull();
  });
});

describe("contract: the console renders what the server actually records (N01)", () => {
  it("the server's derivation is a member of the shared vocabulary — for every arrival", () => {
    for (const arrival of ARRIVALS) {
      const emitted = server.attestationFor(arrival);
      expect(RESULT_ATTESTATIONS).toContain(emitted);
      // …and the console is able to name it back without a translation table
      // that can fall out of date.
      expect(asResultAttestation(emitted)).toBe(emitted);
      expect(resultProofView({ attestation: emitted }).attestation).toBe(emitted);
    }
  });

  it("a device-signed, proof-verified success is NEVER labelled 'Unverified'", () => {
    // THE P0. `attestationFor({deviceProven: true, …})` is what the route
    // writes into resultJson when it verified an Ed25519 result proof against
    // the enrolled key and recorded a CommandResultReceipt.
    const emitted = server.attestationFor({ deviceProven: true, deviceIdentity: true });
    expect(emitted).toBe(ATTESTATION_DEVICE);
    const chip = resultStatusChip({ status: "success", statusLabel: "Succeeded", resultJson: { attestation: emitted } });
    expect(chip.label).not.toBe("Unverified");
    expect(`${chip.label} ${chip.tip ?? ""}`).not.toMatch(/never verified/i);
    expect(html(React.createElement(ResultAttestationChip, { chip }))).not.toMatch(/Unverified/);
    expect(html(React.createElement(ResultAttestationChip, { chip }))).not.toMatch(/never verified/i);
  });

  it("a finding-less success is COMPLETED, not a dead-end Pending verify", () => {
    // run_scan / snapshot_create / precheck have no finding: the Verify action
    // is unavailable, so the device-attested "Pending verify" label would read
    // as unfinished forever. The row must say what is true.
    const noTarget = remediationStatusChip({
      status: "success", statusLabel: "Succeeded", resultJson: { attestation: ATTESTATION_DEVICE }, verifyTarget: false,
    });
    expect(noTarget.label).toBe("Completed");
    expect(noTarget.color).toBe("success");
    expect(noTarget.tip).toMatch(/nothing to verify/i);

    // A verifiable success keeps the attestation vocabulary unchanged.
    const verifiable = remediationStatusChip({
      status: "success", statusLabel: "Succeeded", resultJson: { attestation: ATTESTATION_DEVICE }, verifyTarget: true,
    });
    expect(verifiable.label).toBe(resultStatusChip({ status: "success", statusLabel: "Succeeded", resultJson: { attestation: ATTESTATION_DEVICE } }).label);
  });

  it("a device-verified result and an operator-claimed one are DISTINGUISHED", () => {
    const labels = RESULT_ATTESTATIONS.map(
      (a) => resultStatusChip({ status: "success", statusLabel: "Succeeded", resultJson: { attestation: a } }).label,
    );
    // Three provenance facts, three different renderings. Collapsing them is
    // the defect: "no proof was ever produced" and "a human typed this" are
    // different events with different consequences.
    expect(new Set(labels).size).toBe(RESULT_ATTESTATIONS.length);
    // Only the unsigned/absent case may carry the "Unverified" wording.
    const unverified = labels.filter((l) => l === "Unverified");
    expect(unverified).toHaveLength(1);
    expect(unverified[0]).toBe(
      resultStatusChip({ status: "success", statusLabel: "Succeeded", resultJson: { attestation: ATTESTATION_NONE } }).label,
    );
  });

  it("an operator-claimed success does not render as device evidence", () => {
    const emitted = server.attestationFor({ deviceProven: false, deviceIdentity: false });
    expect(emitted).toBe(ATTESTATION_OPERATOR_CLAIMED);
    const chip = resultStatusChip({ status: "success", statusLabel: "Succeeded", resultJson: { attestation: emitted } });
    const rendered = html(React.createElement(ResultAttestationChip, { chip }));
    expect(rendered).not.toMatch(/device-signed|device signed|verified by the device/i);
    expect(resultProofView({ attestation: emitted }).deviceSigned).toBe(false);
  });

  it("an unsigned device report is not silently upgraded to device evidence", () => {
    const emitted = server.attestationFor({ deviceProven: false, deviceIdentity: true });
    expect(emitted).toBe(ATTESTATION_NONE);
    expect(resultProofView({ attestation: emitted }).deviceSigned).toBe(false);
    const chip = resultStatusChip({ status: "success", statusLabel: "Succeeded", resultJson: { attestation: emitted } });
    expect(`${chip.label} ${chip.tip ?? ""}`).not.toMatch(/device-signed|verified by the device/i);
  });

  it("the RETIRED 'agent'/'server' vocabulary is not accepted as device evidence", () => {
    // The server no longer emits these (the server-signed fallback is the hole
    // AG-003 closed). A legacy row that still carries one must read as "no
    // recognised provenance", never as a verified device proof.
    for (const retired of ["agent", "server", "", "DEVICE"]) {
      expect(asResultAttestation(retired)).toBeNull();
      expect(resultProofView({ attestation: retired }).deviceSigned).toBe(false);
    }
  });

  it("a verified task keeps its success look regardless of provenance", () => {
    const chip = resultStatusChip({ status: "verified_fixed", statusLabel: "Verified fixed", resultJson: null });
    expect(chip.color).toBe("success");
    expect(chip.label).toBe("Verified fixed");
  });
});

describe("contract: a dispatch response is read as what it DID (N02)", () => {
  const awxExtra = { awx: { jobId: null, stub: true, url: null }, playbook: "apt.yml", limit: "web-01" };

  it("a signed dry run answers with the shape the shared contract declares", () => {
    const body = server.signedDryRunDispatchResponse({ task: { id: "t1" }, extra: awxExtra });
    for (const field of shared.SIGNED_DRY_RUN_RESPONSE_FIELDS) {
      expect(body, `missing ${field}`).toHaveProperty(field);
    }
    // Nothing was launched: three independent flags say so, and there is no
    // AWX job to wait for.
    expect(body.dispatched).toBe(false);
    expect(body.simulated).toBe(true);
    expect(body.resultKind).toBe("dry_run");
    expect((body.awx as any).jobId).toBeNull();
  });

  it("a signed dry run is reported as SIMULATED, never as a live dispatch", () => {
    const body = server.signedDryRunDispatchResponse({ task: { id: "t1" }, extra: awxExtra });
    const out = dispatchOutcome(body, 200);
    expect(out.kind).toBe("simulated");
    expect(out.message).toMatch(/SIMULATED/i);
    expect(out.message).not.toMatch(/Dispatch started/i);
  });

  it("a dry run the orchestrator could not evaluate is a REFUSAL, not a success toast", () => {
    const body = server.dryRunUnavailableResponse();
    expect(body.code).toBe(shared.DRY_RUN_UNAVAILABLE_CODE);
    expect(body.simulated).toBe(true); // still nothing launched
    const out = dispatchOutcome(body, server.DRY_RUN_UNAVAILABLE_STATUS);
    expect(out.kind).toBe("refused");
    expect(out.message).not.toMatch(/Dispatch started/i);
    expect(out.message).not.toMatch(/SIMULATED(?!.*nothing)/i); // it never simulated either
    expect(out.message).toMatch(/nothing was launched/i);
  });

  it("a refusal is recognised from the code alone, whatever the status was", () => {
    // A proxy that mangles 503 into a 200 must not turn a refusal into a
    // success: the body says DRY_RUN_UNAVAILABLE and that is what counts.
    const body = server.dryRunUnavailableResponse();
    expect(dispatchOutcome(body, 200).kind).toBe("refused");
  });

  it("the agent path reports a signed dry run as simulated and a live one as dispatched", () => {
    const dry = server.agentDispatchResponse({ task: { id: "t2" }, signedDryRun: true });
    expect(dry.resultKind).toBe("dry_run");
    expect(dispatchOutcome(dry, 200).kind).toBe("simulated");
    expect(dispatchOutcome(dry, 200).message).not.toMatch(/Dispatch started/i);

    const live = server.agentDispatchResponse({ task: { id: "t2" }, signedDryRun: false });
    expect(live.resultKind).toBe("execution");
    expect(dispatchOutcome(live, 200).kind).toBe("live");
    expect(dispatchOutcome(live, 200).message).toMatch(/Dispatch started/);
  });

  it("a live AWX dispatch (dispatched:true, simulated:false) is a live dispatch", () => {
    const live = { task: { id: "t3" }, dispatched: true, simulated: false, orchestrator: "awx", awx: { jobId: 42 } };
    expect(dispatchOutcome(live, 200).kind).toBe("live");
  });

  it("the AWX agent-fallback path is still a live dispatch", () => {
    const fallback = { task: { id: "t4" }, dispatched: true, orchestrator: "agent-fallback", awxError: "connect ECONNREFUSED" };
    const out = dispatchOutcome(fallback, 200);
    expect(out.kind).toBe("live");
    expect(out.message).toMatch(/Dispatch started/);
  });

  it("a response with no dispatch flags is reported as unknown, never as 'Dispatch started'", () => {
    expect(dispatchOutcome({}, 200).kind).toBe("unknown");
    expect(dispatchOutcome(undefined, 200).kind).toBe("unknown");
    expect(dispatchOutcome({}, 200).message).not.toMatch(/Dispatch started/i);
  });

  it("the live-dispatch precheck warning survives the refactor", () => {
    const out = dispatchOutcome({ dispatched: true, simulated: false, precheck: { unverified: true } }, 200);
    expect(out.kind).toBe("live");
    expect(out.message).toMatch(/disk space is unverified/);
  });
});

describe("contract: the P0 result proof is actually surfaced (N03)", () => {
  it("the console reads every field of RESULT_PROOF_EVIDENCE_FIELDS", () => {
    // Each of the three fields must change what the console SAYS when it
    // changes — a field that is read nowhere is a control nobody can audit.
    const base = { attestation: ATTESTATION_DEVICE, resultReceiptId: "rcpt_base", proofVerifiedAt: "2026-09-25T00:00:00.000Z" };
    for (const field of RESULT_PROOF_EVIDENCE_FIELDS) {
      const mutated = { ...base, [field]: field === "attestation" ? ATTESTATION_OPERATOR_CLAIMED : "MUTATED" };
      const a = html(React.createElement(ResultProofSummary, { resultJson: base }));
      const b = html(React.createElement(ResultProofSummary, { resultJson: mutated }));
      expect(a, `${field} is not surfaced`).not.toBe("");
      expect(b, `${field} mutation did not change the console`).not.toBe(a);
    }
  });

  it("a verified device receipt is rendered with its receipt id and verification instant", () => {
    const view = resultProofView({
      attestation: server.attestationFor({ deviceProven: true, deviceIdentity: true }),
      resultReceiptId: "rcpt_9f3c",
      proofVerifiedAt: "2026-09-25T12:34:56.000Z",
    });
    expect(view.deviceSigned).toBe(true);
    expect(view.receiptId).toBe("rcpt_9f3c");
    const rendered = html(React.createElement(ResultProofSummary, { resultJson: { attestation: "device", resultReceiptId: "rcpt_9f3c", proofVerifiedAt: "2026-09-25T12:34:56.000Z" } }));
    expect(rendered).toContain("rcpt_9f3c");
    expect(rendered).toContain("2026-09-25T12:34:56.000Z");
  });

  it("an operator post is rendered as a claim, never as a verified receipt", () => {
    const rendered = html(
      React.createElement(ResultProofSummary, {
        resultJson: { attestation: server.attestationFor({ deviceProven: false, deviceIdentity: false }) },
      }),
    );
    expect(rendered).toMatch(/operator-claimed|Operator-claimed/i);
    expect(rendered).not.toMatch(/verified by the server/i);
  });

  it("a result with no attestation at all says so instead of implying a proof", () => {
    const view = resultProofView({ stdout: "upgraded", exitCode: 0 });
    expect(view.attestation).toBeNull();
    expect(view.deviceSigned).toBe(false);
    expect(view.receiptId).toBeNull();
    const rendered = html(React.createElement(ResultProofSummary, { resultJson: { stdout: "upgraded", exitCode: 0 } }));
    expect(rendered).toMatch(/No provenance recorded/i);
  });

  it("a device-signed proof with no receipt id is reported as incomplete, not as a receipt", () => {
    const view = resultProofView({ attestation: ATTESTATION_DEVICE });
    expect(view.deviceSigned).toBe(true);
    expect(view.receiptId).toBeNull();
    expect(view.summary).toMatch(/no result receipt id/i);
  });

  it("the proof surface survives a JSON-encoded resultJson (sqlite stores a string)", () => {
    const stored = JSON.stringify({ attestation: "device", resultReceiptId: "rcpt_str", proofVerifiedAt: "2026-09-25T00:00:00.000Z" });
    const parsed = JSON.parse(stored);
    expect(resultProofView(parsed).receiptId).toBe("rcpt_str");
    expect(html(React.createElement(ResultProofSummary, { resultJson: parsed }))).toContain("rcpt_str");
  });
});
