import { describe, it, expect, vi, afterEach } from "vitest";
import { submitRemediationTask } from "./remediation-actions";
import {
  createRefusal,
  CREATE_REFUSAL_CODES,
  CREATE_REFUSAL_DUPLICATE,
  CREATE_REFUSAL_NOT_REMEDIABLE,
} from "../lib/remediation-contract";

/**
 * FE-002, console half - the refusal has to be RENDERABLE.
 *
 * A frontend spec mocks the API, so this file cannot prove the server
 * refuses (`tests/fe002-remediation-dedupe.test.ts` does that against real
 * backend behaviour). What it can prove, and what is its own class of
 * failure, is that the refusal the server sends reaches the operator as a
 * sentence that names the thing to act on instead of a bare "409 Conflict".
 * These bodies are COPIED from what `backend/src/lib/remediation-dedupe.ts`
 * emits; the code strings come from the shared contract, not from literals.
 */

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const finding = {
  id: "f_1",
  deviceId: "d1",
  vulnerability: { cveId: "CVE-2024-3094", fixedVersion: "3.0.14" },
  evidenceJson: { software: { name: "openssl", version: "3.0.2", vendor: "debian" } },
};

/** Answer the next POST /remediations with this status + body. */
function refuseWith(status: number, body: any) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => ({
      ok: false,
      status,
      statusText: status === 409 ? "Conflict" : "Error",
      json: async () => body,
    }) as any)
  );
}

describe("createRefusal - classifying a refused create", () => {
  it("reads a DUPLICATE_OPEN_TASK body and names the open task", () => {
    const r = createRefusal(
      {
        error: "A remediation task for this finding is already waiting for approval (task_a) - approve or cancel it instead of queueing a second one, or two patch attempts will run against the host.",
        code: CREATE_REFUSAL_DUPLICATE,
        details: {
          findingId: "f_1",
          existingTask: { id: "task_a", status: "pending_approval", action: "pkg_update" },
        },
      },
      409
    );
    expect(r.kind).toBe("duplicate");
    expect(r.existingTaskId).toBe("task_a");
    expect(r.existingTaskStatus).toBe("pending_approval");
    expect(r.findingStatus).toBeNull();
    expect(r.message).toContain("task_a");
    expect(r.message).toContain("two patch attempts");
  });

  it("reads a FINDING_NOT_REMEDIABLE body and names the terminal state", () => {
    const r = createRefusal(
      {
        error: "This finding was dismissed - that is a terminal operator decision, so no remediation task will be queued for it.",
        code: CREATE_REFUSAL_NOT_REMEDIABLE,
        details: { findingId: "f_1", findingStatus: "dismissed", operatorClosed: true },
      },
      409
    );
    expect(r.kind).toBe("not-remediable");
    expect(r.findingStatus).toBe("dismissed");
    expect(r.existingTaskId).toBeNull();
    expect(r.message).toContain("dismissed");
  });

  it("never claims a task was created, whatever the status", () => {
    // A proxy that rewrites 409 to 500, or a server that sends no body at
    // all, must still produce a refusal - never the success sentence
    // `submitRemediationTask` returns on a 201.
    const SUCCESS = "Remediation task created for";
    for (const [status, body] of [
      [409, {}],
      [500, {}],
      [409, null],
      [403, { code: "FORBIDDEN" }],
    ] as const) {
      const r = createRefusal(body, status);
      expect(r.kind).toBe("other");
      expect(r.message).toMatch(/refused|forbidden/i);
      expect(r.message).not.toContain(SUCCESS);
      expect(r.existingTaskId).toBeNull();
    }
  });

  it("knows exactly two refusal codes, and they are the server's", () => {
    // A drift alarm in the client direction: adding a code server-side must
    // make this file fail rather than fall through to a generic message.
    expect([...CREATE_REFUSAL_CODES]).toEqual(["DUPLICATE_OPEN_TASK", "FINDING_NOT_REMEDIABLE"]);
  });
});

describe("submitRemediationTask - a refusal reaches the operator as a reason", () => {
  it("throws the server's sentence and carries the open task id", async () => {
    refuseWith(409, {
      error: "A remediation task for this finding is already scheduled (task_zz) - approve or cancel it instead of queueing a second one, or two patch attempts will run against the host.",
      code: CREATE_REFUSAL_DUPLICATE,
      details: { findingId: "f_1", existingTask: { id: "task_zz", status: "scheduled", action: "pkg_update" } },
    });
    let thrown: any = null;
    await submitRemediationTask(finding).catch((e) => { thrown = e; });
    expect(thrown).toBeTruthy();
    // What every call site renders into the operator's toast.
    expect(thrown.message).toContain("task_zz");
    expect(thrown.message).not.toMatch(/^409/);
    expect(thrown.refusal.kind).toBe("duplicate");
    expect(thrown.refusal.existingTaskId).toBe("task_zz");
  });

  it("a terminal finding says so instead of reporting a generic failure", async () => {
    refuseWith(409, {
      error: "This finding is already verified fixed - re-running a remediation on it would patch a host for a fix that is already proven.",
      code: CREATE_REFUSAL_NOT_REMEDIABLE,
      details: { findingId: "f_1", findingStatus: "verified_fixed" },
    });
    let thrown: any = null;
    await submitRemediationTask(finding).catch((e) => { thrown = e; });
    expect(thrown.refusal.kind).toBe("not-remediable");
    expect(thrown.refusal.findingStatus).toBe("verified_fixed");
    expect(thrown.message).toContain("verified fixed");
  });

  it("a NON-refusal failure still propagates untouched", async () => {
    // The refusal mapping must not swallow real errors into friendly prose.
    refuseWith(500, { error: 'params.pkg: pkg must match ^[A-Za-z0-9._+-]+$', code: "VALIDATION" });
    let thrown: any = null;
    await submitRemediationTask(finding).catch((e) => { thrown = e; });
    expect(thrown.refusal).toBeUndefined();
    expect(thrown.message).toContain("pkg must match");
  });
});
