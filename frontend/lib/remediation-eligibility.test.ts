/**
 * The remediation-eligibility rule, and the claims it makes about its sources.
 *
 * Three things are under test here and they are not the same thing:
 *
 *   1. THE MATRIX. Every status in the server's vocabulary gets an answer, and
 *      the answers are the ones the server's own create guard produces. The
 *      plan's worked example spelled nine of them out by hand; this walks
 *      `FINDING_STATUSES` instead, so a status added on the server has to be
 *      classified here or this file goes red - the drift alarm
 *      `app/status-tabs.test.tsx` uses for the tab strips.
 *
 *   2. THE COVERAGE RULE. The defect this task closes is a rule computed from
 *      something that does not contain it. `GET /remediations` is paginated
 *      (default 500, max 1000) and every console list is fetched without a
 *      limit, so "no open task in this page" is not "no open task". The
 *      negative claims below all carry a POSITIVE control in the same test: a
 *      complete source with a task in it is refused, and only then is the
 *      paged source asserted to be unanswerable. Without that order, "the
 *      predicate said unknown" would also be satisfied by a predicate that says
 *      unknown to everything.
 *
 *   3. THE STOCK. Eligibility is a stock, not a flow: the same finding, role
 *      and source must produce a byte-identical answer no matter what "period"
 *      anyone asks for. There is no period parameter to pass, so the test
 *      proves the property the only way it can be observed - the answer is a
 *      pure function of (finding, role, source) and contains no time-varying
 *      input at all, which `eligibility is a stock` asserts directly against
 *      the returned object.
 */
import { describe, expect, it } from "vitest";
import {
  canCreateRemediationForFinding,
  FINDING_LIVE_WORK_STATUS,
  isClosedFindingStatus,
  remediationOpenTaskFor,
  remediationTaskSource,
} from "./remediation-eligibility";
import {
  FINDING_OPERATOR_CLOSED,
  FINDING_SETTLED,
  FINDING_STATUSES,
  FINDING_VERIFIED,
} from "./finding-status";
import { OPEN_TASK_STATUSES } from "./remediation-contract";
import { ACTION_DOES, ACTION_LABEL, capabilityFor, isRoleOnlyRefusal, minRoleFor } from "../components/rbac";

/** A write role, so the matrix below is about STATE and not about the role. */
const WRITE_ROLE = "Operator";
const finding = (status: string, id = "f1") => ({ id, status });

/* ────────────────────────────────────────────────────────────────────────
 * 1. The matrix, derived from the server's own vocabulary
 * ──────────────────────────────────────────────────────────────────────── */

describe("the status matrix is derived from FINDING_STATUSES, not hand-typed", () => {
  it("every status in the server vocabulary is classified, and the refused set is the two terminal classes", () => {
    // Walk the SERVER's list. A status the console has never heard of must not
    // silently fall through to "allowed" - it has to be added here on purpose.
    const refused: string[] = [];
    const allowed: string[] = [];
    for (const status of FINDING_STATUSES) {
      const out = canCreateRemediationForFinding(finding(status), WRITE_ROLE, null);
      expect(out.code, `status ${status} produced no classification`).not.toBe("");
      expect(typeof out.reason === "string").toBe(true);
      if (out.allowed) allowed.push(status);
      else refused.push(status);
    }
    // The refused set IS the canonical union - asserted as a SET so the
    // server's vocabulary is the source of truth, not this file's ordering.
    expect(new Set(refused)).toEqual(
      new Set([...FINDING_OPERATOR_CLOSED, ...FINDING_VERIFIED, ...FINDING_LIVE_WORK_STATUS]),
    );
    // …and `in_progress` is the only non-settled member of it, by construction.
    expect(refused.filter((s) => !FINDING_OPERATOR_CLOSED.includes(s) && !FINDING_VERIFIED.includes(s)))
      .toEqual(["in_progress"]);
    // The statuses a task may still be created for. `failed` is here on
    // purpose: remediation-dedupe.ts allows the re-run of a failed task, and a
    // console that hid it would strand an operator whose patch did not take.
    expect(new Set(allowed)).toEqual(new Set(["open", "triaged", "remediation_approved", "failed", "mitigated"]));
  });

  it("the plan's own worked example still holds, spelled out", () => {
    // The plan asked for exactly these. Asserting them individually means a
    // future edit that breaks ONE status cannot hide inside a set comparison.
    const expected: Record<string, boolean> = {
      open: true,
      triaged: true,
      remediation_approved: true,
      in_progress: false,
      failed: true,
      mitigated: true,
      verified: false,
      verified_fixed: false,
      dismissed: false,
      false_positive: false,
      risk_accepted: false,
    };
    for (const [status, allowed] of Object.entries(expected)) {
      const out = canCreateRemediationForFinding(finding(status), WRITE_ROLE, null);
      expect(out.allowed, `status ${status}`).toBe(allowed);
    }
  });

  it("every refusal carries a sentence that names the state, and every allowance carries none", () => {
    // A disabled control with a blank reason is the "no explanation" defect
    // FE-010 exists for; an enabled control with a reason is the rbac table's
    // `reason is EMPTY when allowed` rule, restated where it is consumed.
    for (const status of FINDING_STATUSES) {
      const out = canCreateRemediationForFinding(finding(status), WRITE_ROLE, null);
      if (out.allowed) expect(out.reason, `status ${status} is allowed but carries a reason`).toBe("");
      else expect(out.reason.trim().length, `status ${status} is refused with no reason`).toBeGreaterThan(10);
    }
  });

  it("the in-flight literal is pinned to a real, non-settled status", () => {
    // If a server change made `in_progress` settled, or dropped it from the
    // vocabulary, FINDING_LIVE_WORK_STATUS would silently become empty and the
    // refusal would quietly stop happening. Both halves are asserted.
    expect(FINDING_LIVE_WORK_STATUS.length).toBeGreaterThan(0);
    for (const status of FINDING_LIVE_WORK_STATUS) {
      expect(FINDING_STATUSES, `${status} is not a server status`).toContain(status);
      expect(FINDING_SETTLED, `${status} is settled, so refusing it is wrong`).not.toContain(status);
    }
  });

  it("a status the server does not have is refused rather than allowed", () => {
    // Fail closed on the unexpected: an unknown status is not evidence that
    // work is needed, and this predicate may not hand out a control on it.
    const out = canCreateRemediationForFinding(finding("brand_new_server_status"), WRITE_ROLE, null);
    expect(out.allowed).toBe(false);
    expect(out.reason).toMatch(/brand_new_server_status/);
  });
});

/* ────────────────────────────────────────────────────────────────────────
 * 2. The role question
 * ──────────────────────────────────────────────────────────────────────── */

describe("eligibility is also a permission question", () => {
  it("a read-only role is refused, and the sentence is the DERIVED one, not a literal", () => {
    // The console's Remediate copy used to say "Requires Operator+" while
    // `approve` has been Analyst+ - a sentence that contradicted the table it
    // sat beside. The reason now comes from the table.
    //
    // MERGED (FE-038 x FE-010): asserting the sentence EQUALS the composition
    // rather than repeating it as a literal is strictly stronger than the
    // literal it replaces, and it is what makes the two lanes' contributions
    // meet in one assertion: `capabilityFor` is FE-010's ONE composition site
    // (`refusalSentence` over ACTION_LABEL + ACTION_DOES + PERM_MAP), and this
    // predicate is FE-038's ONE gate. A hand-written string at either end — a
    // page passing a literal, or this module formatting its own sentence — makes
    // this go red, which is precisely the drift class the merge had to avoid.
    for (const role of ["Auditor", "Viewer"]) {
      const out = canCreateRemediationForFinding(finding("open"), role, null);
      expect(out.allowed, role).toBe(false);
      expect(out.code).toBe("NO_PERMISSION");
      expect(out.reason).toBe(capabilityFor(role, "dispatch").reason);
    }
  });

  it("the refusal names the ACTION and its consequence, so it is not role-only", () => {
    // The FE-010 defect as a predicate: a sentence whose whole subject is a
    // role teaches a screen-reader user nothing about the control it is filed
    // under. Asserted here, at the module that every Remediate surface asks.
    for (const role of ["Auditor", "Viewer"]) {
      const out = canCreateRemediationForFinding(finding("open"), role, null);
      expect(isRoleOnlyRefusal(out.reason), `${role}'s refusal is role-only: ${out.reason}`).toBe(false);
      expect(out.reason, `${role}'s refusal names no action`).toContain(ACTION_LABEL.dispatch);
      expect(out.reason, `${role}'s refusal says nothing about what it would do`).toContain(ACTION_DOES.dispatch);
    }
  });

  it("a per-row consequence REPLACES the table clause, so the sentence names THIS row", () => {
    // The `does` seam the merge introduced: a surface knows which build and
    // which host, the shared table does not, and the composition happens in
    // rbac.tsx either way. Asserted as behaviour — the override must REPLACE,
    // not append, or the sentence would read both clauses and name nothing.
    const does = "installs Windows build 7601 on WIN-EOL-01, fixing CVE-2026-0001";
    const out = canCreateRemediationForFinding(finding("open"), "Viewer", null, does);
    expect(out.code).toBe("NO_PERMISSION");
    expect(out.reason).toBe(capabilityFor("Viewer", "dispatch", does).reason);
    expect(out.reason).toContain(does);
    expect(out.reason).toContain("7601");
    expect(out.reason).toContain("WIN-EOL-01");
    // The table's generic clause is gone, not stacked on top of the row's.
    expect(out.reason).not.toContain(ACTION_DOES.dispatch);
    // …and the role clause survives, because both are true at once: a Viewer
    // is refused for who they are AND told what the control would have done.
    expect(out.reason).toContain(`Requires the ${minRoleFor("dispatch")} role`);
    expect(out.reason).toContain("you are signed in as Viewer");
  });

  it("a write role is not refused for permission, whatever the finding's state", () => {
    // The ANALYST is the load-bearing one: the server permits `approve` for
    // Analyst, so an eligibility rule that denied them would hide a control
    // the server allows. The reason it is here and not buried.
    for (const role of ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"]) {
      const out = canCreateRemediationForFinding(finding("open"), role, null);
      expect(out.allowed, `${role} must be allowed to create a task for an open finding`).toBe(true);
      expect(out.reason).toBe("");
    }
  });

  it("a signed-out reader is refused, and the reason says so", () => {
    const out = canCreateRemediationForFinding(finding("open"), null, null);
    expect(out.allowed).toBe(false);
    expect(out.reason).toMatch(/not signed in/);
  });

  it("the role is asked BEFORE the state, so a read-only user hears about the role", () => {
    // A Viewer pressing a disabled control needs the thing they could change.
    const out = canCreateRemediationForFinding(finding("dismissed"), "Viewer", null);
    expect(out.code).toBe("NO_PERMISSION");
  });
});

/* ────────────────────────────────────────────────────────────────────────
 * 3. Live task state, and the coverage rule that keeps it honest
 * ──────────────────────────────────────────────────────────────────────── */

describe("live task state is only read from a source that holds its whole scope", () => {
  const openTask = { id: "task_open", findingId: "f1", status: "pending_approval" };
  const settledTask = { id: "task_done", findingId: "f1", status: "success" };

  it("POSITIVE CONTROL: a complete source holding an open task is refused, and names the task", () => {
    // Without this, every "unknown" assertion below would be satisfied by a
    // predicate that answers "unknown" to everything.
    const source = remediationTaskSource({ tasks: [settledTask, openTask], total: 2 });
    const out = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, source);
    expect(out.openTask).toBe("yes");
    expect(out.allowed).toBe(false);
    expect(out.code).toBe("TASK_ALREADY_OPEN");
    expect(out.reason).toContain("task_open");
  });

  it("POSITIVE CONTROL: a complete source with only settled tasks clears the finding", () => {
    const source = remediationTaskSource({ tasks: [settledTask], total: 1 });
    const out = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, source);
    expect(out.openTask).toBe("no");
    expect(out.allowed).toBe(true);
  });

  it("a PAGED source cannot clear a finding: 500 rows of 501 answers 'unknown', not 'no'", () => {
    // THE defect this module exists to prevent. A host with 501 remediation
    // tasks gets 500 of them back from GET /remediations; the 501st is the one
    // that matters here. Reading "it is not in these rows" as "there is no
    // open task" is how a console tells an operator to press a button the
    // server will refuse.
    const page = Array.from({ length: 500 }, (_, i) => ({ id: `t${i}`, findingId: `other-${i}`, status: "success" }));
    const source = remediationTaskSource({ tasks: page, total: 501 });
    expect(source).not.toBeNull();
    expect(remediationOpenTaskFor("f1", source).state).toBe("unknown");
    const out = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, source);
    expect(out.openTask).toBe("unknown");
    // …and unknown is NOT a clearance and NOT a refusal. The server is the
    // authority on this question and names the task when it refuses.
    expect(out.allowed).toBe(true);
    expect(out.code).toBe("ELIGIBLE");
  });

  it("a source with no `total` is refused as a source, rather than read as an empty one", () => {
    // A page that kept only `d.tasks` has thrown away the one number that says
    // whether the list is complete. Inventing `total: 0` would report "no open
    // task" for every finding on the screen.
    expect(remediationTaskSource({ tasks: [openTask] })).toBeNull();
    expect(remediationTaskSource({ tasks: [openTask], total: "12" })).toBeNull();
    expect(remediationTaskSource({ total: 3 })).toBeNull();
    expect(remediationTaskSource(null)).toBeNull();
    expect(remediationTaskSource(undefined)).toBeNull();
    // With no source at all the answer is "unknown", never "no".
    const out = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, null);
    expect(out.openTask).toBe("unknown");
    expect(out.allowed).toBe(true);
  });

  it("the open class is the SHARED vocabulary, for every one of its members", () => {
    for (const status of OPEN_TASK_STATUSES) {
      const source = remediationTaskSource({ tasks: [{ id: `t_${status}`, findingId: "f1", status }], total: 1 });
      const out = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, source);
      expect(out.allowed, `${status} is in OPEN_TASK_STATUSES but was not treated as open`).toBe(false);
      expect(out.openTaskId).toBe(`t_${status}`);
    }
  });

  it("a task for a DIFFERENT finding never blocks this one", () => {
    const source = remediationTaskSource({
      tasks: [{ id: "t_other", findingId: "f2", status: "executing" }],
      total: 1,
    });
    const out = canCreateRemediationForFinding(finding("open", "f1"), WRITE_ROLE, source);
    expect(out.openTask).toBe("no");
    expect(out.allowed).toBe(true);
  });

  it("a task with no finding attached is not somebody else's blocker", () => {
    // A device-level run_scan or a manual reboot has findingId null; it must
    // not be attributed to whichever finding happens to be on screen.
    const source = remediationTaskSource({ tasks: [{ id: "t_scan", findingId: null, status: "executing" }], total: 1 });
    const out = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, source);
    expect(out.allowed).toBe(true);
  });

  it("a finding with no id cannot be matched, so it is unknown rather than clear", () => {
    const source = remediationTaskSource({ tasks: [openTask], total: 1 });
    expect(remediationOpenTaskFor(null, source).state).toBe("unknown");
    expect(remediationOpenTaskFor("", source).state).toBe("unknown");
  });
});

/* ────────────────────────────────────────────────────────────────────────
 * 4. Eligibility is a STOCK
 * ──────────────────────────────────────────────────────────────────────── */

describe("eligibility is a stock, not a flow", () => {
  it("the same finding, role and source answer identically every time - there is no window to vary", () => {
    // A flow is placed in a report window by a row timestamp; a stock describes
    // the population as of an instant. Eligibility is the second kind, and this
    // is the observable consequence: the answer is a pure function of the
    // finding row, the role, and the task source, and the returned object
    // carries no instant, no window and no period to vary.
    const source = remediationTaskSource({ tasks: [{ id: "t1", findingId: "f1", status: "success" }], total: 1 });
    const first = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, source);
    const second = canCreateRemediationForFinding(finding("open"), WRITE_ROLE, source);
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
    for (const key of Object.keys(first)) {
      expect(Object.keys(second), "the answer's shape moved between calls").toContain(key);
    }
    // The explicit claim: nothing time-shaped is exposed for a caller to
    // period-scope. A flow would have to name a row timestamp here.
    expect(Object.keys(first).sort()).toEqual(["allowed", "code", "openTask", "openTaskId", "reason"]);
  });

  it("a status refusal is identical whether or not a complete task source was supplied", () => {
    // Scoping a stock to a shorter source would understate the work an operator
    // is accountable for: a dismissed finding is dismissed in every window.
    const source = remediationTaskSource({ tasks: [], total: 0 });
    expect(canCreateRemediationForFinding(finding("dismissed"), WRITE_ROLE, null))
      .toEqual(canCreateRemediationForFinding(finding("dismissed"), WRITE_ROLE, source));
  });
});

/* ────────────────────────────────────────────────────────────────────────
 * 5. The dropdown filter the device page needs
 * ──────────────────────────────────────────────────────────────────────── */

describe("isClosedFindingStatus is the same two terminal classes, for list filtering", () => {
  it("agrees with the predicate on every status, so a filtered list and its buttons cannot disagree", () => {
    for (const status of FINDING_STATUSES) {
      const closed = isClosedFindingStatus(status);
      const refusedAsTerminal =
        FINDING_OPERATOR_CLOSED.includes(status) || FINDING_VERIFIED.includes(status);
      expect(closed, status).toBe(refusedAsTerminal);
    }
    // `in_progress` is live work, not a terminal decision: it must not vanish
    // from a filter the way a dismissal does, it must be refused with a reason.
    expect(isClosedFindingStatus("in_progress")).toBe(false);
    expect(isClosedFindingStatus(undefined)).toBe(false);
  });
});
