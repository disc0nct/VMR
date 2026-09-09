import { describe, it, expect } from "vitest";

/**
 * Unit tests for the E2E gap-closure heuristics that live in
 * modules/inventory/routes.ts (imported without mounting the app):
 *  - evaluateHotfixCoverage: Windows hosts with many OS findings but few KB
 *    rows are flagged (the Win7-SP1-zero-KBs / 1507-RTM-2-KBs E2E finding).
 *  - mergeReboot: task-derived 3010 evidence merged with the agent-collector
 *    pendingReboot signal (earliest since wins, both sources ride along).
 */

// Vitest cannot import routes.ts in isolation (it mounts express at import);
// re-implement-free: import the module lazily like production consumers do.
import { evaluateHotfixCoverage, mergeReboot } from "./hotfix-helpers.js";

describe("evaluateHotfixCoverage", () => {
  it("non-Windows hosts are never flagged", () => {
    const r = evaluateHotfixCoverage("Linux", 0, 4000);
    expect(r.implausible).toBe(false);
  });
  it("healthy Windows host (>=3 KBs) is not flagged even with many findings", () => {
    const r = evaluateHotfixCoverage("Windows", 12, 1174);
    expect(r.implausible).toBe(false);
    expect(r.reason).toBeNull();
  });
  it("Windows host with 0 KBs and many OS findings is flagged", () => {
    const r = evaluateHotfixCoverage("Windows", 0, 2339);
    expect(r.implausible).toBe(true);
    expect(r.reason).toContain("0 KB hotfixes");
    expect(r.reason).toContain("2339");
  });
  it("the 1507-RTM shape (2 helper KBs, 1174 findings) is flagged", () => {
    const r = evaluateHotfixCoverage("Windows", 2, 1174);
    expect(r.implausible).toBe(true);
    expect(r.reason).toContain("2 KB hotfixes");
  });
  it("list path (null findings count) flags only total KB absence", () => {
    expect(evaluateHotfixCoverage("Windows", 0, null).implausible).toBe(true);
    expect(evaluateHotfixCoverage("Windows", 2, null).implausible).toBe(false);
  });
  it("a fresh Windows host with few findings and few KBs is not flagged", () => {
    expect(evaluateHotfixCoverage("Windows", 1, 5).implausible).toBe(false);
  });
});

describe("mergeReboot (task 3010 x agent collector)", () => {
  it("no sources -> false", () => {
    const none = { flag: false, since: null, source: null, reason: null };
    expect(mergeReboot(undefined, null)).toEqual(none);
    expect(mergeReboot(undefined, JSON.stringify(null as any))).toEqual(none);
  });
  it("task 3010 alone sets the flag with task source", () => {
    const r = mergeReboot({ flag: true, since: "2026-09-09T10:00:00Z", source: { taskId: "t1", exitCode: 3010 } }, null);
    expect(r.flag).toBe(true);
    expect((r.source as any).taskDerived.taskId).toBe("t1");
    expect((r.source as any).agentCollector).toBeNull();
  });
  it("agent collector signal alone sets the flag", () => {
    const agent = JSON.stringify({ flag: true, since: "2026-09-09T12:00:00Z", reasons: ["reboot-required"] });
    const r = mergeReboot(undefined, agent);
    expect(r.flag).toBe(true);
    expect((r.source as any).taskDerived).toBeNull();
    expect((r.source as any).agentCollector.reasons).toEqual(["reboot-required"]);
  });
  it("both positive: earliest since wins, both sources present", () => {
    const task = { flag: true, since: "2026-09-09T12:00:00Z", source: { taskId: "t2" } };
    const agent = JSON.stringify({ flag: true, since: "2026-09-09T08:00:00Z", reasons: ["cbsRebootPending"] });
    const r = mergeReboot(task, agent);
    expect(r.flag).toBe(true);
    expect(r.since).toBe("2026-09-09T08:00:00Z");
    expect((r.source as any).taskDerived).toBeTruthy();
    expect((r.source as any).agentCollector).toBeTruthy();
  });
  it("corrupt agent JSON degrades to task-only truth", () => {
    const r = mergeReboot({ flag: true, since: "2026-09-09T10:00:00Z", source: { taskId: "t1" } }, "{not json");
    expect(r.flag).toBe(true);
    expect((r.source as any).agentCollector).toBeNull();
  });
  it("cleared agent signal with no task evidence -> false", () => {
    const agent = JSON.stringify({ flag: false, since: null, reasons: [] });
    expect(mergeReboot(undefined, agent).flag).toBe(false);
  });
  it("flat reason string is provided for the UI", () => {
    const agent = JSON.stringify({ flag: true, since: "2026-09-09T12:00:00Z", reasons: ["cbsRebootPending", "wuauRebootRequired"] });
    const r = mergeReboot(undefined, agent);
    expect(r.reason).toBe("cbsRebootPending; wuauRebootRequired");
    const t = mergeReboot({ flag: true, since: null, source: { taskId: "t9" } }, null);
    expect(t.reason).toContain("3010");
  });
});
