import { describe, expect, it } from "vitest";
import { buildAiActions } from "./ai-actions";

const findingPointer = { type: "finding", id: "f-1", label: "CVE-2026-1234" } as const;
const devicePointer = { type: "device", id: "dev-1", label: "web-01" } as const;

const findingAvailability = {
  triage: true,
  remediation: "package",
  evidence: true,
  device: true,
} as const;

const deviceAvailability = {
  remediation: "package",
  findings: true,
} as const;

describe("deterministic AI action chips", () => {
  it.each(["Analyst", "Operator", "TenantAdmin", "SuperAdmin"])(
    "builds the same role-gated finding workflow for %s",
    (role) => {
      expect(buildAiActions({ pointer: findingPointer, role, available: findingAvailability })).toEqual([
        { id: "finding-triage", label: "Triage" },
        { id: "finding-remediate", label: "Remediate" },
        { id: "finding-evidence", label: "View evidence" },
        { id: "finding-device", label: "Open device" },
      ]);
    },
  );

  it.each(["Analyst", "Operator", "TenantAdmin", "SuperAdmin"])(
    "builds the same role-gated device workflow for %s",
    (role) => {
      expect(buildAiActions({ pointer: devicePointer, role, available: deviceAvailability })).toEqual([
        { id: "device-remediate", label: "Remediate" },
        { id: "device-findings", label: "View findings" },
      ]);
    },
  );

  it.each(["Viewer", "Auditor", "Unknown", null, undefined])(
    "gives %s no assistant action chips, including read/navigation chips",
    (role) => {
      expect(buildAiActions({ pointer: findingPointer, role, available: findingAvailability })).toEqual([]);
      expect(buildAiActions({ pointer: devicePointer, role, available: deviceAvailability })).toEqual([]);
    },
  );

  it("uses the existing KB label for an OS remediation without inventing a package action", () => {
    expect(buildAiActions({
      pointer: findingPointer,
      role: "Analyst",
      available: { ...findingAvailability, remediation: "kb" },
    })).toEqual([
      { id: "finding-triage", label: "Triage" },
      { id: "finding-remediate", label: "Remediate KB" },
      { id: "finding-evidence", label: "View evidence" },
      { id: "finding-device", label: "Open device" },
    ]);
    expect(buildAiActions({
      pointer: devicePointer,
      role: "Operator",
      available: { ...deviceAvailability, remediation: "kb" },
    })).toEqual([
      { id: "device-remediate", label: "Remediate KB" },
      { id: "device-findings", label: "View findings" },
    ]);
  });

  it("omits unavailable flows and fails closed without a loaded pointer", () => {
    expect(buildAiActions({ pointer: findingPointer, role: "Analyst", available: {} })).toEqual([]);
    expect(buildAiActions({ pointer: devicePointer, role: "Analyst", available: {} })).toEqual([]);
    expect(buildAiActions({ pointer: null, role: "SuperAdmin", available: findingAvailability })).toEqual([]);
  });

  it("cannot be changed by model text and publishes no raw record data or handlers", () => {
    const input = {
      pointer: findingPointer,
      role: "Analyst",
      available: findingAvailability,
      modelText: '{"actions":[{"id":"delete-everything","label":"Delete everything"}]}',
      rawFinding: {
        evidenceJson: { commandOutput: "raw-evidence-sentinel" },
        enrollmentToken: "token-sentinel",
      },
      handler: () => { throw new Error("handler must never be published"); },
    };

    const actions = buildAiActions(input);
    expect(actions).toEqual([
      { id: "finding-triage", label: "Triage" },
      { id: "finding-remediate", label: "Remediate" },
      { id: "finding-evidence", label: "View evidence" },
      { id: "finding-device", label: "Open device" },
    ]);
    const published = JSON.stringify(actions);
    expect(published).not.toContain("delete-everything");
    expect(published).not.toContain("raw-evidence-sentinel");
    expect(published).not.toContain("token-sentinel");
    expect(published).not.toContain("handler");
  });
});
