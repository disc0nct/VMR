import { describe, expect, it } from "vitest";
import { taskParamPairs, taskParamSummary, taskParamsObject } from "./task-params.js";

/**
 * The device page used to print `JSON.stringify(params).slice(0, 80)` — with a
 * literal truncated JSON blob in the cell. These specs pin the replacement:
 * labelled facts, a stable order, and nothing silently dropped.
 */
describe("task params, in words", () => {
  it("labels the common keys and keeps the action's natural order", () => {
    expect(taskParamSummary({ pkg: "openssl", targetVersion: "3.0.14" })).toBe("package openssl · target 3.0.14");
  });

  it("parses a JSON string the way the API delivers it", () => {
    expect(taskParamsObject('{"kb":"KB5034441"}')).toEqual({ kb: "KB5034441" });
    expect(taskParamSummary('{"kb":"KB5034441"}')).toBe("KB KB5034441");
  });

  it("renders booleans as yes/no and skips empty values", () => {
    expect(taskParamSummary({ pkg: "nginx", purge: true, restart: false, name: "", key: null })).toBe(
      "package nginx · purge yes · restart no",
    );
  });

  it("reports the remainder instead of truncating a value", () => {
    const summary = taskParamSummary({ pkg: "a", from: "1", to: "2", kb: "KB1", name: "n", url: "https://x/y", sha256: "abc" }, 3);
    expect(summary).toBe("package a · from 1 · to 2 · +4 more");
    // The values themselves are never cut: the old slice(0, 80) produced
    // `{"pkg":"openssl","targetVersion` — a document that parses as nothing.
    expect(summary).not.toContain("{");
  });

  it("shows unknown params rather than dropping them", () => {
    expect(taskParamPairs({ zeta: 2, alpha: 1 }).map((p) => p.key)).toEqual(["alpha", "zeta"]);
  });

  it("is honest about an empty or unreadable params value", () => {
    expect(taskParamSummary({})).toBe("—");
    expect(taskParamSummary(null)).toBe("—");
    expect(taskParamSummary("not json")).toBe("—");
  });
});
