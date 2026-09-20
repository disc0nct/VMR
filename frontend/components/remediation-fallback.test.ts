import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  isFallbackCandidate,
  isLocateVersionFailureMirror,
  fallbackSignalOf,
  resultPayloadOf,
  LOCATE_FAILURE_SOURCE,
  FALLBACK_ERROR_CODES,
} from "./remediation-fallback";

// Track D - "Resolve fallback" must be visible EXACTLY when the server
// accepts the resolve (failed + backend isLocateVersionFailure). Pure helper
// tests (no jsdom) + a mirror lock against the backend predicate + the
// source contract that the queue page wires the affordance.

const failed = (over: any = {}) => ({
  id: "t_1",
  status: "failed",
  action: "pkg_update",
  deviceId: "dev_1",
  resultJson: JSON.stringify({ exitCode: 100, stdout: "E: Unable to locate package foo" }),
  ...over,
});

describe("isFallbackCandidate visibility rule (mirrors server gate)", () => {
  it("shows for apt locate text (sqlite string payload)", () => {
    expect(isFallbackCandidate(failed())).toBe(true);
  });
  it("shows for yum/dnf no-match text (postgres object payload)", () => {
    const t = failed({ resultJson: { exitCode: 1, stdout: "No match for argument: foo" } });
    expect(isFallbackCandidate(t)).toBe(true);
  });
  it("shows for TOOL_MISSING (manager never ran - offline bundle needs no manager)", () => {
    const t = failed({ resultJson: { exitCode: 127, stdout: "winget : command not found", errorCode: "TOOL_MISSING" } });
    expect(isFallbackCandidate(t)).toBe(true);
  });
  it("shows for exit 127 with output even without signature phrases", () => {
    const t = failed({ resultJson: { exitCode: 127, stdout: "something broke" } });
    expect(isFallbackCandidate(t)).toBe(true);
  });
  it("shows for PACKAGE_NOT_MIRRORED / UPSTREAM_UNAVAILABLE codes", () => {
    expect(isFallbackCandidate(failed({ resultJson: { exitCode: 1, errorCode: "PACKAGE_NOT_MIRRORED" } }))).toBe(true);
    expect(isFallbackCandidate(failed({ resultJson: { exitCode: 1, errorCode: "UPSTREAM_UNAVAILABLE" } }))).toBe(true);
  });
  it("shows regardless of action (the endpoint judges the result, not the action)", () => {
    expect(isFallbackCandidate(failed({ action: "patch_install" }))).toBe(true);
  });
  it("hides on success / pending / dispatched rows even with locate text", () => {
    expect(isFallbackCandidate(failed({ status: "success" }))).toBe(false);
    expect(isFallbackCandidate(failed({ status: "pending_approval" }))).toBe(false);
    expect(isFallbackCandidate(failed({ status: "dispatched" }))).toBe(false);
  });
  it("hides on failed tasks with no locate/version signature", () => {
    expect(isFallbackCandidate(failed({ resultJson: { exitCode: 1, stdout: "connection timed out" } }))).toBe(false);
    expect(isFallbackCandidate(failed({ resultJson: null }))).toBe(false);
    expect(isFallbackCandidate(failed({ resultJson: "not-json{{{" }))).toBe(false);
  });
  it("hides on null/garbage tasks", () => {
    expect(isFallbackCandidate(null)).toBe(false);
    expect(isFallbackCandidate(undefined)).toBe(false);
    expect(isFallbackCandidate("failed")).toBe(false);
  });
});

describe("isLocateVersionFailureMirror unit semantics", () => {
  it("matches version-not-found and 404 phrases", () => {
    expect(isLocateVersionFailureMirror({ exitCode: 1, stdout: "E: Version 2.0 of foo was not found" })).toBe(true);
    expect(isLocateVersionFailureMirror({ exitCode: 1, errorDetail: "fetch failed: 404" })).toBe(true);
    expect(isLocateVersionFailureMirror({ exitCode: 1, stdout: "No such package: bar" })).toBe(true);
  });
  it("returns the matched signal text, capped", () => {
    expect(fallbackSignalOf(failed())).toContain("Unable to locate package");
  });
  it("returns null without a payload", () => {
    expect(fallbackSignalOf(failed({ resultJson: null }))).toBeNull();
    expect(resultPayloadOf({})).toBeNull();
  });
});

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const readSrc = (rel: string) => fs.readFileSync(path.join(repoRoot, rel), "utf-8");

describe("mirror lock: frontend predicate stays in step with backend isLocateVersionFailure", () => {
  it("backend regex source equals the frontend LOCATE_FAILURE_SOURCE", () => {
    const backend = readSrc("../backend/src/modules/remediation/routes.ts");
    const m = /if \(\/\((.+?)\)\/i\.test\(blob\)\)/.exec(backend);
    expect(m, "backend isLocateVersionFailure regex not found - re-sync the mirror").toBeTruthy();
    expect(m![1]).toBe(LOCATE_FAILURE_SOURCE);
  });
  it("backend code allow-list equals the frontend FALLBACK_ERROR_CODES", () => {
    const backend = readSrc("../backend/src/modules/remediation/routes.ts");
    for (const code of FALLBACK_ERROR_CODES) {
      expect(backend).toContain("'" + code + "'");
    }
    expect(backend).toContain("exit === 127");
    expect(backend).toContain("exit === 100");
  });
});

describe("remediations page fallback wiring (source contract)", () => {
  it("offers Resolve fallback only through the candidate predicate", () => {
    const src = readSrc("app/remediations/page.tsx");
    expect(src).toContain("Resolve fallback");
    expect(src).toContain("isFallbackCandidate(t)");
    expect(src).toContain("onPress={() => resolveFallback(t)}");
  });
  it("calls fallback-resolve, merges params+bundle, shows origin/URL/SHA, creates via the approve flow", () => {
    const src = readSrc("app/remediations/page.tsx");
    expect(src).toContain("/fallback-resolve");
    expect(src).toContain("j.params");
    expect(src).toContain("j.bundle");
    expect(src).toContain("Origin:");
    expect(src).toContain("SHA256:");
    expect(src).toContain("Create offline install task");
    expect(src).toContain("offline_pkg_install");
    expect(src).toContain("pending approval");
  });
  it("names the tenant opt-in flag in gate messaging", () => {
    const src = readSrc("app/remediations/page.tsx");
    expect(src).toContain("allowThirdPartyFallback");
  });
  it("renders the bundle with HeroUI Alert + Chip (never raw divs)", () => {
    const src = readSrc("app/remediations/page.tsx");
    expect(src).toContain("Fallback bundle ready - review before installing");
    expect(src).toContain("<Alert status=\"warning\">");
    expect(src).toContain("<Chip color=\"warning\"");
  });
  it("S8: refuses unpinned versions in the UI (disabled button + honest hint, no doomed POST)", () => {
    const src = readSrc("app/remediations/page.tsx");
    // Guard mirrors the server resolver (resolveOfflinePkg 409s on
    // missing/'latest'): createOfflineTask returns before fetchApi, and the
    // button is disabled without a pinned targetVersion.
    expect(src).toContain("versionPinned");
    expect(src).toContain("disabled={!versionPinned}");
    expect(src).toContain("Pinned version required");
    expect(src).toContain("not 'latest'");
    expect(src).toContain("Cannot create the offline install task - the bundle has no pinned version");
  });
});

describe("fetch ordering + redirects (backend-owned, documented here)", () => {
  it("frontend helper never fetches: 404-then-success candidate ordering lives in resolveOfflinePkg", () => {
    // The resolver tries mirror candidates in order, skipping 404s until one
    // answers 200 (backend/src/lib/offline-pkg-sources.ts). The frontend only
    // merges the Track C {params, bundle} shape - it must not reimplement
    // ordering, so this file stays fetch-free by design.
    const helper = readSrc("components/remediation-fallback.ts");
    expect(helper).not.toContain("fetch(");
    expect(helper).not.toContain("fallback-resolve");
  });
  it("redirect rejection belongs to the backend (HTTPS allowlist), not the UI", () => {
    // NOTE: no redirect test here on purpose. Bundle bytes must come from
    // OFFLINE_PKG_ALLOWED_HOSTS over HTTPS (isAllowedDownloadUrl); the UI
    // never fetches bundle bytes at all, so a frontend redirect test would
    // pin nothing. Covered by backend/src/lib/offline-pkg-sources.test.ts
    // (allowlist test) and the download path in
    // backend/src/modules/remediation/offline-fallback.test.ts.
    const src = readSrc("app/remediations/page.tsx");
    expect(src).toContain("j.params");
    expect(src).toContain("j.bundle");
    expect(src).not.toContain("isAllowedDownloadUrl");
  });
});
