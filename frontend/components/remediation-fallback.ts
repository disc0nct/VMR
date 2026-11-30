// Track D - offline-fallback affordance visibility rule (pure, no deps).
//
// The "Resolve fallback" button must appear EXACTLY when the server will
// accept the resolve: failed status + a locate/version failure in the agent
// report. Source of truth is the backend predicate isLocateVersionFailure
// (backend/src/modules/remediation/agent-offline-routes.ts, Track C); this module mirrors
// it 1:1 so the button never shows on tasks the endpoint 409s, and never
// hides on tasks it accepts. A lock test below pins the two together: if
// Track C edits its regex/codes, the mirror test fails until this file is
// re-synced.
//
// ASCII-only on purpose (Windows console mojibake rule).
export const LOCATE_FAILURE_SOURCE =
  "unable to locate package|package .* not found|no such package|no match for|failed to find|version .* not found|could not find .* version|command not found|not installed|404";

const LOCATE_RE = new RegExp("(" + LOCATE_FAILURE_SOURCE + ")", "i");

// Machine codes the resolver treats as locate/version failures.
export const FALLBACK_ERROR_CODES: string[] = [
  "TOOL_MISSING",
  "PACKAGE_NOT_MIRRORED",
  "UPSTREAM_UNAVAILABLE",
];

// Parse the task result payload across both providers (sqlite stores
// resultJson as a String, postgres as Json). Never throws.
export function resultPayloadOf(task: any): any | null {
  try {
    const rj = (task as any)?.resultJson;
    if (rj === undefined || rj === null) return null;
    if (typeof rj === "string") {
      const t = rj.trim();
      if (!t) return null;
      const parsed: unknown = JSON.parse(t);
      return parsed && typeof parsed === "object" ? parsed : null;
    }
    return typeof rj === "object" ? rj : null;
  } catch {
    return null;
  }
}

// Mirror of backend isLocateVersionFailure(resultJson): the manager ran but
// the package/version was not found. Pure, exported for tests.
export function isLocateVersionFailureMirror(resultJson: unknown): boolean {
  let rj: any = null;
  try {
    rj = typeof resultJson === "string" ? JSON.parse(resultJson as string) : resultJson;
  } catch {
    rj = null;
  }
  if (!rj || typeof rj !== "object") return false;
  const code = String((rj as any).errorCode || "");
  if (FALLBACK_ERROR_CODES.indexOf(code) !== -1) return true;
  const stdout = String((rj as any).stdout || "");
  const detail = String((rj as any).errorDetail || "");
  const blob = stdout + "\n" + detail;
  if (LOCATE_RE.test(blob)) return true;
  const exit = Number((rj as any).exitCode);
  if (Number.isFinite(exit) && (exit === 127 || exit === 100) && blob.trim().length > 0) return true;
  return false;
}

// The matched locate/version signal (human-readable, capped), or null.
// Used as the "failure signal" line in the bundle review card.
export function fallbackSignalOf(task: any): string | null {
  const r = resultPayloadOf(task);
  if (!r || typeof r !== "object") return null;
  const code = typeof (r as any).errorCode === "string" ? (r as any).errorCode.trim() : "";
  if (code && FALLBACK_ERROR_CODES.indexOf(code) !== -1) return "errorCode " + code;
  const parts: string[] = [];
  if (typeof (r as any).errorDetail === "string" && (r as any).errorDetail.trim()) parts.push((r as any).errorDetail);
  if (typeof (r as any).stdout === "string" && (r as any).stdout.trim()) parts.push((r as any).stdout);
  if (!parts.length) return null;
  const hay = parts.join("\n");
  const m = LOCATE_RE.exec(hay);
  if (m) return String(m[0]).slice(0, 80);
  const exit = Number((r as any).exitCode);
  if (Number.isFinite(exit) && (exit === 127 || exit === 100)) return "exit " + exit;
  return null;
}

// Visibility rule (mirrors the server gate): failed + locate/version signal.
// No action allow-list: the endpoint judges the result, not the action.
export function isFallbackCandidate(task: any): boolean {
  if (!task || typeof task !== "object") return false;
  if (String((task as any).status) !== "failed") return false;
  return isLocateVersionFailureMirror((task as any).resultJson);
}
