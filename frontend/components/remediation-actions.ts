import { fetchApi } from "./api";
import { pickRemediationAction } from "./format";
import { derivePackageForAction } from "../lib/finding-package";
import { createRefusal, CREATE_REFUSAL_CODES, type CreateRefusal } from "../lib/remediation-contract";

/**
 * Shared remediation-task submit (dashboard + findings queue).
 *
 * One routing contract, two callers — previously each page improvised it and
 * the dashboard sent OS findings as pkg_update with the CVE id as `pkg`
 * (server 400: params.pkg rejects vulnerability ids). Rules (mirror the
 * findings-page behavior that operators already know):
 * - KB-fixed or OS-evidence findings → patch_install (+ kb when known).
 * - Language packages → pip_update / npm_update via pickRemediationAction
 *   (purge honored); everything else → pkg_update.
 * - pkg falls back to the CVE id only for non-package actions (the server
 *   accepts it there); package actions with no derivable package throw a
 *   plain-English error instead of posting a doomed request.
 *
 * Resolves the success toast message; throws the fetchApi error otherwise.
 * Always sends an Idempotency-Key (double-click safe).
 */
export async function submitRemediationTask(f: any, kbOverride?: string): Promise<string> {
  const isKb = !!f?.vulnerability?.fixedVersion?.startsWith("KB");
  const isOsFinding = !!f?.evidenceJson?.os;
  const kb = kbOverride || (isKb ? String(f.vulnerability?.fixedVersion).replace(/^KB/i, "") : "");
  // Language packages route to pip/npm; OS packages keep pkg_update.
  const lang = !isKb && !isOsFinding ? pickRemediationAction(f) : null;
  const action = isKb || isOsFinding ? "patch_install" : lang?.action || "pkg_update";
  const pkg =
    (lang && lang.action !== "pkg_update" ? lang.pkg : "") ||
    derivePackageForAction(f?.evidenceJson) ||
    f?.vulnerability?.cveId;
  // CVE/EOL ids are accepted as informational pkg ONLY alongside a real KB
  // (the patch_install modal flow — the KB drives the install). Without one,
  // package actions would post a doomed request the server 400s
  // (INVALID_PKG): fail here with the same plain-English message instead.
  if (!pkg || ((/^CVE-/i.test(String(pkg)) || /^EOL-/i.test(String(pkg))) && !kb)) {
    throw new Error(
      "No installable package on this finding (OS-level CVE without a KB pick) — use Remediate KB… instead."
    );
  }
  const idemKey =
    typeof crypto !== "undefined" && "randomUUID" in crypto
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const j = await fetchApi("/remediations", {
    method: "POST",
    headers: { "Idempotency-Key": idemKey },
    json: {
      deviceId: f.deviceId,
      findingId: f.id,
      action,
      params: {
        ...(isKb || isOsFinding ? { kb } : {}),
        ...(lang && (lang as any).purge ? { purge: true } : {}),
        pkg,
        targetVersion:
          lang && lang.action !== "pkg_update"
            ? lang.targetVersion || "latest"
            : f?.vulnerability?.fixedVersion || "latest",
        cve: f?.vulnerability?.cveId,
      },
    },
  }).catch((e: any) => {
    // FE-002: the server refuses a second task for a finding that already
    // has one open, and refuses a terminal finding outright. The console
    // must say WHICH, and name the task - "409 Conflict" tells an operator
    // nothing about whether their click worked. The thrown message becomes
    // the operator-facing sentence every call site already renders, so this
    // needs no change at the call sites.
    const kind = e?.code ? String(e.code) : "";
    if (!CREATE_REFUSAL_CODES.includes(kind as any)) throw e;
    const refusal = createRefusal({ code: e.code, error: e?.message, details: e?.details }, e?.status);
    const err = new Error(refusal.message) as Error & { status?: number; code?: string; refusal?: CreateRefusal };
    err.status = e?.status;
    err.code = e?.code;
    err.refusal = refusal;
    throw err;
  });
  return `Remediation task created for ${f?.vulnerability?.cveId || "the finding"} — approve it in the Remediations queue.`;
}
