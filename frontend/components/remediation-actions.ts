import { fetchApi } from "./api";
import { pickRemediationAction } from "./format";
import { derivePackageForAction } from "../lib/finding-package";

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
  });
  return `Remediation task created for ${f?.vulnerability?.cveId || "the finding"} — approve it in the Remediations queue.`;
}
