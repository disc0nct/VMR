export function paramsOf(task: any): any {
  const params = task.paramsJson;
  if (typeof params === "string") {
    try { return JSON.parse(params); } catch { return {}; }
  }
  return params || {};
}

export function humanVerification(verification: any, action?: string): { text: string; ok: boolean | null } | null {
  if (!verification || typeof verification !== "object") return null;
  switch (verification.method) {
    case "version-compare": {
      const ok = (typeof verification.compare === "number" ? verification.compare : -1) >= 0;
      return ok
        ? { ok: true, text: `Verified fixed — installed ${verification.installedVersion} meets or exceeds the required ${verification.targetVersion}.` }
        : { ok: false, text: `Not fixed — installed ${verification.installedVersion} is still older than the required ${verification.targetVersion}. The command ran, but the host's package manager had no newer build of this package (kernel CVEs on Ubuntu ship as new versioned packages, not same-name upgrades).` };
    }
    case "package-absence":
    case "software-removed": {
      const name = verification.evidenceSoftwareName || verification.searchedPkg || "the package";
      const installed = verification.installedVersion ? ` (installed ${verification.installedVersion})` : "";
      const removed = verification.method === "software-removed" && action === "software_remove";
      return verification.softwareMissing
        ? removed
          ? { ok: true, text: `Verified fixed — ${name} was removed from the host.` }
          : { ok: true, text: `Verified fixed — package-absent: ${name} is not installed on the host${installed}.` }
        : { ok: false, text: `Not fixed — ${name} is still installed on the host${installed}.` };
    }
    case "agent-attestation": {
      const ok = typeof verification.verified === "boolean" ? verification.verified : null;
      return { ok, text: "Agent attested a state change (before/after fingerprints differ) — no package version on record to compare." };
    }
    case "no-finding":
      return { ok: null, text: "No finding is linked to this task, so there was nothing to re-check on the host." };
    case "finding-missing":
      return { ok: null, text: "The linked finding no longer exists (device removed or finding dismissed) — verification skipped." };
    case "rescan":
      return { ok: !!verification.stillVulnerable ? false : true, text: verification.stillVulnerable ? "A fresh scan still reports this CVE on the host." : "A fresh scan no longer reports this CVE — fixed." };
    default:
      return { ok: typeof verification.verified === "boolean" ? verification.verified : null, text: `Verification (${verification.method || "unknown"}): ${JSON.stringify(verification).slice(0, 160)}` };
  }
}

export function taskAttentionReason(task: any, digest: any): string | null {
  const direct = task?.attentionReason || task?.attention_reason || task?.needsAttentionReason ||
    (typeof task?.needsAttention === "string" ? task.needsAttention : task?.needsAttention?.reason) ||
    (typeof task?.attention === "string" ? task.attention : task?.attention?.reason);
  if (typeof direct === "string" && direct.trim()) return direct.trim();
  const hit = (digest?.needsAttention || []).find((entry: any) => entry && String(entry.taskId) === String(task?.id));
  if (task?.needsAttention === true || task?.attention === true) {
    if (hit && typeof hit.reason === "string" && hit.reason.trim()) return hit.reason.trim();
    return "needs review";
  }
  if (hit && typeof hit.reason === "string" && hit.reason.trim()) return hit.reason.trim();
  if (hit) return "needs review";
  return null;
}
