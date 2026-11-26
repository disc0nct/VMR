/* Shared human-readable formatters for VMR dashboard widgets.
   Frozen exports — other agents import these by name. Do not rename. */

import { derivePackageForAction, firstFixed } from "../lib/finding-package";
// The audit window-scope predicate now lives with the audit page contract
// (lib/audit-pagination) and is RE-EXPORTED here, so the import path other
// pages already use keeps working while there is still exactly ONE
// implementation of "should the window-scoped note be shown".
export { shouldShowAuditWindowNote } from "../lib/audit-pagination";

function capWord(w: string): string {
  if (!w) return w;
  return w.charAt(0).toUpperCase() + w.slice(1).toLowerCase();
}

/** Title Case each whitespace-separated word. */
function titleCase(s: string): string {
  return s.split(" ").filter(Boolean).map(capWord).join(" ");
}

const ACTION_LABELS: Record<string, string> = {
  pkg_update: "Package update",
  patch_install: "Install patch",
  software_remove: "Remove software",
  service_disable: "Disable service",
  registry_set: "Set registry value",
  firewall_rule: "Firewall rule",
  config_hardening: "Harden configuration",
  script_run_sandboxed: "Run script (sandboxed)",
  wua_update: "Windows Update install",
  posture_audit: "Posture audit",
  pip_update: "Python package update",
  npm_update: "Node package update",
  offline_pkg_install: "Offline package install",
  system_reboot: "Reboot host",
  snapshot_create: "Snapshot host",
  rollback: "Rollback",
};

export function humanAction(a: string): string {
  if (a == null) return "—";
  if (Object.prototype.hasOwnProperty.call(ACTION_LABELS, a)) return ACTION_LABELS[a];
  return titleCase(String(a).replace(/_/g, " "));
}

const STATUS_LABELS: Record<string, string> = {
  pending_approval: "Pending approval",
  scheduled: "Scheduled",
  dispatched: "Dispatched",
  executing: "Executing",
  success: "Succeeded",
  failed: "Failed",
  // A verification that ran and found the vulnerability STILL THERE. The
  // backend sets it (statuses.ts verify_failed) and the Remediations page has
  // its own tab for it; without a label it rendered as Title Case
  // "Verify Failed" among sentence-case siblings.
  verify_failed: "Verify failed",
  // Same gap, same symptom: the merged dispatched+executing tab.
  in_progress: "In progress",
  verified: "Verified",
  verified_fixed: "Verified fixed",
  rolled_back: "Rolled back",
  rejected: "Rejected",
  cancelled: "Cancelled",
  open: "Open",
  triaged: "Triaged",
  mitigated: "Mitigated",
  dismissed: "Dismissed",
  running: "Running",
  completed: "Completed",
  requested: "Requested",
};

export function humanStatus(s: string): string {
  if (s == null) return "—";
  if (Object.prototype.hasOwnProperty.call(STATUS_LABELS, s)) return STATUS_LABELS[s];
  return titleCase(String(s).replace(/_/g, " "));
}

/** Chip color for ANY finding/task status — the single shared status→color
 * map (finding + remediation lifecycles). Pages must import this instead of
 * restating status cascades inline. Unknown statuses fall to "default", never
 * blank. "accent" is a first-class HeroUI v3 Chip color (brand --accent). */
export type StatusChipColor = "success" | "danger" | "warning" | "accent" | "default";
const STATUS_CHIP_COLORS: Record<string, StatusChipColor> = {
  verified: "success",
  verified_fixed: "success",
  success: "success",
  failed: "danger",
  verify_failed: "danger",
  rejected: "danger",
  pending_approval: "warning",
  remediation_approved: "warning",
  in_progress: "warning",
  open: "warning",
  // F-05: a compensating control lowers urgency but the vulnerability is still
  // present, so it stays in the warning family; it must never read as success.
  mitigated: "warning",
  triaged: "default",
  scheduled: "accent",
  dispatched: "accent",
  executing: "accent",
  dismissed: "default",
  false_positive: "default",
  risk_accepted: "default",
  rolled_back: "default",
  cancelled: "default",
};
export function statusChipColor(s: string): StatusChipColor {
  return STATUS_CHIP_COLORS[String(s)] ?? "default";
}

/** Chip color for FINDING statuses (shared by findings table, detail, device page). */
export function findingChipColor(s: string): "success" | "danger" | "warning" | "default" {
  // Alias over the shared map: finding statuses never produce "accent"
  // (scheduled/dispatched/executing are task-only), so the narrow contract
  // holds. NOTE: open renders "warning" here (same as the device page) — the
  // old findings-table-only "default" for open is retired by this collapse.
  const c = statusChipColor(s);
  return c === "accent" ? "default" : c;
}

/** SLA cell: "—" for missing/unparseable input, locale date otherwise. Never
 * render `new Date(nullable)` — null becomes the 1970 epoch (a fake OVERDUE). */
export function slaDueLabel(v: string | null | undefined): string {
  if (v == null || v === "") return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString();
}

/** "remediation.approved" → "Remediation approved" (generic: . and _ become spaces). */
export function humanAuditAction(a: string): string {
  if (a == null) return "—";
  const words = String(a)
    .split(/[._\s]+/)
    .filter(Boolean)
    .map(w => w.toLowerCase());
  if (words.length === 0) return "—";
  words[0] = capWord(words[0]);
  return words.join(" ");
}

export function timeAgo(iso: string | null | undefined): string {
  if (iso == null || iso === "") return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const diffMs = Date.now() - t;
  if (diffMs < 0) return "just now";
  const s = Math.floor(diffMs / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function fmtDateTime(iso: string | null | undefined): string {
  if (iso == null || iso === "") return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString();
}

export function shortHash(h: string | null | undefined, n = 16): string {
  if (h == null || h === "") return "—";
  const s = String(h);
  if (s.length <= n) return s;
  return s.slice(0, n) + "…";
}

/** Display OS without a duplicated family prefix, e.g. ("Windows",
 * "Microsoft Windows [Version 10.0.10240]") renders as
 * "Microsoft Windows [Version 10.0.10240]" instead of
 * "Windows Microsoft Windows [Version 10.0.10240]".
 * Display-only — raw values stay untouched in the DB. */
export function prettyOs(family: string | null | undefined, os: string | null | undefined): string {
  const fam = String(family || "").trim();
  const name = String(os || "").trim();
  if (!name) return fam || "—";
  if (!fam) return name;
  if (name.toLowerCase().includes(fam.toLowerCase())) return name;
  return `${fam} ${name}`;
}

/**
 * Pick the remediation action for a finding from its evidence shape.
 * Trivy language-package evidence (target "Python"/site-packages, or an npm
 * target) routes to the language package managers; VERSION-NAMED kernel
 * packages (round-6: linux-headers-5.15.0-46-generic) route to
 * software_remove+purge - apt cannot upgrade a version-pinned package, the
 * superseded one must be REMOVED. Everything else keeps the OS manager.
 * Returns action + safe pkg/targetVersion (first fixed version only - trivy
 * fixed lists like "2.0.6, 1.26.17" are not installable as-is, and "None"
 * means no pinned fix known).
 */
export function isKernelPinnedName(pkg: string): boolean {
  const s = String(pkg || "");
  if (!s.startsWith("linux-")) return false;
  // QA F7.2 mirror: HWE split names ("linux-hwe-5.15-headers-5.15.0-46").
  let rest = s.slice(6);
  const hm = /^hwe-\d+\.\d+-(.*)$/.exec(rest);
  if (hm) rest = hm[1];
  return ["headers-", "image-", "modules-extra-", "modules-"].some(
    (fam) => rest.startsWith(fam) && rest.length > fam.length && rest[fam.length] >= "0" && rest[fam.length] <= "9",
  );
}

export function pickRemediationAction(f: any): { action: "pip_update" | "npm_update" | "pkg_update" | "software_remove"; pkg: string; targetVersion: string; purge?: boolean } | null {
  // Single-derivation: package identity comes from derivePackageForAction()
  // (lib/finding-package.ts — real installable packages only, never OS
  // labels or lockfile targets) and the version from firstFixed()
  // (canonical name; mirrors backend firstFixed()). A previous revision re-derived the pkg
  // chain inline and returned the raw multi-fix list for pkg_update — both
  // bypasses are closed here.
  // Refuses (null) when no real package exists: callers fall back to a plain
  // pkg_update with their own pkg chain, and the backend INVALID_PKG gate
  // refuses the doomed task with guidance instead of queueing it.
  const ev: any = f?.evidenceJson || {};
  const target = String(ev.target || "");
  const pkg = derivePackageForAction(ev);
  if (!pkg) return null;
  if (isKernelPinnedName(pkg)) return { action: "software_remove", pkg, targetVersion: "latest", purge: true };
  const pinned = firstFixed(f?.vulnerability?.fixedVersion ?? "latest");
  // Vendor routing (mirrors backend bulk-create + auto-dispatch): correlation
  // findings carry software.vendor but no trivy target path, so target-only
  // matching minted doomed pkg_update tasks for pip/npm packages.
  const vendor = String((ev as any)?.software?.vendor || "").toLowerCase();
  if (vendor === "pip" || /python|pip|site-packages|dist-packages/i.test(target)) return { action: "pip_update", pkg, targetVersion: pinned };
  if (vendor === "npm" || /npm|node\.js|javascript/i.test(target)) return { action: "npm_update", pkg, targetVersion: pinned };
  return { action: "pkg_update", pkg, targetVersion: pinned };
}

/* ── Frontend-fix helpers (pure, unit-tested in components/fixes.test.ts) ── */

/** True when a findings search string is a KB reverse-search query
 * (mirrors the backend route: `KBnnnnnn` or bare 6–8 digits). */
export function isKbQuery(q: string | null | undefined): boolean {
  if (q == null) return false;
  return /^(?:kb)?(\d{6,8})$/i.test(String(q).trim());
}

/** Empty-state hint for a `q=KBnnnn` findings search that returned 0 rows
 * but carried a backward-compatible `kbHint: { kb, cves }` payload. */
export function kbHintMessage(kb: string, cves: string[]): string {
  const label = String(kb || "").trim() || "This KB";
  const list = (Array.isArray(cves) ? cves : []).map((c) => String(c).trim()).filter(Boolean);
  if (list.length === 0) {
    return `${label} isn't linked to any known CVE in local data — no findings reference it. Check the KB number or search the CVE directly.`;
  }
  return `${label} is linked to ${list.length} known CVE${list.length === 1 ? "" : "s"} in local data (${list.join(", ")}) — but none match the current filters. Try searching one of the linked CVEs.`;
}

/** One-click cache instructions for the Remediate-KB modal: MSU filename
 * pattern + msu-catalog.json snippet for the given KB (digits or KB-prefixed). */
export function kbCacheInstructions(kb: string | null | undefined): string {
  const digits = String(kb || "").replace(/^kb/i, "").replace(/\D/g, "");
  const tag = digits ? `KB${digits}` : "KB<nnnnnnn>";
  const file = digits ? `windows10.0-kb${digits}-x64.msu` : "windows10.0-kb<nnnnnnn>-x64.msu";
  const key = digits || "<nnnnnnn>";
  return [
    `Cache ${tag} for offline dispatch:`,
    `1. Download the MSU from the Microsoft Update Catalog (https://www.catalog.update.microsoft.com/Search.aspx?q=${tag})`,
    `2. Save it as agent/dist/msu/${file}`,
    `3. Add its filename + sha256 to agent/dist/msu-catalog.json:`,
    `{`,
    `  "${key}": {`,
    `    "file": "${file}",`,
    `    "sha256": "<sha256 of the .msu file>"`,
    `  }`,
    `}`,
    `4. Re-check GET /api/v1/lifecycle/kb-lookup/<CVE> — the KB should show as installable (catalogued), then re-dispatch.`,
  ].join("\n");
}

/** "state · Nd past EOL · <eolDate>" lifecycle line for the finding drawer /
 * evidence views. Accepts the device-relation fields (lifecycleState /
 * daysSinceEol) or the detector evidence shape (state / daysSinceEol /
 * eolDate); unknown state renders literally so missing data never blanks. */
export function formatDeviceLifecycle(input: {
  state?: unknown; lifecycleState?: unknown; daysSinceEol?: unknown; eolDate?: unknown;
} | null | undefined): string {
  const raw = input && typeof input === "object" ? input : {};
  const state = String((raw as any).state ?? (raw as any).lifecycleState ?? "unknown").trim() || "unknown";
  const days = (raw as any).daysSinceEol;
  const daysPart = typeof days === "number" && Number.isFinite(days) && days > 0 ? `${days}d past EOL` : null;
  const eolDate = (raw as any).eolDate != null && String((raw as any).eolDate).trim()
    ? String((raw as any).eolDate).trim()
    : null;
  return [state, daysPart, eolDate].filter(Boolean).join(" · ");
}

/** Clarifying note condition: a linked task is verified but the finding is
 * still open — the verified version vs the still-affected installed version. */
export function shouldShowVerifiedOpenNote(findingStatus: unknown, linkedTasks: unknown): boolean {
  const st = String(findingStatus || "").toLowerCase();
  if (st !== "open" && st !== "triaged") return false;
  if (!Array.isArray(linkedTasks)) return false;
  return linkedTasks.some((t: any) => {
    const s = String(t?.status || "").toLowerCase();
    return s === "verified" || s === "verified_fixed";
  });
}

/** Audit window-scope note condition: re-exported above from
 *  lib/audit-pagination, where it now keys off the scope the SERVER states
 *  (`chainValidOf: "page"`) rather than the old proxy "a filter is active".
 *  That proxy went quiet on an unfiltered page — the exact case where a bare
 *  CHAIN VALID badge reads as a verdict on the whole ledger. */


/** Normalize a tier deep-link value ("4" → "T4", "t4" → "T4", passthrough). */
export function normalizeTierParam(raw: string | null | undefined): string {
  const v = String(raw || "").trim().toUpperCase();
  if (/^[1-5]$/.test(v)) return `T${v}`;
  if (/^T[1-5]$/.test(v)) return v;
  return String(raw || "").trim();
}

/** Parse the devices list deep-link params (?q=&status=&os=&tier=).
 * status vocabulary: "online" | "offline" | "" only. */
export function parseDevicesParams(sp: URLSearchParams): { q: string; status: string; os: string; tier: string } {
  const statusRaw = String(sp.get("status") || "").trim().toLowerCase();
  return {
    q: sp.get("q") || "",
    status: statusRaw === "online" || statusRaw === "offline" ? statusRaw : "",
    os: sp.get("os") || "",
    tier: normalizeTierParam(sp.get("tier") || ""),
  };
}
