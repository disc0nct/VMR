/* Shared human-readable formatters for VMR dashboard widgets.
   Frozen exports — other agents import these by name. Do not rename. */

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
  pip_update: "Python package update",
  npm_update: "Node package update",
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
  verified: "Verified",
  verified_fixed: "Verified fixed",
  rolled_back: "Rolled back",
  rejected: "Rejected",
  open: "Open",
  triaged: "Triaged",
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
 * target) routes to the language package managers; everything else keeps the
 * OS package manager. Returns action + safe pkg/targetVersion (first fixed
 * version only — trivy fixed lists like "2.0.6, 1.26.17" are not installable
 * as-is, and "None" means no pinned fix known).
 */
export function pickRemediationAction(f: any): { action: "pip_update" | "npm_update" | "pkg_update"; pkg: string; targetVersion: string } {
  const ev: any = f?.evidenceJson || {};
  const target = String(ev.target || "");
  const pkg = String(ev.software?.name || ev.pkg || "");
  const rawFixed = String(f?.vulnerability?.fixedVersion || "latest");
  const firstFixed = (rawFixed.split(",")[0] || "").trim() || "latest";
  const pinned = /^none$/i.test(firstFixed) ? "latest" : firstFixed;
  if (/python|pip|site-packages|dist-packages/i.test(target)) return { action: "pip_update", pkg, targetVersion: pinned };
  if (/npm|node\.js|javascript/i.test(target)) return { action: "npm_update", pkg, targetVersion: pinned };
  return { action: "pkg_update", pkg, targetVersion: rawFixed || "latest" };
}
