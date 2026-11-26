/**
 * Remediation task params, in words.
 *
 * The device page rendered `JSON.stringify(t.paramsJson).slice(0, 80)` — a
 * truncated JSON document with a dangling brace, no labels and no way to see
 * the rest. `{"pkg":"openssl","targetVersion":"3.0.14"}` is two facts an
 * operator needs; `{"pkg":"openssl","targetVersion` is neither. This module is
 * the one derivation both surfaces use, so the queue and the host page cannot
 * describe the same task differently.
 *
 * Pure and dependency-free: it is rendered in a table cell, in a tooltip, and
 * tested without a DOM. The device page is its only caller today; the queue has
 * no params column, so it is not yet shown there.
 */

export interface TaskParamPair {
  /** The raw key, for `key`/debugging. */
  key: string;
  /** A short human label. */
  label: string;
  /** The value as display text (booleans as yes/no, objects compact JSON). */
  value: string;
}

const LABELS: Record<string, string> = {
  pkg: "package",
  package: "package",
  from: "from",
  to: "to",
  targetVersion: "target",
  target: "target",
  version: "version",
  kb: "KB",
  name: "name",
  service: "service",
  key: "key",
  cve: "CVE",
  cveId: "CVE",
  windowId: "window",
  purge: "purge",
  reboot: "reboot",
  restart: "restart",
  allowThirdPartyFallback: "third-party bundle",
  script: "script",
  path: "path",
  url: "URL",
  sha256: "sha256",
  severity: "severity",
  riskScore: "risk",
};

/** Parse a params value that may be an object, a JSON string, or junk. */
export function taskParamsObject(raw: unknown): Record<string, unknown> {
  let value: unknown = raw;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      return {};
    }
  }
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function displayValue(value: unknown): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map((v) => String(v)).join(", ");
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/**
 * Ordered, labelled pairs for a task's params. Known keys keep their natural
 * (action-first) order; unknown keys follow alphabetically, so a new param is
 * still shown rather than silently dropped.
 */
export function taskParamPairs(raw: unknown): TaskParamPair[] {
  const obj = taskParamsObject(raw);
  const known = Object.keys(LABELS);
  const keys = [
    ...known.filter((k) => k in obj),
    ...Object.keys(obj)
      .filter((k) => !known.includes(k))
      .sort(),
  ];
  const out: TaskParamPair[] = [];
  for (const key of keys) {
    const value = displayValue(obj[key]);
    if (value === null) continue;
    out.push({ key, label: LABELS[key] ?? key, value });
  }
  return out;
}

/**
 * One-line summary for a table cell: `package openssl · target 3.0.14`.
 * `maxPairs` keeps a long params blob from crowding a row; the remainder is
 * reported as `+N more` (and the caller should offer the full object on hover).
 */
export function taskParamSummary(raw: unknown, maxPairs = 4): string {
  const pairs = taskParamPairs(raw);
  if (!pairs.length) return "—";
  const shown = pairs.slice(0, Math.max(1, maxPairs));
  const rest = pairs.length - shown.length;
  return shown.map((p) => `${p.label} ${p.value}`).join(" · ") + (rest > 0 ? ` · +${rest} more` : "");
}
