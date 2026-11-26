/**
 * Policy config, in words.
 *
 * The Policies table printed `JSON.stringify(configJson)` — one raw blob per
 * row, truncated at 250px, so every row lost exactly the tail that made it
 * specific (a maintenance window's duration, an exclusion's expiry, an
 * auto-remediation policy's allowed actions). This is a pure, tested
 * derivation for the table cell; the raw JSON stays available on hover.
 */
import { humanSchedule } from "./maintenance-cron";

function configObject(raw: unknown): Record<string, any> {
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }
  return raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, any>) : {};
}

function scalar(value: unknown): string {
  if (Array.isArray(value)) return value.map((v) => String(v)).join(", ");
  if (value && typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** "servers · daily at 02:00 · criticality >= 4" */
function fallback(c: Record<string, any>, limit = 4): string {
  const parts = Object.entries(c)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .slice(0, limit)
    .map(([k, v]) => `${k}: ${scalar(v)}`);
  const rest = Object.keys(c).length - parts.length;
  if (!parts.length) return "no settings";
  return parts.join(" · ") + (rest > 0 ? ` · +${rest} more` : "");
}

export function policySummary(type: string, raw: unknown): string {
  const c = configObject(raw);
  switch (String(type)) {
    case "scan_freq": {
      const parts: string[] = [];
      if (c.group) parts.push(`group ${c.group}`);
      if (c.cron) parts.push(humanSchedule({ cron: String(c.cron), timezone: "UTC" }).toLowerCase());
      if (typeof c.interval_hours === "number") parts.push(`every ${c.interval_hours}h`);
      if (typeof c.intervalHours === "number") parts.push(`every ${c.intervalHours}h`);
      if (typeof c.criticality === "number") parts.push(`criticality >= ${c.criticality}`);
      return parts.length ? parts.join(" · ") : fallback(c);
    }
    case "sla": {
      const order: Array<[string, string]> = [
        ["kev", "KEV"],
        ["critical", "critical"],
        ["high", "high"],
        ["medium", "medium"],
        ["low", "low"],
      ];
      const parts = order.filter(([k]) => c[k]).map(([k, label]) => `${label} ${scalar(c[k])}`);
      return parts.length ? parts.join(" · ") : fallback(c);
    }
    case "auto_remediate": {
      const parts: string[] = [];
      if (typeof c.riskThreshold === "number") parts.push(`risk >= ${c.riskThreshold}`);
      if (Array.isArray(c.allowActions)) parts.push(c.allowActions.map(String).join(", "));
      if (c.requireApproval === true) parts.push("approval required");
      if (c.requireApproval === false) parts.push("no approval");
      if (typeof c.kevRequiresTwoApprovals === "boolean") parts.push(c.kevRequiresTwoApprovals ? "KEV needs two approvers" : "KEV needs one approver");
      return parts.length ? parts.join(" · ") : fallback(c);
    }
    case "maintenance_window": {
      const parts: string[] = [];
      if (c.group) parts.push(String(c.group));
      if (c.cron) parts.push(humanSchedule({ cron: String(c.cron), timezone: String(c.timezone || "UTC") }));
      if (typeof c.durationHours === "number") parts.push(`${c.durationHours}h window`);
      if (c.timezone && !c.cron) parts.push(String(c.timezone));
      return parts.length ? parts.join(" · ") : fallback(c);
    }
    case "exclusion": {
      const parts: string[] = [];
      if (c.cve) parts.push(String(c.cve));
      if (c.deviceId) parts.push(String(c.deviceId));
      if (c.reason) parts.push(String(c.reason));
      if (c.expiresAt) parts.push(`expires ${String(c.expiresAt)}`);
      return parts.length ? parts.join(" · ") : fallback(c);
    }
    default:
      return fallback(c);
  }
}
