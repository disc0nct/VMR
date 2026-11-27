/**
 * One normalization for a posture report, shared by every ingest arm.
 *
 * The ingest route is a TRUST BOUNDARY: the agent's `failed`/`warned` counts
 * and duplicate check rows are claims, not facts. A tool can legitimately emit
 * several rows for one test (Lynis SSH-7408 emits one per option), and a buggy
 * agent can repeat a check. The platform's model is ONE finding per check id,
 * because remediation is proposed and verified per check id, so the server
 * merges instead of storing whatever it was handed:
 *
 *   - status: fail wins over warn (a check that failed cannot be downgraded by
 *     a second warning row);
 *   - severity: the highest severity the tool reported, with fail/warn as the
 *     fallback when it reported none;
 *   - title/cisId: the first non-empty value;
 *   - detail/suggestion: every distinct non-empty value, bounded to the
 *     ingest schema's 2000-character columns with an explicit marker.
 */
export type PostureSeverity = 'high' | 'medium' | 'low' | 'info';
export type PostureStatus = 'fail' | 'warn';

export interface PostureFindingInput {
  checkId: string;
  title?: string;
  severity?: PostureSeverity;
  status: PostureStatus;
  cisId?: string;
  detail?: string;
  suggestion?: string;
}

export interface NormalizedPostureFinding {
  checkId: string;
  title: string;
  severity: PostureSeverity;
  status: PostureStatus;
  cisId?: string;
  detail?: string;
  suggestion?: string;
}

const SEVERITY_RANK: Record<PostureSeverity, number> = { info: 0, low: 1, medium: 2, high: 3 };
const RANK_SEVERITY: PostureSeverity[] = ['info', 'low', 'medium', 'high'];

function text(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function rankOf(severity: PostureSeverity | undefined, status: PostureStatus): number {
  if (severity && Object.prototype.hasOwnProperty.call(SEVERITY_RANK, severity)) return SEVERITY_RANK[severity];
  return status === 'fail' ? 3 : 2;
}

function pushUnique(list: string[], value: string): void {
  if (!value) return;
  if (!list.includes(value)) list.push(value);
}

/** Join distinct values under the schema cap; mark a truncation explicitly. */
function joinBounded(values: string[], limit = 1900): string | undefined {
  if (!values.length) return undefined;
  let out = '';
  for (const value of values) {
    const next = out ? `; ${value}` : value;
    if (out.length + next.length > limit) {
      return `${out}${out ? '; ' : ''}[truncated]`;
    }
    out += next;
  }
  return out || undefined;
}

export function normalizePostureFindings(findings: readonly PostureFindingInput[]): NormalizedPostureFinding[] {
  const groups = new Map<string, {
    checkId: string;
    title: string;
    cisId: string;
    status: PostureStatus;
    rank: number;
    details: string[];
    suggestions: string[];
  }>();

  for (const finding of findings) {
    const checkId = text(finding?.checkId).toUpperCase();
    if (!checkId) continue;
    const status: PostureStatus = finding.status === 'fail' ? 'fail' : 'warn';
    let group = groups.get(checkId);
    if (!group) {
      group = { checkId, title: '', cisId: '', status, rank: -1, details: [], suggestions: [] };
      groups.set(checkId, group);
    }
    if (!group.title) group.title = text(finding.title);
    if (!group.cisId) group.cisId = text(finding.cisId);
    if (status === 'fail') group.status = 'fail';
    group.rank = Math.max(group.rank, rankOf(finding.severity, status));
    pushUnique(group.details, text(finding.detail));
    pushUnique(group.suggestions, text(finding.suggestion));
  }

  const rows: NormalizedPostureFinding[] = [];
  for (const group of groups.values()) {
    const severity = RANK_SEVERITY[Math.max(0, Math.min(3, group.rank))] ?? 'medium';
    const detail = joinBounded(group.details);
    const suggestion = joinBounded(group.suggestions);
    rows.push({
      checkId: group.checkId,
      title: group.title || group.checkId,
      severity,
      status: group.status,
      ...(group.cisId ? { cisId: group.cisId } : {}),
      ...(detail ? { detail } : {}),
      ...(suggestion ? { suggestion } : {}),
    });
  }
  rows.sort((a, b) => a.checkId.localeCompare(b.checkId));
  return rows;
}

/** The only counts the server stores/uses for verification. */
export function derivePostureCounts(findings: readonly Pick<NormalizedPostureFinding, 'status'>[]): { failed: number; warned: number } {
  let failed = 0;
  let warned = 0;
  for (const finding of findings) {
    if (finding.status === 'fail') failed += 1;
    else warned += 1;
  }
  return { failed, warned };
}

function timeOf(value: Date | string | null | undefined): number | null {
  if (value instanceof Date) {
    const at = value.getTime();
    return Number.isFinite(at) ? at : null;
  }
  if (typeof value === 'string' && value.trim()) {
    const at = Date.parse(value);
    return Number.isFinite(at) ? at : null;
  }
  return null;
}

/**
 * The instant a report describes. `auditedAt` is the agent's audit time;
 * `createdAt` is only the ingestion time, used for legacy rows. Ordering by
 * this value is what keeps a delayed queued report from becoming "latest"
 * after a fresher one.
 */
export function effectivePostureTime(audit: { auditedAt?: Date | string | null; createdAt: Date | string }): number {
  return timeOf(audit.auditedAt) ?? timeOf(audit.createdAt) ?? 0;
}
