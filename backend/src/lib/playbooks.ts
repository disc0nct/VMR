/**
 * Task 6 Phase D — playbooks engine: YAML `trigger:` loader + dry-run gate.
 *
 * Spec L145-150: playbooks YAML (`/playbooks/*.yaml`, signed) with
 * `- trigger: kev_added / condition: risk > 90 / actions: [...]`.
 * Repo reality: ansible/playbooks/*.yml are F06 AWX-executed remediation
 * playbooks (no vmr trigger headers yet). The AWX EXECUTION PATH is the single
 * `remediation/awx.ts` `triggerAwxJob` launch, whose every result is judged by
 * `remediation/awx-receipt.ts` `classifyAwxLaunch` before any caller reports a
 * dispatch (`POST /remediations/:id/dispatch`, `POST /policies/:id/trigger`,
 * `POST /integrations/awx/dispatch`). It used to name a SECOND launch path here
 * instead — `integration/dispatcher.ts dispatchToAWX` — which had no caller,
 * minted an `awx-error-<timestamp>` job id for launches that never happened, and
 * was deleted in BE-047. A new launch belongs in `awx.ts`, classified, not here.
 *
 * This module is the trigger/dry-run half, deliberately dependency-free
 * (no YAML package vendored — backend/package.json has none and the root
 * lockfile rules forbid hand-edits):
 *   - listPlaybooks(dir): read-only scan of *.yml/*.yaml, line-parsed for
 *     trigger headers, `check_mode` and dryRun vars. Never throws
 *     (unreadable files/dirs are skipped) so scheduler sweeps stay safe.
 *     Dual trigger shape (ansible-validity): real ansible/playbooks/*.yml
 *     carry `# trigger: <name>` YAML comments (a `- trigger:` list item is
 *     NOT a valid Ansible play — no `hosts` — and breaks `ansible-playbook`
 *     with an invalid-play error), while backend/tests/fixtures/playbooks/
 *     keep the `- trigger: <name>` list-item shape (test-only, never
 *     executed by ansible). The loader accepts BOTH; both shapes share the
 *     same restricted trigger vocabulary (`kev_added` per spec L145-150).
 *   - findByTrigger(defs, name): spec L145 trigger matching.
 *   - assertDryRunGate(task, def): a dryRun task may only ride a playbook
 *     with check_mode support (mirrors the F06 `check_mode: dryRun` branch
 *     in linux_patch.yml); refusal is a 409-shaped {ok:false,error}, never
 *     a silent full run.
 *
 * KEV 2-approval enforcement itself already lives in approval.ts +
 * remediation/routes.ts approveTaskById (locked by the engine test suite);
 * the playbook trigger layer never bypasses it — schedule still runs
 * dispatchTaskCore gates.
 */
import fs from 'node:fs';
import path from 'node:path';

export interface PlaybookDef {
  file: string;
  name: string | null;
  trigger: string | null;
  condition: string | null;
  hasCheckMode: boolean;
  hasDryRunVar: boolean;
}

const TRIGGER_RE = /^\s*-\s*trigger\s*:\s*([A-Za-z0-9_.-]+)\s*$/;
const TRIGGER_INLINE_RE = /^\s*trigger\s*:\s*([A-Za-z0-9_.-]+)\s*$/;
// Comment-header shape for REAL playbooks (ansible-valid: pure comment, never
// a play): `# trigger: <name>` — same restricted vocabulary as list items.
// List-item support is kept for backend/tests/fixtures (test-only files).
const TRIGGER_COMMENT_RE = /^\s*#\s*trigger\s*:\s*([A-Za-z0-9_.-]+)\s*$/;
const CONDITION_RE = /^\s*condition\s*:\s*(.+?)\s*$/;
// Comment companion for real playbooks: `# condition: <expr>` (same reason).
const CONDITION_COMMENT_RE = /^\s*#\s*condition\s*:\s*(.+?)\s*$/;
const PLAY_NAME_RE = /^\s*-\s*name\s*:\s*(.+?)\s*$/;

/** Line-parse one playbook file (see module note: no YAML dep by design). */
export function parsePlaybookYaml(text: string, file: string): PlaybookDef {
  const def: PlaybookDef = {
    file,
    name: null,
    trigger: null,
    condition: null,
    hasCheckMode: false,
    hasDryRunVar: false,
  };
  const lines = String(text || '').split('\n');
  for (const line of lines) {
    if (!def.trigger) {
      const m = TRIGGER_RE.exec(line) || TRIGGER_INLINE_RE.exec(line) || TRIGGER_COMMENT_RE.exec(line);
      if (m) def.trigger = m[1];
    }
    if (!def.condition) {
      const m = CONDITION_RE.exec(line) || CONDITION_COMMENT_RE.exec(line);
      if (m) def.condition = m[1].slice(0, 256);
    }
    if (!def.name) {
      const m = PLAY_NAME_RE.exec(line);
      if (m) def.name = m[1].slice(0, 256);
    }
    if (!def.hasCheckMode && /check_mode\s*:/.test(line)) def.hasCheckMode = true;
    if (!def.hasDryRunVar && /dry_?run/i.test(line)) def.hasDryRunVar = true;
    if (def.trigger && def.condition && def.name && def.hasCheckMode && def.hasDryRunVar) break;
  }
  return def;
}

/** Read-only scan of a playbooks directory. Never throws. */
export function listPlaybooks(dir: string): PlaybookDef[] {
  let entries: string[] = [];
  try {
    entries = fs.readdirSync(dir).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml')).sort();
  } catch (e) {
    // BE-068: an unreadable directory is not an empty directory. This function
    // has no production caller today, so the consequence is latent rather than
    // live - which is exactly why the reporting is added now, while the cost is
    // a log line, rather than when the first caller arrives and finds a list it
    // cannot tell apart from an operator who simply has no playbooks.
    console.warn(`[playbooks] playbook listing FAILED - ${dir} could not be listed: ${String((e as any)?.message || e).slice(0, 200)}`);
    return [];
  }
  const out: PlaybookDef[] = [];
  for (const f of entries) {
    try {
      const text = fs.readFileSync(path.join(dir, f), 'utf8');
      out.push(parsePlaybookYaml(text, f));
    } catch {
      // Unreadable playbook: skip (scheduler must never crash on one bad file).
    }
  }
  return out;
}

/** Spec L145 trigger matching (exact, case-sensitive: `kev_added`). */
export function findByTrigger(defs: PlaybookDef[], trigger: string): PlaybookDef[] {
  return (defs || []).filter((d) => d.trigger === trigger);
}

/** A playbook supports dry-run when it honors check_mode (F06 branch). */
export function dryRunSupported(def: PlaybookDef | null | undefined): boolean {
  return !!def && (def.hasCheckMode || def.hasDryRunVar);
}

export interface DryRunGate {
  ok: boolean;
  error?: string;
}

/**
 * Dry-run/check-mode gate: dryRun tasks ride ONLY check_mode-capable
 * playbooks. Non-dry-run tasks always pass (no behavior change).
 */
export function assertDryRunGate(task: { dryRun?: boolean } | null, def: PlaybookDef | null | undefined): DryRunGate {
  if (!task?.dryRun) return { ok: true };
  if (dryRunSupported(def)) return { ok: true };
  return {
    ok: false,
    error: `dry-run task refused: playbook '${def?.file || 'unknown'}' has no check-mode support — refusing a silent full run (set dryRun:false for live execution or use a check_mode playbook)`,
  };
}
