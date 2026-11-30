"use client";
import { useEffect, useRef, useState } from "react";
import { Check, Download, Radar, RefreshCw, RotateCcw, Trash2 } from "lucide-react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, Skeleton } from "../../components/ui";
import { PopupToast } from "../../components/toast";
import { useAuth } from "../../components/auth";
import { useCapability, capabilityFor } from "../../components/rbac";
import { AlertDialog, Alert, Chip, Input, ProgressBar, Switch, Tooltip, Button as HeroButton } from "@heroui/react";
import { fetchApi, fetchRaw, getApiBase } from "../../components/api";
import { actionResultFromError, actionResultFromResponse, type ActionResult } from "../../lib/action-result";
import { unavailableAction, unavailableReason, reasonText } from "../../lib/unavailable-action";
import { API_CONTRACT_ERROR_CODE } from "../../components/api";
import { AiFeatureSettings } from "../../components/ai-feature-settings";

/**
 * Bytes as MB, for the install progress readout.
 *
 * Deliberately the same unit the card already prints the DB seed in
 * (`(sizeBytes / 1048576).toFixed(0)} MB`), because two different scales on one
 * card is how "12 MB downloaded" ends up next to "120 MB" and reads as a bug.
 */
function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "-";
  return `${(n / 1048576).toFixed(0)} MB`;
}

/**
 * The mirrored posture auditors, as this card presents them.
 *
 * DISPLAY strings live here and not in the API response: the label, the
 * description and the on-disk artifact are console copy, and the server should
 * not be asked to render prose for a web page. What the server DOES own is the
 * version state, and that arrives under `posture.tools[kind]`.
 *
 * `kind` is the wire name and must match `PostureToolKind` in the backend - it
 * is what POST /settings/posture/install is called with.
 */
const POSTURE_ROWS = [
  { kind: "lynis", name: "Lynis", desc: "Read-only Linux hardening audits (score + CIS-mapped findings), mirrored on this server", artifact: "agent/dist/posture/lynis-*.tar.gz" },
  { kind: "apotrope", name: "Apotrope", desc: "Read-only Windows hardening audits, 21H2+ only, mirrored on this server", artifact: "agent/dist/posture/apotrope.exe" },
] as const;

/**
 * The one report channel for a settings mutation.
 *
 * `ActionResult` is the typed contract (P1 Task 8's vocabulary, consumed here as
 * this task's plan requires): the STATUS is decided by the server's code and the
 * HTTP status, never by searching an English sentence. The page used to pass
 * `ok={msgOk}` and let `PopupToast` infer the rest from the message text, which
 * is how "Couldn't save the setting (503): Settings require DB" — a database
 * outage on a platform-wide auto-remediation write — was rendered as a green
 * checkmark: none of /fail|error|requires|network|invalid|refused|expired/
 * appear in it.
 */
/** Human-readable names for settings keys — the popup toast shows these,
 *  never the raw snake_case key. */
const SETTING_LABELS: Record<string, string> = {
  auto_remediation_enabled: "Auto-remediation",
  auto_verify_remediation: "Auto-verify after remediation",
  package_mirror_retain_server: "Keep packages on server",
  trivy_auto_update_engine: "Auto-update engine binary",
  trivy_auto_update_db: "Auto-update database (trivy-db)",
  maintenance_windows: "Maintenance windows",
  kev_two_approvals: "KEV requires two approvals",
  default_scan_group: "Default scan group",
  scan_frequency_hours: "Scan frequency",
};

function labelFor(key: string): string {
  return SETTING_LABELS[key] || key.replace(/_/g, " ");
}

/**
 * The settings MAP, or null when the body is not one.
 *
 * The map-shaped sibling of `requireArrayField` (`components/api.ts`): a MISSING
 * `settings` key is a failure, not an empty configuration, and a value that is
 * not a string is not a setting. The old page read `d.settings` in an `if` with
 * no else, so every one of those bodies left the switches showing their
 * hardcoded literals as though they had been read.
 */
export function readSettingsMap(body: unknown): Record<string, string> | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const raw = (body as Record<string, unknown>).settings;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v !== "string") return null;
    out[k] = v;
  }
  return out;
}

function settingFailure(e: unknown, key: string, roleLabel: string, needsRole: string): ActionResult {
  const label = labelFor(key);
  const err = (e ?? {}) as { status?: unknown; code?: unknown; message?: unknown };
  const body: Record<string, unknown> = {};
  if (typeof err.code === "string" && err.code.trim()) body.code = err.code.trim();
  if (typeof err.message === "string" && err.message.trim()) body.error = err.message;
  const httpStatus = typeof err.status === "number" ? err.status : null;

  if (httpStatus === null) {
    // No HTTP status at all: the request never got an answer.
    if (typeof body.code === "string" && body.code === API_CONTRACT_ERROR_CODE) {
      return { ok: false, status: "danger", code: body.code, message: `${label}: ${String(body.error ?? "")}` };
    }
    return { ok: false, status: "danger", code: "NETWORK", message: `${label}: Network error — cannot reach API (is backend on :3001?)` };
  }
  const r = actionResultFromResponse({ ok: false, status: httpStatus, body });
  // A 401/403 is a PERMISSION answer. Say that in the operator's words, keyed on
  // the code the server sent — not on the words of whatever message it chose.
  // `needsRole` is the shared table's minimum (PERM_MAP via `capabilityFor`),
  // NOT a literal: a hard-coded "SuperAdmin" here is the second answer to a
  // question the permission table already answers.
  if (r.code === "FORBIDDEN" || r.code === "AUTH_REQUIRED") {
    return { ...r, message: `${label} needs ${needsRole} permissions — you are signed in as ${roleLabel}.` };
  }
  // Anything else: lead with the STATUS and the CODE, because the server's own
  // sentence rarely says what happened. "Auto-remediation: Settings require DB"
  // leaves an operator unable to tell a refused write from a lost one and unable
  // to tell whether to retry — the code is `DB_UNAVAILABLE` and it is retryable.
  const code = r.code ? ` ${r.code}` : "";
  return { ...r, message: `${label} was NOT saved (${httpStatus}${code}): ${r.message}` };
}

function settingSuccessMessage(key: string, serverValue: string): string {
  const label = labelFor(key);
  if (key === "auto_remediation_enabled") {
    return serverValue === "true"
      ? "Auto-remediation is now ON — vulnerable packages will be patched automatically after each scan."
      : "Auto-remediation is now OFF — agents will no longer patch automatically.";
  }
  if (key === "auto_verify_remediation") {
    return serverValue === "true"
      ? "Auto-verify is now ON — successful tasks are re-scanned and verified automatically."
      : "Auto-verify is now OFF — successful tasks wait for a manual Verify click.";
  }
  if (serverValue === "true" || serverValue === "false") {
    return `${label} is now ${serverValue === "true" ? "ON" : "OFF"}.`;
  }
  return `${label} is now ${serverValue}.`;
}

/**
 * The page's anchored sections — the ONE list the rail, the mobile chips and the
 * scroll-spy all read.
 *
 * Module scope, not component scope: the scroll-spy effect closes over this, and a
 * list rebuilt on every render would give that effect a new identity each pass.
 * It was already the single source for the old button row ("rendered from this
 * list ... so sections stay in sync with navigation by construction"); the rail
 * inherits that guarantee rather than restating the five names.
 *
 * EXPORTED for the same reason `Toggle` is: the hooks host cannot mount child
 * components, so a test of the rail's active section has no other way to learn
 * how many sections there should be — and a rail that silently dropped one would
 * otherwise be indistinguishable from a rail that worked.
 */
export const SECTIONS = [
  { id: "automation", label: "Automation" },
  { id: "scanning", label: "Scanning" },
  { id: "mirrors", label: "Mirrors" },
  { id: "platform", label: "Platform" },
  { id: "ai-assistant", label: "AI Assistant" },
  { id: "danger", label: "Danger zone" },
] as const;

/**
 * How far below the top of the scroll container a section counts as "reached".
 *
 * There are TWO different headers in this shell and conflating them is what makes
 * this number look wrong:
 *
 *  - The Shell's TopBar (`h-14`, components/shell.tsx:316) is a SIBLING of `main`
 *    in a `h-screen` flex column. It does not scroll and it is not sticky, so it
 *    is already excluded from `scroller.getBoundingClientRect().top`. It has no
 *    bearing on this number at all.
 *  - The page's own `PageHeader` is passed to `Shell` as CHILDREN and is rendered
 *    INSIDE `main` (components/shell.tsx:344-346), so it IS part of the scrolled
 *    content. With `Content`'s `lg:p-6` top padding that is roughly 56 + 24 = 80px
 *    of this page's own chrome sitting at the top of the scrollport.
 *
 * So 96 is that chrome (~80px) plus a little deliberate lag: a section is
 * announced once its heading has cleared the page's own header and padding rather
 * than the instant its first pixel crosses the scrollport edge, which is what
 * stops the rail flickering through every section on a fast flick-scroll.
 *
 * The do-not-set-this-to-0 guard that used to sit here was justified by a claim
 * that was simply false ("the header is already excluded"). It is restated above
 * in terms that are checkable against shell.tsx instead.
 */
const SECTION_ACTIVATION_OFFSET_PX = 96;

/**
 * The element whose scroll position decides the answer: the Shell's `main`, which
 * is `flex-1 overflow-y-auto` (components/shell.tsx).
 *
 * PURE, and exported for the same reason `pickActiveSection` is. It looks like a
 * one-liner with nothing to get wrong, which is exactly why it needs a test: the
 * app scrolls an inner element rather than the window, so the difference between
 * this returning the scroller and returning `null` is the difference between a
 * working scroll-spy and one that is silently dead while every other test in the
 * suite stays green. A `window` listener — or no listener at all — produces no
 * test failure anywhere else, so this is where that claim is pinned.
 */
export function resolveScroller(el: Element | null): Element | null {
  return el?.closest("main") ?? null;
}

/**
 * Whether the reader has genuinely reached the end of the content.
 *
 * The scrollability check is load-bearing, not defensive noise. `scrollTop + height
 * >= scrollHeight` is trivially TRUE at `scrollTop === 0` whenever the content is
 * not taller than the scrollport — so without this guard a short page (a tall
 * display, an aggressive browser zoom, a card that renders shorter than it used
 * to) would report "at the bottom" on first paint and the rail would open
 * claiming the reader was in the LAST section, having read none of them.
 *
 * `slack` absorbs the sub-pixel residue between the rounded `scrollHeight` /
 * `clientHeight` and a fractional `scrollTop`; only `scrollTop` can be
 * fractional, so the residual is under 1px and 2 is ample.
 */
export function isAtBottom(
  m: { scrollTop: number; clientHeight: number; scrollHeight: number },
  slack = 2,
): boolean {
  if (m.scrollHeight <= m.clientHeight + slack) return false; // not scrollable: "bottom" is not a position
  return m.scrollTop + m.clientHeight >= m.scrollHeight - slack;
}

/**
 * Which section the reader is in, as a PURE decision over measured positions.
 *
 * WHY THIS IS NOT IN THE EFFECT. The interesting part of a scroll-spy is not the
 * listener, it is the rule for "which section am I in", and that rule is exactly
 * what cannot be observed in this repository's test environment: the app's scroll
 * container is a real element with real layout, so under the node-based hooks host
 * every `getBoundingClientRect()` is zeros and any DOM-level assertion about the
 * active section would pass or fail for reasons that have nothing to do with this
 * code. Extracting the rule makes the part worth testing testable, and leaves the
 * effect as nothing but measurement and cleanup.
 *
 * THE RULE. The active section is the LAST one whose top has reached the
 * activation line — not the first, and not the nearest. Nearest-centre flips while
 * a tall section is being read, which is precisely when the answer should be
 * stable.
 *
 * `atBottom` is a separate input, not a special case folded into the loop: the
 * last section is often short enough that its top NEVER reaches the line, so
 * scrolling to the very end would otherwise leave the rail highlighting
 * "Platform" while the reader is looking at the Danger zone.
 */
export function pickActiveSection(
  tops: readonly { id: string; top: number }[],
  line: number,
  atBottom: boolean,
): string | null {
  if (tops.length === 0) return null;
  if (atBottom) return tops[tops.length - 1]!.id;
  let current = tops[0]!.id;
  for (const s of tops) {
    if (s.top <= line) current = s.id;
  }
  return current;
}

// Module-scope Toggle (hoisted out of SettingsPage so it is not re-created on
// every render). `k` is the platform-setting key — kept for readability, not
// used in the render body. `on === null` is the third state: UNKNOWN, meaning
// the server never answered, which must not be drawn as a value.
//
// EXPORTED, deliberately: the app's React-hooks host runs the page under test
// and exactly one declared "seam" component, because it cannot mount child
// components. Without this export the eight switches on this page are opaque
// elements in the page's output and nothing can observe whether a keyboard
// reaches them (app/accessible-actions.test.tsx passes it as the seam). The
// same reason lib/filter-query.ts exports QueryParamsReader.
export function Toggle({ k, label, desc, on, onToggle, disabled, reason }: { k: string; label: string; desc: string; on: boolean | null; onToggle: () => void; disabled?: boolean; reason?: string }) {
  const unknown = on === null;
  /* FE-010: the switch used to sit inside a `Tooltip.Trigger`, which HeroUI
     renders as its own `div role="button"` with a tabIndex - so eight settings
     switches were sixteen Tab stops, and half of them announced a button that
     activates nothing. The switch is now the only control while it is usable,
     and while it is NOT usable it is out of the tab order, so the explanation
     gets its own single named focusable target (a SIBLING, never a wrapper)
     and the visible reason line above keeps saying the same words. */
  const explained = Boolean(disabled && reason);
  return (
    <div className="flex items-start justify-between gap-4 py-3 border-b border-[var(--border-default)] last:border-0">
      <div className="flex-1 min-w-0">
        <div className="text-sm font-medium text-text-primary">{label}</div>
        <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
        {disabled && reason && <div className="text-xs text-text-muted mt-1">{reason}</div>}
      </div>
      <div className="flex items-center gap-2 shrink-0 pt-0.5">
        <Chip color={unknown ? "warning" : on ? "success" : "default"} variant="soft" size="sm">{unknown ? "unknown" : on ? "ON" : "OFF"}</Chip>
        <Switch isSelected={on === true} onChange={() => onToggle()} isDisabled={disabled || unknown} aria-label={label} size="sm">
          <Switch.Content>
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
          </Switch.Content>
        </Switch>
        {explained ? unavailableReason(label, String(reason)) : null}
      </div>
    </div>
  );
}

export default function SettingsPage() {
  const auth = useAuth();
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  /**
   * Did the server actually answer `GET /settings`?
   *
   * "unknown" is a THIRD state and it is the whole point of this task. The page
   * used to keep `settings` at `{}` and the three switches at their hardcoded
   * literals when the read failed, so a 503 rendered a complete, healthy
   * settings page — "Maintenance windows ON", "Auto-remediation OFF" — for a
   * server that had said nothing at all. An unanswered question is not an
   * answer, and it must not be drawn as one.
   */
  const [readState, setReadState] = useState<"loading" | "ok" | "failed">("loading");
  const [notice, setNotice] = useState<ActionResult | null>(null);
  const [autoRem, setAutoRem] = useState(false);
  const [autoVerify, setAutoVerify] = useState(true);
  // Package-mirror retention (v2): ON (default) keeps staged app MSIs on
  // server disk for air-gapped serving; OFF makes the server a pass-through
  // cache (fetch upstream, stream to agent, delete after serving).
  const [retainPkgs, setRetainPkgs] = useState(true);
  const [dangerModal, setDangerModal] = useState<null | "layout" | "settings" | "fleet">(null);
  const [resetConfirm, setResetConfirm] = useState("");
  const [resetResult, setResetResult] = useState("");
  const [resetBusy, setResetBusy] = useState(false);
  // Server truth (settings/routes.ts): PUT /settings, POST /settings/trivy/check,
  // POST /settings/packages/stage and POST /settings/reset are ALL
  // `requireRole('SuperAdmin')` — narrower than the global WRITE_ROLES write
  // gate, so "is this a write" does not answer "may this role write it". The
  // page used to answer with `auth.isSuperAdmin`, a literal role comparison
  // that never consults the shared permission map, and then restated the
  // minimum role in a dozen hand-written strings. `manageSettings` is ONE
  // capability from `components/rbac.tsx`: the decision and the sentence that
  // states it both come from PERM_MAP, so they cannot disagree.
  /* FE-010: the consequence clause is what makes this a REASON. `capabilityFor`
     used to compose "Requires SuperAdmin role — you are Viewer", which named a
     role and nothing about the action: this page has two such buttons (Reset
     settings, Reset fleet data) and a screen-reader user heard the same two
     words twice, learning nothing about what either would have destroyed. The
     clause below says what would change. The role itself is still derived from
     PERM_MAP, so the sentence cannot name the wrong role if the table moves. */
  const manageSettings = useCapability("manage_settings", "rewrites the platform settings this console owns, fleet-wide");
  // The two remaining writes on this page that PUT/POST a route the platform
  // gates MORE loosely than a settings write — and which were offered to every
  // role, so an Analyst and an Auditor each pressed them and ate a 403.
  const previewAutoRemediation = useCapability("preview_auto_remediation", "lists the remediation tasks auto-remediation WOULD create, without creating them");
  const triggerScan = useCapability("trigger_scan", "makes every enrolled host run a vulnerability scan now");
  const canManageSettings = manageSettings.allowed;
  const roleLabel = manageSettings.role;
  /** The same capability, with THIS control's own consequence. */
  const refuses = (does: string) => capabilityFor(roleLabel, "manage_settings", does);
  const known = readState === "ok";

  useEffect(() => { auth.load(); load(); loadTrivy(); loadMirrors(); }, []);

  // --- Trivy engine & DB lifecycle ---
  const [trivy, setTrivy] = useState<any | null>(null);
  const [trivyLoading, setTrivyLoading] = useState(true);
  // Same third state for the trivy read: `trivy?.autoUpdateEngine ?? true` turned
  // "the server said nothing" into a confident ON, and a press from there would
  // have sent `"false"` for a setting the operator never read.
  const [trivyRead, setTrivyRead] = useState<"loading" | "ok" | "failed">("loading");
  const [trivyChecking, setTrivyChecking] = useState(false);
  const [trivyCheckResult, setTrivyCheckResult] = useState("");
  // The explicit install, and its progress. `null` until the server has been
  // asked; the server is the authority on whether an install is running, so the
  // console never decides that on its own.
  const [trivyInstall, setTrivyInstall] = useState<any | null>(null);
  const [trivyInstalling, setTrivyInstalling] = useState(false);
  // Lynis + Apotrope: the same two acts, one row each. `posture` is the server's
  // answer about both tools; the console never derives a version of its own.
  const [posture, setPosture] = useState<any | null>(null);
  const [postureChecking, setPostureChecking] = useState(false);
  const [postureInstall, setPostureInstall] = useState<any | null>(null);
  const [postureStarting, setPostureStarting] = useState<string | null>(null);
  const [postureResult, setPostureResult] = useState("");

  // --- Package + manager mirrors (v2, live state) ---
  const [managers, setManagers] = useState<any | null>(null);
  const [packages, setPackages] = useState<any | null>(null);
  const [mirrorsLoading, setMirrorsLoading] = useState(true);
  /**
   * The scan-group field's in-progress text.
   *
   * It was an uncontrolled `Input` with `defaultValue` and an `onBlur` that read
   * `e.target.value`, so a REFUSED write left the typed group sitting in the
   * field with nothing to undo it — the console went on scheduling the whole
   * fleet's scans into a group the server had never accepted. Controlled, so the
   * write contract can put the server's value back.
   */
  const [groupDraft, setGroupDraft] = useState<string | null>(null);

  // --- The one report channel ---
  const noticeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => { if (noticeTimer.current) clearTimeout(noticeTimer.current); }, []);
  function report(r: ActionResult) {
    if (noticeTimer.current) clearTimeout(noticeTimer.current);
    setNotice(r);
    noticeTimer.current = setTimeout(() => setNotice(null), r.status === "danger" ? 10000 : 5000);
  }

  function loadMirrors() {
    setMirrorsLoading(true);
    Promise.all([
      fetchApi("/agent/managers/manifest").catch(() => null),
      fetchApi("/agent/packages/manifest").catch(() => null),
    ]).then(([m, p]) => {
      setManagers(m);
      setPackages(p);
    }).finally(() => setMirrorsLoading(false));
  }

  // Staged apps, newest first — derived live from the packages manifest.
  const stagedApps: Array<{ name: string; version: string; sizeBytes: number }> = (() => {
    try {
      const apps = packages?.apps;
      if (!apps || typeof apps !== "object") return [];
      return Object.keys(apps).map((name) => ({
        name,
        version: String(apps[name]?.version || "—"),
        sizeBytes: Number(apps[name]?.sizeBytes || 0),
      })).sort((a, b) => a.name.localeCompare(b.name));
    } catch { return []; }
  })();

  function loadTrivy() {
    setTrivyLoading(true);
    return fetchApi("/settings/trivy")
      .then(d => {
        // The two toggles this read drives MUST be booleans in the body. A 200
        // that is missing them is not a reading of "off" — it is no reading at
        // all, and drawing it as OFF would be the same lie as drawing it as ON.
        if (!d || typeof d.autoUpdateEngine !== "boolean" || typeof d.autoUpdateDb !== "boolean") {
          const e: any = new Error("The trivy read did not carry autoUpdateEngine/autoUpdateDb booleans.");
          e.code = API_CONTRACT_ERROR_CODE;
          throw e;
        }
        setTrivy(d);
        setTrivyRead("ok");
      })
      .catch(() => { setTrivy(null); setTrivyRead("failed"); })
      .finally(() => setTrivyLoading(false));
  }

  async function checkTrivyUpdates() {
    setTrivyChecking(true);
    setTrivyCheckResult("");
    try {
      const j = await fetchApi("/settings/trivy/check", { method: "POST", json: {} });
      const e = j.engine || {};
      if (e.error) setTrivyCheckResult(`Engine check failed: ${e.error}`);
      else if (e.updateAvailable) setTrivyCheckResult(`New engine version ${e.latest} available. Review it, then install it below.`);
      else setTrivyCheckResult(`Engine up to date (${e.staged}) · DB ${j.db?.ok ? "re-synced" : (j.db?.skipped || j.db?.error || "current")}.`);
      loadTrivy();
    } catch (err: any) {
      setTrivyCheckResult(err?.status === 403 ? `Requires ${manageSettings.needs} permissions.` : (err?.status ? `Check failed (${err.status})${err.message ? `: ${err.message}` : ""}` : "Network error — cannot reach API (is backend on :3001?)"));
    }
    setTrivyChecking(false);
    setTimeout(() => setTrivyCheckResult(""), 12000);
  }

  /**
   * Follow an explicit install to completion.
   *
   * The POST answers 202 as soon as the download has STARTED, so the outcome can
   * only arrive by polling. The poll is torn down on unmount AND the moment the
   * run reaches a terminal state: a timer left running after an install finishes
   * is how a Settings page ends up re-fetching forever after the operator closed
   * it. `readInstallStatus` never throws - a status read that fails is not an
   * install that failed, and conflating them would show a red bar for a download
   * that is still going.
   */
  const installPollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const stopInstallPoll = () => {
    if (installPollRef.current !== null) { clearInterval(installPollRef.current); installPollRef.current = null; }
  };
  useEffect(() => () => stopInstallPoll(), []);

  const readInstallStatus = async (): Promise<any | null> => {
    try {
      const s = await fetchApi("/settings/trivy/install/status");
      setTrivyInstall(s);
      return s as any;
    } catch {
      return null;
    }
  };

  useEffect(() => {
    // On mount: is an install already running? An operator who closed the tab
    // mid-download must come back to a LIVE bar, not a button that starts a
    // second download the backend would then refuse as busy.
    void readInstallStatus();
  }, []);

  async function installTrivyUpdate() {
    const version = trivy?.latest;
    if (!version) { setTrivyCheckResult("No update version known - run a check first."); return; }
    setTrivyInstalling(true);
    setTrivyCheckResult("");
    try {
      await fetchApi("/settings/trivy/install", { method: "POST", json: { version } });
      setTrivyCheckResult(`Installing trivy ${version}. This downloads about 500 MB; agents keep using the staged engine until it is replaced.`);
      await readInstallStatus();
      stopInstallPoll();
      installPollRef.current = setInterval(async () => {
        const s = await readInstallStatus();
        if (!s || s.state === "running") return;
        stopInstallPoll();
        setTrivyInstalling(false);
        loadTrivy();
        if (s.state === "done") {
          setTrivyCheckResult(`Installed trivy ${version}. ${s.result?.db?.ok ? "The DB seed was refreshed too." : `The DB seed was NOT refreshed (${s.result?.db?.error || "unknown"}).`}`);
        } else if (s.state === "declined") {
          setTrivyCheckResult(s.progress?.message || "Install declined.");
        } else {
          setTrivyCheckResult(s.progress?.message || `Install of trivy ${version} failed.`);
        }
      }, 900);
    } catch (err: any) {
      setTrivyInstalling(false);
      setTrivyCheckResult(err?.status === 403 ? `Requires ${manageSettings.needs} permissions.` : (err?.message ? `Install not started: ${err.message}` : "Could not reach the server to start the install."));
    }
  }

  // --- Lynis + Apotrope: check, then install, then watch ---------------------

  const readPostureStatus = async (): Promise<any | null> => {
    try {
      const s = await fetchApi("/settings/posture/install/status");
      setPostureInstall(s);
      return s as any;
    } catch {
      // A status read that fails is not an install that failed.
      return null;
    }
  };

  const loadPosture = async () => {
    try { setPosture(await fetchApi("/settings/posture")); }
    catch { setPosture(null); }
  };

  useEffect(() => {
    void loadPosture();
    void readPostureStatus();
  }, []);

  const posturePollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const stopPosturePoll = () => {
    if (posturePollRef.current !== null) { clearInterval(posturePollRef.current); posturePollRef.current = null; }
  };
  useEffect(() => () => stopPosturePoll(), []);

  async function checkPostureUpdates() {
    setPostureChecking(true);
    setPostureResult("");
    try {
      const j = await fetchApi("/settings/posture");
      setPosture(j);
      // Name the per-tool answers rather than a single verdict: with two tools,
      // "up to date" is a statement about which one.
      const parts = Object.values<any>(j.tools || {}).map((t: any) =>
        t.error ? `${t.label}: could not reach upstream (${t.error})` : t.updateAvailable ? `${t.label} ${t.latest} available (staged ${t.staged})` : `${t.label} up to date (${t.staged ?? "not mirrored"})`
      );
      setPostureResult(parts.join(" · "));
    } catch (err: any) {
      setPostureResult(err?.status === 403 ? `Requires ${manageSettings.needs} permissions.` : (err?.message ? `Check failed: ${err.message}` : "Could not reach the server to check for posture updates."));
    }
    setPostureChecking(false);
    setTimeout(() => setPostureResult(""), 15000);
  }

  async function installPostureTool(kind: string, version: string) {
    setPostureStarting(kind);
    setPostureResult("");
    try {
      await fetchApi("/settings/posture/install", { method: "POST", json: { tool: kind, version } });
      setPostureResult(`Installing ${version}. Agents keep using the staged copy until it is replaced.`);
      await readPostureStatus();
      stopPosturePoll();
      posturePollRef.current = setInterval(async () => {
        const s = await readPostureStatus();
        if (!s || s.state === "running") return;
        stopPosturePoll();
        setPostureStarting(null);
        void loadPosture();
        setPostureResult(s.message || (s.state === "done" ? `Installed ${s.tool} ${s.version}.` : "Install failed."));
      }, 900);
    } catch (err: any) {
      setPostureStarting(null);
      setPostureResult(err?.status === 403 ? `Requires ${manageSettings.needs} permissions.` : (err?.message ? `Install not started: ${err.message}` : "Could not reach the server to start the install."));
    }
  }

  /**
   * The authoritative settings read, SEQUENCED.
   *
   * Two things were wrong with the old `if (d.settings) { ... }`:
   *  1. It had no failure branch. `settings` stayed `{}` and every switch stayed
   *     at its hardcoded literal, so a 503 (a database outage — `GET /settings`
   *     refuses without one) rendered a complete, healthy settings page.
   *  2. It was unsequenced, and it ran after EVERY write. Two overlapping writes
   *     whose reloads resolved out of order let the older snapshot land last and
   *     silently un-apply a change the server had committed. `readSeq` drops a
   *     read that a newer one has already superseded.
   */
  const readSeq = useRef(0);
  async function load(): Promise<void> {
    const seq = ++readSeq.current;
    try {
      const d = await fetchApi("/settings");
      // A settings MAP. A body that is not one is a failed read, not a set of
      // defaults — the sibling of `requireArrayField` for a map, and the
      // difference between "no auto-remediation row" and "the server said
      // nothing".
      const map = readSettingsMap(d);
      if (map === null) {
        const e: any = new Error("The response did not carry a settings map of string values.");
        e.code = API_CONTRACT_ERROR_CODE;
        throw e;
      }
      if (seq !== readSeq.current) return; // a newer read already answered
      setSettings(map);
      setAutoRem(map.auto_remediation_enabled === "true");
      setAutoVerify(map.auto_verify_remediation !== "false"); // default ON
      setRetainPkgs(map.package_mirror_retain_server !== "false"); // default ON
      setReadState("ok");
      setLoading(false);
    } catch (e: any) {
      if (seq !== readSeq.current) return;
      setReadState("failed");
      setLoading(false);
      // Name the outage. The old text — "Cannot reach API — is backend on :3001?"
      // — was a guess the page made about every failure, including a 503 that
      // came from a perfectly reachable server.
      const status = typeof e?.status === "number" ? e.status : null;
      report({
        ok: false,
        status: "danger",
        code: e?.code || (status && status >= 500 ? "DB_UNAVAILABLE" : "INTERNAL"),
        message: status
          ? `Settings could not be read (${status}${e?.code ? ` ${e.code}` : ""}): ${String(e?.message || "").slice(0, 120)} — the switches below are UNKNOWN, not set.`
          : `Settings could not be read: ${String(e?.message || "network error").slice(0, 120)} — the switches below are UNKNOWN, not set.`,
      });
    }
  }

  const [savingKey, setSavingKey] = useState<string | null>(null);
  const busyRef = useRef(false);

  type SettingWriter = { apply: (v: string) => void; snapshot: () => string };
  type MutationOutcome = { applied: boolean; serverValue: string | null; result: ActionResult };

  /**
   * THE settings-write contract. Every switch, the scan-group field and the
   * frequency buttons go through this one function, so "disables repeat input",
   * "reports an explicit status" and "reconciles to the server" cannot hold for
   * one control and not the next.
   *
   * The old shape was `setX(v); update(key, ...)` in four places plus a raw
   * `update(...)` in three more, so `maintenance_windows` (the control that
   * decides whether patches may land outside a window) had no pending guard and
   * no `disabled` prop at all.
   */
  async function mutateSetting(
    key: string,
    value: string,
    writer: SettingWriter,
    opts: { announce?: boolean; holdLock?: boolean } = {},
  ): Promise<MutationOutcome> {
    const announce = opts.announce !== false;
    if (!canManageSettings) {
      const result: ActionResult = { ok: false, status: "danger", code: "FORBIDDEN", message: `${labelFor(key)} needs ${manageSettings.needs} permissions — you are signed in as ${roleLabel}.` };
      if (announce) report(result);
      return { applied: false, serverValue: null, result };
    }
    if (busyRef.current && !opts.holdLock) {
      // The guard a ref gives us: `savingKey` is state, so two presses inside one
      // act() would both read it as null and both fire a PUT. `holdLock` is the
      // multi-key reset loop, which took the lock for its whole duration.
      const result: ActionResult = { ok: false, status: "warning", code: "CONFLICT", message: "Another settings change is still saving — wait for it to finish." };
      if (announce) report(result);
      return { applied: false, serverValue: null, result };
    }

    const snapshot = writer.snapshot();
    // `holdLock` is for the multi-key reset loop, which owns the lock for its
    // whole duration; this call must neither take it a second time nor release it.
    if (!opts.holdLock) { busyRef.current = true; setSavingKey(key); }
    let result: ActionResult;
    let serverValue: string | null = null;
    try {
      const body: any = await fetchApi("/settings", { method: "PUT", json: { key, value } });
      // The STORED value, not the value that was asked for. A 2xx that does not
      // carry one is not a confirmation, and reporting it as applied is how a
      // console ends up claiming the fleet is auto-patching when the server
      // stored something else.
      serverValue = typeof body?.value === "string" ? body.value : null;
      if (serverValue === null) {
        result = {
          ok: false,
          status: "danger",
          code: API_CONTRACT_ERROR_CODE,
          message: `${labelFor(key)}: the server accepted the request but did not report the stored value, so the change cannot be confirmed.`,
        };
        serverValue = null;
      } else {
        result = { ok: true, status: "success", message: settingSuccessMessage(key, serverValue) };
      }
    } catch (e) {
      result = settingFailure(e, key, roleLabel, manageSettings.needs);
      serverValue = null;
    } finally {
      if (!opts.holdLock) {
        busyRef.current = false;
        setSavingKey(null);
      }
    }

    // Reconcile in BOTH directions: the value in force is the server's, and the
    // server is re-read so a snapshot taken before the write cannot survive it.
    writer.apply(result.ok && serverValue !== null ? serverValue : snapshot);
    if (announce) report(result);
    await load();
    return { applied: result.ok, serverValue, result };
  }

  /**
   * Optimistic toggle over `mutateSetting`. The optimistic apply is what the
   * operator pressed; the snapshot is what the page last READ from the server,
   * so a refused write puts the switch back where the server still is (FE-004)
   * and an accepted one puts it where the server actually stored (P1 Task 31).
   */
  async function toggleSetting(key: string, current: boolean | null, apply: (v: string) => void) {
    if (current === null) return; // unknown: nothing to toggle away from
    const next = !current;
    apply(next ? "true" : "false");
    await mutateSetting(key, next ? "true" : "false", {
      apply: (v) => apply(v),
      snapshot: () => (current ? "true" : "false"),
    });
  }

  const readOnlyReason = known ? undefined : "Unknown — the server did not answer. Reload to read the current values.";

  /**
   * The one reader/writer pair per setting key: `snapshot()` is the last value
   * this page READ from the server, `apply(v)` puts a server value on screen.
   * Every call site — the four switches, the two approval switches, the group
   * field, the frequency buttons and the reset loop — resolves its pair here, so
   * there is no control left that rolls its own optimistic state.
   */
  function writerFor(key: string): SettingWriter {
    const patch = (v: string) => setSettings((s) => ({ ...s, [key]: v }));
    switch (key) {
      case "auto_remediation_enabled":
        return { apply: (v) => setAutoRem(v === "true"), snapshot: () => (autoRem ? "true" : "false") };
      case "auto_verify_remediation":
        return { apply: (v) => setAutoVerify(v === "true"), snapshot: () => (autoVerify ? "true" : "false") };
      case "package_mirror_retain_server":
        return { apply: (v) => setRetainPkgs(v === "true"), snapshot: () => (retainPkgs ? "true" : "false") };
      case "trivy_auto_update_engine":
        return { apply: (v) => setTrivy((t: any) => ({ ...t, autoUpdateEngine: v === "true" })), snapshot: () => (trivy?.autoUpdateEngine ? "true" : "false") };
      case "trivy_auto_update_db":
        return { apply: (v) => setTrivy((t: any) => ({ ...t, autoUpdateDb: v === "true" })), snapshot: () => (trivy?.autoUpdateDb ? "true" : "false") };
      case "default_scan_group":
        return { apply: (v) => { patch(v); setGroupDraft(v); }, snapshot: () => settings.default_scan_group ?? "*" };
      default:
        return { apply: patch, snapshot: () => settings[key] ?? "" };
    }
  }

  const [triggerArmed, setTriggerArmed] = useState(false);
  // Auto-rem dry-run preview (POST /remediations/preview): read-only — shows
  // what the trigger would create right now, and why anything is blocked.
  const [previewLoading, setPreviewLoading] = useState(false);
  const [preview, setPreview] = useState<any | null>(null);
  const [previewError, setPreviewError] = useState("");

  async function loadPreview() {
    // Defence in depth behind the control's own `disabled`: the server refuses
    // this for anything under Operator, and the console must not be the only
    // thing that knows it.
    if (!previewAutoRemediation.allowed) {
      report({ ok: false, status: "danger", code: "FORBIDDEN", message: `Auto-remediation preview ${previewAutoRemediation.reason}.` });
      return;
    }
    setPreviewLoading(true); setPreviewError("");
    try {
      const j = await fetchApi("/remediations/preview", { method: "POST", json: {} });
      setPreview(j);
    } catch (e: any) { setPreviewError(e?.status ? (e.message || `Preview failed (${e.status})`) : "Network error — cannot reach API (is backend on :3001?)"); }
    setPreviewLoading(false);
  }

  async function triggerAll() {
    // POST /scans/trigger carries no route-level requireRole, so main.ts's
    // WRITE_ROLES decides: Analyst+. The button used to be offered to everyone,
    // so a Viewer armed the two-step confirm and then ate a 403 on a fleet-wide
    // scan — the one control on this page that can hit every online agent.
    if (!triggerScan.allowed) {
      report({ ok: false, status: "danger", code: "FORBIDDEN", message: `Fleet scan ${triggerScan.reason}.` });
      setTriggerArmed(false);
      return;
    }
    // Two-step confirm: a fleet-wide scan hits every online agent.
    if (!triggerArmed) {
      setTriggerArmed(true);
      report({ ok: true, status: "success", message: "Click again to confirm a scan of the whole fleet" });
      setTimeout(() => { setTriggerArmed(false); setNotice(null); }, 6000);
      return;
    }
    setTriggerArmed(false);
    try {
      const d = await fetchApi("/scans/trigger", { method: "POST", json: { confirmAll: true } });
      // Never report "Triggered" on a 4xx/5xx — fetchApi throws, so reaching
      // here means the real success path.
      report({ ok: true, status: "success", message: d.message && d.message !== "Triggered" ? d.message : "Fleet scan requested — agents pick it up on their next heartbeat." });
    } catch (e: any) {
      const r = actionResultFromError(e, typeof e?.code === "string" ? e.code : "INTERNAL");
      report({ ...r, message: e?.status === 401 || e?.status === 403 ? `You need ${triggerScan.needs} permissions or higher to trigger scans.` : `${r.message}` });
    }
  }

  function openDanger(kind: "layout" | "settings" | "fleet") {
    setDangerModal(kind);
    setResetConfirm("");
    setResetResult("");
  }

  async function confirmDanger() {
    if (dangerModal === "layout") {
      try { localStorage.removeItem("vmr-dash-layout"); } catch {}
      report({ ok: true, status: "success", message: "Dashboard layout reset to defaults" });
      setDangerModal(null);
    } else if (dangerModal === "settings") {
      setResetBusy(true);
      // Known settings keys used by this page — reset exactly those.
      // Honest scope: auto-remediation OFF, auto-verify ON, package-mirror
      // retention ON. Other keys (scan_frequency_hours, default_scan_group,
      // max_findings_per_scan) are left untouched.
      //
      // Every key goes through `mutateSetting`, so each one reconciles to the
      // server as it lands. The old loop called `load()` only on the
      // all-three-succeeded branch, so a 503 on the THIRD key left the page
      // showing the pre-reset values while the server had already applied the
      // first two — auto-remediation still reading ON with auto-patching off.
      const defaults: Array<[string, string]> = [
        ["auto_remediation_enabled", "false"],
        ["auto_verify_remediation", "true"],
        ["package_mirror_retain_server", "true"],
      ];
      const applied: string[] = [];
      let failure: ActionResult | null = null;
      busyRef.current = true;
      setSavingKey("settings:reset");
      try {
        for (const [k, v] of defaults) {
          const out = await mutateSetting(k, v, writerFor(k), { announce: false, holdLock: true });
          if (out.applied) applied.push(k);
          else { failure = out.result; break; }
        }
      } finally {
        busyRef.current = false;
        setSavingKey(null);
      }
      setResetBusy(false);
      setDangerModal(null);
      if (failure) {
        report({
          ...failure,
          message: `Settings were only PARTIALLY reset — ${applied.length} of ${defaults.length} applied (${applied.map(labelFor).join(", ") || "none"}). ${failure.message} The switches above now show the server's values, not the pre-reset ones.`,
        });
      } else {
        report({ ok: true, status: "success", message: "Settings were reset to defaults — auto-remediation OFF, auto-verify ON, package retention ON." });
      }
    } else if (dangerModal === "fleet") {
      setResetBusy(true);
      try {
        // fetchRaw: the 404 branch (old backend) and j.code REAUTH_REQUIRED
        // live beside the error — the throwing helper would discard them.
        const r = await fetchRaw("/settings/reset", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "fleet", confirm: "RESET" }),
        });
        if (r.status === 404) {
          setResetResult("Backend reset endpoint unavailable (update backend)");
        } else {
          const j = await r.json().catch(() => ({}));
          if (!r.ok) {
            const err = typeof j.error === "string" ? j.error : JSON.stringify(j.error).slice(0, 120);
            // REAUTH_REQUIRED (stale token >5min) is a re-login prompt, not an
            // access problem — never mislabel it as "requires SuperAdmin".
            setResetResult(j.code === "REAUTH_REQUIRED" ? `Session too old for fleet reset — please re-login and retry: ${err}` : r.status === 401 || r.status === 403 ? `Failed (${r.status}) — requires ${manageSettings.needs}: ${err}` : `Failed (${r.status}): ${err}`);
          } else {
            const d = j.deleted || {};
            // Close on success and hint at a refresh: the fleet lists are stale now.
            setDangerModal(null);
            setResetConfirm("");
            setResetResult("");
            report({ ok: true, status: "success", message: `All fleet data was deleted — devices: ${d.devices ?? "0"}, findings: ${d.findings ?? "0"}, tasks: ${d.tasks ?? "0"}, scans: ${d.scans ?? "0"}. Refresh the Devices and Findings pages to see the empty fleet.` });
          }
        }
      } catch (e: any) {
        setResetResult("Request failed: " + String(e).slice(0, 80));
      }
      setResetBusy(false);
    }
  }

  // Nested-component note: Toggle now lives at module scope (it was
  // re-created on every render when declared inside SettingsPage).

  // Section registry lives at module scope (see SECTIONS) so the rail, the mobile
  // chips and the scroll-spy below all read one list and the effect that closes
  // over it does not get a new identity on every render.
  const scrollRootRef = useRef<HTMLDivElement | null>(null);
  const hashHandled = useRef<string | null>(null);
  const [hashVersion, setHashVersion] = useState(0);
  const [activeSection, setActiveSection] = useState<string>(SECTIONS[0].id);

  function scrollToSection(id: string) {
    // State first, scroll second. The rail is stating where the reader asked to
    // go; leaving it on the old section because the smooth scroll threw would
    // make the rail contradict the very click that caused it.
    setActiveSection(id);
    try {
      // The scroll container is the Shell's <main>, NOT the window — see the
      // effect below. `scrollIntoView` still lands correctly because it walks the
      // real scroll parent.
      document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch {
      /* no such section - the nav cannot drift, but a stale id must not throw */
    }
  }

  // Scroll-spy. The one non-obvious thing here is WHICH element to listen to: the
  // app scrolls a `main` with `overflow-y-auto` (components/shell.tsx), so a
  // `window` scroll listener would never fire and the rail would sit on
  // "Automation" forever while the reader moved through the page. The container is
  // therefore resolved per effect through `resolveScroller`, which is unit-tested
  // precisely because getting it wrong is invisible from every other test here.
  //
  // WHY THE ONLY DEP IS `loading`, which looks wrong and is not: the content div
  // this ref points at is rendered by the `loading ? skeletons : ...` branch, so
  // while `loading` is true the ref is null and the effect cannot attach. `loading`
  // flipping to false is the moment the ref becomes populated, which makes it the
  // one signal that the container exists. Nothing else about this effect depends
  // on it - `SECTIONS` is module scope and `measure` reads live geometry - so
  // adding a dep here without also moving the ref out of that branch would
  // re-attach on unrelated renders, and REMOVING `loading` would silently kill the
  // spy with the whole suite still green.
  useEffect(() => {
    const scroller = resolveScroller(scrollRootRef.current);
    if (!scroller) return; // no layout (hooks host), or unmounted before layout
    const elements = SECTIONS
      .map((s) => document.getElementById(s.id))
      .filter((el): el is HTMLElement => el !== null);
    if (elements.length === 0) return;

    const measure = () => {
      const rect = scroller.getBoundingClientRect();
      const line = rect.top + SECTION_ACTIVATION_OFFSET_PX;
      const atBottom = isAtBottom(scroller);
      const next = pickActiveSection(elements.map((el) => ({ id: el.id, top: el.getBoundingClientRect().top })), line, atBottom);
      if (next) setActiveSection(next);
    };

    measure();
    scroller.addEventListener("scroll", measure, { passive: true });
    window.addEventListener("resize", measure);
    return () => {
      scroller.removeEventListener("scroll", measure);
      window.removeEventListener("resize", measure);
    };
  }, [loading]);

  // Deep links such as /settings#ai-assistant arrive before the content exists:
  // the page renders skeletons while the settings/config reads are in flight.
  // Once loading clears, resolve the hash against the same SECTIONS registry the
  // rail uses, scroll it into view, and give it focus for keyboard readers.
  // A short retry covers a late-mounted card without racing an endless timer.
  useEffect(() => {
    const onHashChange = () => {
      hashHandled.current = null;
      setHashVersion((version) => version + 1);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    if (loading) return;
    if (typeof window === "undefined") return;
    const rawHash = typeof window.location?.hash === "string" ? window.location.hash : "";
    const id = rawHash.replace(/^#/, "");
    if (!id || !SECTIONS.some((section) => section.id === id)) return;
    if (hashHandled.current === id) return;
    let cancelled = false;
    let attempts = 0;
    let userMoved = false;
    let settleTimers: Array<ReturnType<typeof setTimeout>> = [];
    const markUserMoved = () => { userMoved = true; };
    const revealTarget = (target: HTMLElement) => {
      target.scrollIntoView({ behavior: "auto", block: "start" });
      if (!target.hasAttribute("tabindex")) target.setAttribute("tabindex", "-1");
      const active = document.activeElement;
      if (!active || active === document.body) {
        target.focus({ preventScroll: true });
      }
    };
    const correct = () => {
      if (cancelled || userMoved) return;
      const target = document.getElementById(id);
      if (!target || typeof target.closest !== "function") return;
      const scroller = target.closest("main");
      if (!scroller) return;
      const targetTop = target.getBoundingClientRect().top;
      const scrollerTop = scroller.getBoundingClientRect().top;
      // Async card loads above this section can shrink the page after the
      // first scroll. Re-anchor only while it is materially out of place and
      // the reader has not started scrolling or interacting themselves.
      if (targetTop < scrollerTop + 4 || targetTop > scrollerTop + 180) {
        revealTarget(target);
      }
    };
    const reveal = () => {
      if (cancelled) return;
      const target = document.getElementById(id);
      if (!target) {
        if (attempts < 5) {
          attempts += 1;
          setTimeout(reveal, 50);
        }
        return;
      }
      hashHandled.current = id;
      revealTarget(target);
      const scroller = typeof target.closest === "function" ? target.closest("main") : null;
      if (scroller) {
        scroller.addEventListener("wheel", markUserMoved, { passive: true, once: true });
        scroller.addEventListener("touchstart", markUserMoved, { passive: true, once: true });
        scroller.addEventListener("keydown", markUserMoved, { once: true });
        document.addEventListener("pointerdown", markUserMoved, { capture: true, once: true });
        settleTimers = [150, 600, 1400].map((delay) => setTimeout(correct, delay));
      }
    };
    reveal();
    return () => {
      cancelled = true;
      for (const timer of settleTimers) clearTimeout(timer);
      document.removeEventListener("pointerdown", markUserMoved, true);
    };
  }, [loading, hashVersion]);

  return (
    <Shell active="/settings">
      <PageHeader title="Settings" subtitle="Platform configuration — global switches, scan behavior, integrations" />
      {/* `status` is always explicit, never left to PopupToast's text matching:
          the whole defect this suite exists for was a 503 rendered green. */}
      <PopupToast message={notice?.message ?? null} status={notice?.status} onClose={() => setNotice(null)} />
      <Content>
        {loading ? <div className="space-y-4"><Skeleton className="h-20" /><Skeleton className="h-20" /><Skeleton className="h-20" /></div> : (
          /* The rail is a sibling of the content column, NOT a wrapper around it.
             A sticky element only stays put while its containing block scrolls
             with it — wrapping the whole page in the sticky div is the one
             arrangement that silently produces a rail that scrolls away. */
          <div className="xl:flex xl:items-start xl:gap-8">
            {/* Desktop: a sticky rail. `top` clears the Shell's own header.
                The rail starts at `xl`, NOT `lg`, and that is a width budget
                rather than a preference: at `lg` (768px) the expanded sidebar
                (232px) plus the rail (192px) plus the gap (32px) plus the
                content gutters (48px) leaves the cards roughly 264px, which
                squeezes the mirror's long artifact paths into wrapping and can
                push unbreakable strings onto a page-level horizontal scrollbar.
                Between 768 and 1280 the compact row is the better answer. */}
            <nav
              aria-label="Settings sections"
              className="hidden xl:block xl:w-48 xl:shrink-0 xl:sticky xl:top-4"
            >
              <ul className="space-y-0.5 border-l border-[var(--border-default)]">
                {SECTIONS.map((s) => {
                  const active = activeSection === s.id;
                  return (
                    <li key={s.id}>
                      <button
                        type="button"
                        onClick={() => scrollToSection(s.id)}
                        aria-current={active ? "true" : undefined}
                        className={[
                          "w-full text-left px-3 py-1.5 text-sm -ml-px border-l-2 transition-colors",
                          active
                            ? "border-l-[var(--accent)] text-text-primary font-medium"
                            : "border-l-transparent text-text-secondary hover:text-text-primary hover:border-l-[var(--border-strong)]",
                        ].join(" ")}
                      >
                        {s.label}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </nav>

            <div ref={scrollRootRef} className="min-w-0 flex-1 space-y-5 max-w-3xl">
            {/* Mobile / tablet: the same five targets as chips. Kept rather than
                dropped — hiding navigation on small screens would be a regression,
                and these now carry the active state too so the two presentations
                cannot disagree about where the reader is. */}
            <div className="xl:hidden flex flex-wrap gap-2" role="navigation" aria-label="Settings sections (compact)">
              {SECTIONS.map((s) => (
                <HeroButton
                  key={s.id}
                  variant={activeSection === s.id ? "secondary" : "outline"}
                  size="sm"
                  onPress={() => scrollToSection(s.id)}
                  aria-label={`Go to ${s.label}`}
                >
                  {s.label}
                </HeroButton>
              ))}
            </div>
            {/* A read that never answered is a first-class state, not a page of
                defaults. Without this the whole console below renders as if it
                had been read from a server that told it nothing. */}
            {readState === "failed" && (
              <Alert status="danger">
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Description className="text-xs">
                    The server did not answer the settings read, so every switch below is UNKNOWN and disabled — not set. No setting is claimed until it has been read; retry or check the API on :3001.
                  </Alert.Description>
                </Alert.Content>
              </Alert>
            )}
            {/* Automation */}
            <div id="automation" className="scroll-mt-4 space-y-5">
            {/* Auto-remediation */}
            <Card title="Remediation" subtitle="Controls automatic patching behavior">
              <Toggle k="auto_remediation_enabled" label="Auto-remediation" desc="When ON: every open finding above the policy risk threshold (new discoveries AND the existing backlog) gets a pkg_update task, auto-dispatched through maintenance-window/mutex/precheck gates, re-scanned and auto-verified. Requires an auto_remediate policy (riskThreshold, allowActions, requireApproval)."
                on={known ? autoRem : null} onToggle={() => toggleSetting("auto_remediation_enabled", known ? autoRem : null, (v) => setAutoRem(v === "true"))}
                disabled={!known || !canManageSettings || !!savingKey} reason={!canManageSettings ? manageSettings.reason : readOnlyReason} />
              <Toggle k="auto_verify_remediation" label="Auto-verify after remediation" desc="When ON, a fresh scan is requested when a task succeeds, and the task is verified automatically once that inventory confirms the fix — no manual Verify click. OFF returns to the old flow: success waits for a manual Verify against whatever inventory exists."
                on={known ? autoVerify : null} onToggle={() => toggleSetting("auto_verify_remediation", known ? autoVerify : null, (v) => setAutoVerify(v === "true"))}
                disabled={!known || !canManageSettings || !!savingKey} reason={!canManageSettings ? manageSettings.reason : readOnlyReason} />
              {/* Dry-run preview: what would auto-remediation do right now?
                  POST /remediations/preview is Operator+ (`bulkRoleOrder < 3`
                  -> 403). The button used to be offered to every role, so an
                  Analyst and an Auditor each pressed it and ate a server
                  refusal; the reason beside it is the shared table's. */}
              <div className="pt-2 flex items-center gap-2 flex-wrap">
                {/* FE-010. This button drew its refusal two ways, and NEITHER
                    reached a keyboard: a `title` attribute, which a disabled
                    <button> never shows, and a visible <span>, which a screen
                    reader reads only if it happens to be reading that region
                    rather than the control it belongs to. A disabled control
                    leaves the tab order, so the explanation needs a focusable
                    target of its own — which is what `unavailableAction` draws
                    beside the button. */}
                {previewAutoRemediation.allowed ? (
                  <Button variant="secondary" size="sm" loading={previewLoading} onClick={loadPreview}>Preview what would be created</Button>
                ) : (
                  unavailableAction({ label: "Preview what would be created", reason: previewAutoRemediation, icon: <Radar size={14} className="shrink-0" /> })
                )}
                {!previewAutoRemediation.allowed && <span className="text-2xs text-text-muted">{previewAutoRemediation.reason}</span>}
                {preview && (
                  <span className="text-xs text-text-muted">
                    {preview.breaker?.tripped ? "Circuit breaker is OPEN — nothing will be created." : preview.globalEnabled ? "Simulated — nothing was created." : "Auto-remediation is currently OFF."}
                  </span>
                )}
              </div>
              {previewError && <Alert status="danger"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{previewError}</Alert.Description></Alert.Content></Alert>}
              {preview && (
                <div className="rounded border border-[var(--border-default)] bg-[var(--bg-code)]/50 p-3 space-y-1.5">
                  <div className="text-xs">
                    <span className="text-text-secondary">Would create </span>
                    <span className="font-semibold text-text-primary">{preview.wouldCreate?.length ?? 0}</span>
                    <span className="text-text-secondary"> task(s)</span>
                    {(preview.wouldCreate?.length ?? 0) > 0 && (
                      <span className="text-text-muted"> — {preview.wouldCreate.slice(0, 5).map((e: any) => `${e.cve} on ${e.hostname} (risk ${e.risk})`).join(", ")}{preview.wouldCreate.length > 5 ? `, +${preview.wouldCreate.length - 5} more` : ""}</span>
                    )}
                  </div>
                  <div className="text-xs">
                    <span className="text-text-secondary">Blocked </span>
                    <span className="font-semibold text-text-primary">{preview.blocked?.length ?? 0}</span>
                    {(preview.blocked?.length ?? 0) > 0 && (
                      <span className="text-text-muted"> — {preview.blocked.slice(0, 5).map((e: any) => `${e.cve} on ${e.hostname}: ${e.reason}`).join(", ")}{preview.blocked.length > 5 ? `, +${preview.blocked.length - 5} more` : ""}</span>
                    )}
                  </div>
                </div>
              )}
              <div className="pt-3 mt-1 border-t border-[var(--border-default)] space-y-2">
                <div className="text-xs text-text-secondary leading-relaxed">
                  <span className="font-medium text-text-primary">Approval governance</span> — the auto-remediate policy decides the risk threshold and whether KEV findings need two approvers. Configure it in <Link href="/policies" className="text-accent underline">Policies</Link>.
                </div>
                <div className="text-xs text-text-secondary leading-relaxed">
                  <span className="font-medium text-text-primary">Safe retries</span> — task creation is idempotent, so duplicate requests can never double-patch a host.
                </div>
              </div>
            </Card>

            {/* Approval Governance */}
            <Card title="Approval Governance" subtitle="Extra sign-off for high-risk findings">
              <div className="space-y-1">
                <Toggle k="kev_two_approvals" label="KEV requires two approvals"
                  desc="When ON, exploited vulnerabilities (KEV) need a second, different approver before dispatch — a second pair of eyes on the riskiest changes. When unset, the auto-remediate policy decides."
                  on={known ? settings.kev_two_approvals === "true" : null}
                  onToggle={() => toggleSetting("kev_two_approvals", known ? settings.kev_two_approvals === "true" : null, (v) => setSettings((s) => ({ ...s, kev_two_approvals: v })))}
                  disabled={!known || !canManageSettings || !!savingKey} reason={!canManageSettings ? manageSettings.reason : readOnlyReason} />
                <Toggle k="maintenance_windows" label="Maintenance windows"
                  desc="Tasks only run inside the scheduled window for each device group (with holiday blackouts), so patches never land mid-business-day. Scheduling with force:true remains the explicit break-glass override."
                  on={known ? settings.maintenance_windows !== "false" : null}
                  onToggle={() => toggleSetting("maintenance_windows", known ? settings.maintenance_windows !== "false" : null, (v) => setSettings((s) => ({ ...s, maintenance_windows: v })))}
                  disabled={!known || !canManageSettings || !!savingKey} reason={!canManageSettings ? manageSettings.reason : readOnlyReason} />
              </div>
              <div className="pt-2 text-xs text-text-secondary leading-relaxed">
                See <Link href="/policies" className="text-accent underline">Policies</Link> to change these.
              </div>
            </Card>
            </div>

            {/* Scanning */}
            <div id="scanning" className="scroll-mt-4 space-y-5">
            {/* Scan behavior */}
            <Card title="Scan behavior" subtitle="Agent polling and scan frequency">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-4 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-text-primary">Periodic scan interval</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Full filesystem trivy scan runs every 6 hours by default. Heartbeat every ~30 seconds.</div>
                  </div>
                  {/* color="accent": valid HeroUI v3 Chip color → brand --accent (globals.css). */}
                  <Chip color="accent" variant="soft" size="sm" className="shrink-0">6h (built-in)</Chip>
                </div>
                <div className="flex flex-col gap-3 py-2 border-t border-[var(--border-default)] sm:flex-row sm:items-start sm:justify-between sm:gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-text-primary">Server-side scan scheduler</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Additionally requests scans from the server (honored by every online agent) for devices no scan_freq policy covers. Policy crons (Policies page) always win.</div>
                    <div className="flex items-center gap-2 mt-2 flex-wrap">
                      <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">group</span>
                      {/* `default_scan_group` is written by the same
                          PUT /settings route as the toggles, which is
                          requireRole('SuperAdmin') — it was the one control on
                          this card left ungated, so a TenantAdmin typed a
                          group and ate a 403.
                          CONTROLLED, not `defaultValue`: an uncontrolled field
                          cannot be put back when the write is refused, so a 503
                          left the rejected group sitting in the box and the
                          console went on scheduling the fleet's scans into it. */}
                      <Input
                        value={known ? (groupDraft ?? settings.default_scan_group ?? "*") : ""}
                        aria-label="Default scan scheduler group ('*' for all)"
                        className="max-w-40 mono text-xs"
                        placeholder="*"
                        disabled={!known || !canManageSettings || !!savingKey}
                        title={!canManageSettings ? manageSettings.reason : readOnlyReason}
                        onChange={(e) => setGroupDraft(String((e.target as HTMLInputElement).value || ""))}
                        onBlur={(e) => {
                          if (!canManageSettings || !known) return;
                          const v = String((e.target as HTMLInputElement).value || "*").trim() || "*";
                          if (v === (settings.default_scan_group || "")) { setGroupDraft(null); return; }
                          mutateSetting("default_scan_group", v, writerFor("default_scan_group"));
                        }}
                      />
                      {!canManageSettings && <span className="text-2xs text-text-muted">{manageSettings.reason}.</span>}
                      {!known && canManageSettings && <span className="text-2xs text-text-muted">{readOnlyReason}</span>}
                    </div>
                  </div>
                  <div className="flex gap-1 shrink-0">
                    {/* FE-010. Three disabled chips with NO explanation at all —
                        not even a `title`. A refused role tabbed onto "Off",
                        "Daily" and "Weekly" and heard three controls that said
                        nothing, in a card whose other control beside them DID
                        explain itself. Each now carries its own consequence, so
                        "Daily" says what choosing it changes. The visible
                        sentence below the input stays: a sighted operator must
                        not be told something the chips do not say. */}
                    {[["Off", "0"], ["Daily", "24"], ["Weekly", "168"]].map(([label, v]) => (
                      <span key={v} className="inline-flex items-center">
                        <HeroButton
                          size="sm"
                          aria-label={`Scan frequency: ${label}`}
                          variant={known && (settings.scan_frequency_hours || "0") === v ? "primary" : "secondary"}
                          isDisabled={!known || !canManageSettings || !!savingKey}
                          onPress={() => mutateSetting("scan_frequency_hours", v, writerFor("scan_frequency_hours"))}
                        >
                          {label}
                        </HeroButton>
                        {!canManageSettings
                          ? unavailableReason(`Scan frequency: ${label}`, reasonText(`Scan frequency: ${label}`, refuses(`sets how often every enrolled host runs a vulnerability scan — ${label === "Off" ? "never" : label === "Daily" ? "once a day" : "once a week"}`)))
                          : null}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-text-primary">On-demand scan</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Trigger immediately via API or CLI. Agent picks up <span className="mono">run_scan</span> on next heartbeat.</div>
                    {!triggerScan.allowed && <div className="text-2xs text-text-muted mt-1">{triggerScan.reason}.</div>}
                  </div>
                  {triggerScan.allowed ? (
                    <Button variant="secondary" onClick={triggerAll}>{triggerArmed ? (<><Check size={14} className="shrink-0" />Confirm fleet scan</>) : (<><Radar size={14} className="shrink-0" />Trigger all</>)}</Button>
                  ) : (
                    /* Same reason as the preview button above: a disabled
                       control's `title` is never shown and a visible sentence is
                       not reachable, so the refusal gets a focusable target of
                       its own beside the control. */
                    unavailableAction({ label: "Trigger all", reason: triggerScan, icon: <Radar size={14} className="shrink-0" /> })
                  )}
                </div>
              </div>
            </Card>

            {/* Trivy engine + DB lifecycle */}
            <Card title="Trivy engine & vulnerability database" subtitle="Versions, update checks, and auto-update policy for the deep-scanning stack">
              <div className="space-y-4">
                {/* Version & health rows */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="border border-[var(--border-default)] rounded-lg p-4 flex flex-col gap-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Engine — trivy binary</span>
                      {trivy === null ? (
                        <Chip color="default" variant="soft" size="sm">unknown</Chip>
                      ) : trivy.stagedVersion && trivy.updateAvailable ? (
                        <Chip color="warning" variant="soft" size="sm">update available</Chip>
                      ) : trivy.stagedVersion ? (
                        <Chip color="success" variant="soft" size="sm">up to date</Chip>
                      ) : (
                        <Chip color="default" variant="soft" size="sm">not mirrored</Chip>
                      )}
                    </div>
                    <div className="flex items-baseline gap-2 flex-wrap">
                      <span className="text-lg font-semibold text-text-primary mono">{trivy?.stagedVersion || "—"}</span>
                      {trivy?.stagedVersion && trivy?.updateAvailable && trivy?.latest && (
                        <span className="text-xs text-text-muted">→ <span className="text-amber-600 dark:text-amber-400 font-semibold">{trivy.latest}</span></span>
                      )}
                    </div>
                    <div className="text-2xs text-text-muted space-y-0.5">
                      <div>{trivy?.lastChecked ? <>Last checked <b className="text-text-secondary">{new Date(trivy.lastChecked).toLocaleString()}</b></> : "Never checked — run a check below"}</div>
                      <div>
                        {trivyLoading ? "Loading mirror state…" : trivy?.binaries && Object.keys(trivy.binaries).length > 0
                          ? <>{Object.keys(trivy.binaries).length} platform build{Object.keys(trivy.binaries).length === 1 ? "" : "s"} mirrored for agents</>
                          : "No platform builds mirrored — run scripts/sync-trivy.ps1 on the server"}
                      </div>
                    </div>
                  </div>
                  <div className="border border-[var(--border-default)] rounded-lg p-4 flex flex-col gap-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Database — trivy-db</span>
                      {trivyLoading ? (
                        <Chip color="default" variant="soft" size="sm">…</Chip>
                      ) : trivy?.dbSeed ? (
                        <Chip color="success" variant="soft" size="sm">seeded</Chip>
                      ) : (
                        <Chip color="warning" variant="soft" size="sm">not seeded</Chip>
                      )}
                    </div>
                    <div className="flex items-baseline gap-2 flex-wrap">
                      <span className="text-lg font-semibold text-text-primary mono">{trivy?.dbSeed ? `${(trivy.dbSeed.sizeBytes / 1048576).toFixed(0)} MB` : "—"}</span>
                      {trivy?.dbSeed && <span className="text-2xs text-text-muted">seeded {new Date(trivy.dbSeed.modifiedAt).toLocaleString()}</span>}
                    </div>
                    <div className="text-2xs text-text-muted space-y-0.5">
                      <div>Synced on schedule when auto-update is ON (below).</div>
                      <div>Agents pull from this server at provisioning — never the public internet.</div>
                    </div>
                  </div>
                </div>

                {/* Check / install. TWO buttons, never one that does both: the server used to
                    install the engine from the CHECK route, so a button labelled
                    "Check for Updates" replaced the engine on the fleet while
                    reporting only that a check had run. Checking is now free of
                    consequence, and installing is a separate, named act. */}
                <div className="flex items-center gap-3 flex-wrap">
                  {/* FE-010: a THIRD disabled-with-no-reachable-reason control
                      this page had. The visible sentence beside it is not
                      reachable, so a refused role saw a greyed-out button and
                      nothing else. While it is unavailable it now gets the one
                      named, focusable explanation target beside the control. */}
                  {!canManageSettings ? (
                    unavailableAction({
                      label: "Check for Updates",
                      reason: refuses("asks the Trivy mirror whether a newer engine release exists, and stages it on this server"),
                      icon: <RefreshCw size={14} className="shrink-0" />,
                    })
                  ) : trivyInstall?.state === "running" ? (
                    /* A running install owns the row: there is nothing to click,
                       and offering "Check" mid-download would invite a second run
                       the backend refuses as busy. */
                    <HeroButton variant="secondary" isDisabled>
                      <Download size={14} className="shrink-0" />
                      Installing…
                    </HeroButton>
                  ) : trivy?.updateAvailable && trivy?.latest ? (
                    <HeroButton variant="primary" onPress={installTrivyUpdate} isPending={trivyInstalling}>
                      <Download size={14} className="shrink-0" />
                      {trivyInstalling ? "Starting…" : `Download & Install ${trivy.latest}`}
                    </HeroButton>
                  ) : (
                    <Button variant="secondary" onClick={checkTrivyUpdates} disabled={trivyChecking}>
                      <RefreshCw size={14} className={`shrink-0 ${trivyChecking ? "animate-spin" : ""}`} />
                      {trivyChecking ? "Checking…" : "Check for Updates"}
                    </Button>
                  )}
                  {!canManageSettings && <span className="text-2xs text-text-muted">{manageSettings.reason}</span>}
                  {trivyCheckResult && (
                    <span className={`text-xs ${/error|fail|Cannot|Network|not started/i.test(trivyCheckResult) ? "text-vermilion" : "text-text-secondary"}`}>{trivyCheckResult}</span>
                  )}
                </div>

                {/* Install progress. Determinate ONLY when the server sent a
                    Content-Length: totalBytes is null otherwise, and a bar
                    computed from a null total renders as a confident 0% that never
                    moves, which is worse than saying "working on it". */}
                {trivyInstall?.state === "running" && trivyInstall.progress && (
                  <div className="w-full max-w-md">
                    <ProgressBar
                      aria-label={`Installing trivy ${trivyInstall.version || ""}`}
                      size="sm"
                      isIndeterminate={!trivyInstall.progress.totalBytes}
                      value={trivyInstall.progress.totalBytes ? Math.min(100, Math.round((trivyInstall.progress.receivedBytes || 0) / trivyInstall.progress.totalBytes * 100)) : 0}
                    >
                      <ProgressBar.Track>
                        <ProgressBar.Fill />
                      </ProgressBar.Track>
                    </ProgressBar>
                    <div className="mt-1 flex items-baseline justify-between gap-2 text-2xs text-text-muted">
                      <span>{trivyInstall.progress.message}</span>
                      {trivyInstall.progress.totalBytes ? (
                        <span className="tabular-nums shrink-0">
                          {fmtBytes(trivyInstall.progress.receivedBytes || 0)} / {fmtBytes(trivyInstall.progress.totalBytes)}
                        </span>
                      ) : null}
                    </div>
                  </div>
                )}

                {/* Granular auto-update toggles */}
                <Toggle k="trivy_auto_update_engine" label="Auto-update engine binary"
                  desc="When a new Trivy release is detected upstream, the server mirror fetches and stages the new build automatically. Agents provision the new engine at their next install/scan cycle."
                  on={trivyRead === "ok" ? trivy?.autoUpdateEngine === true : null}
                  onToggle={() => toggleSetting("trivy_auto_update_engine", trivyRead === "ok" ? trivy?.autoUpdateEngine === true : null, (v) => setTrivy((t: any) => ({ ...t, autoUpdateEngine: v === "true" })))}
                  disabled={trivyRead !== "ok" || !canManageSettings || !!savingKey} reason={!canManageSettings ? manageSettings.reason : trivyRead === "ok" ? undefined : "Unknown — the server did not answer the trivy read."} />
                <Toggle k="trivy_auto_update_db" label="Auto-update database (trivy-db)"
                  desc="Keeps the mirrored vulnerability DB fresh — the seed re-syncs on a daily schedule (and whenever a check finds it older than 24h). Agents seed their local cache from this mirror."
                  on={trivyRead === "ok" ? trivy?.autoUpdateDb === true : null}
                  onToggle={() => toggleSetting("trivy_auto_update_db", trivyRead === "ok" ? trivy?.autoUpdateDb === true : null, (v) => setTrivy((t: any) => ({ ...t, autoUpdateDb: v === "true" })))}
                  disabled={trivyRead !== "ok" || !canManageSettings || !!savingKey} reason={!canManageSettings ? manageSettings.reason : trivyRead === "ok" ? undefined : "Unknown — the server did not answer the trivy read."} />
              </div>
            </Card>

            {/* Trivy / osquery */}
            <Card title="Deep scanning tools" subtitle="Installed by agents — trivy everywhere; osquery on Windows and Linux (Linux from the server-mirrored .deb)">
              <div className="space-y-3">
                {[
                  ["Trivy", "Full filesystem vulnerability scanner", "winget install aquasecurity.trivy / apt install trivy", "trivy"],
                  ["osquery", "SQL-based inventory (packages, listening ports, running services). Windows agents install the MSI from the mirror. Linux distributions ship no osquery package, and an unsigned public .deb is refused by policy, so the server mirror now carries the Linux .deb and the agent installs it from there.", "winget install osquery.osquery (Windows) / server mirror osquery-*.deb (Linux)", "osqueryi"],
                  ["winget", "Windows package manager, auto-provisioned from this server on 21H2+", "agent/dist/managers/winget-*.msixbundle", "winget"],
                  ["Chocolatey", "Windows package manager fallback, auto-provisioned on all builds incl. 1507/Win7", "agent/dist/managers/chocolatey-*.nupkg", "choco"],
                ].map(([name, desc, install]) => (
                  <div key={name} className="flex items-start justify-between gap-4 py-2 border-b border-[var(--border-default)] last:border-0">
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-medium text-text-primary">{name}</div>
                      <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
                      <div className="text-xs font-mono text-text-muted mt-1 break-all">{install}</div>
                    </div>
                    {/* osquery is mirrored for Windows AND Linux now. If a
                        platform gap returns, label it here rather than
                        claiming auto-install for both. */}
                    <Chip color="accent" variant="soft" size="sm" className="shrink-0">auto-install</Chip>
                  </div>
                ))}

                {/* Lynis + Apotrope are MIRRORED, so they carry the real state and
                    the same two acts the trivy engine has. They are drawn apart
                    from the four above because a hardcoded `auto-install` chip on
                    a tool this server actually versions answers nothing: it reads
                    identically whether the mirror is current or three releases
                    behind. */}
                {POSTURE_ROWS.map(({ kind, name, desc, artifact }) => {
                  const t: any = posture?.tools?.[kind];
                  const running = postureInstall?.state === "running" && postureInstall?.tool === kind;
                  const justInstalled = postureInstall?.state === "done" && postureInstall?.tool === kind;
                  return (
                    <div key={kind} className="flex items-start justify-between gap-4 py-2 border-b border-[var(--border-default)] last:border-0">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm font-medium text-text-primary">{name}</span>
                          {t?.staged ? <span className="text-2xs font-mono text-text-muted">staged {t.staged}</span> : null}
                        </div>
                        <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
                        <div className="text-xs font-mono text-text-muted mt-1 break-all">{artifact}</div>

                        {/* Determinate only when the server declared a
                            Content-Length. totalBytes is null otherwise, and an
                            indeterminate bar is the honest answer - a bar computed
                            from a null total is a confident 0% that never moves. */}
                        {running && postureInstall.progress && (
                          <div className="mt-2 w-full max-w-sm">
                            <ProgressBar
                              aria-label={`Installing ${name} ${postureInstall.version || ""}`}
                              size="sm"
                              isIndeterminate={!postureInstall.progress.totalBytes}
                              value={postureInstall.progress.totalBytes ? Math.min(100, Math.round((postureInstall.progress.receivedBytes || 0) / postureInstall.progress.totalBytes * 100)) : 0}
                            >
                              <ProgressBar.Track>
                                <ProgressBar.Fill />
                              </ProgressBar.Track>
                            </ProgressBar>
                            <div className="mt-1 flex items-baseline justify-between gap-2 text-2xs text-text-muted">
                              <span>{postureInstall.progress.message}</span>
                              {postureInstall.progress.totalBytes ? (
                                <span className="tabular-nums shrink-0">
                                  {fmtBytes(postureInstall.progress.receivedBytes || 0)} / {fmtBytes(postureInstall.progress.totalBytes)}
                                </span>
                              ) : null}
                            </div>
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-2 shrink-0 flex-wrap justify-end">
                        {running ? (
                          <HeroButton variant="secondary" isDisabled>
                            <Download size={14} className="shrink-0" />
                            Installing…
                          </HeroButton>
                        ) : t?.updateAvailable && t?.latest ? (
                          <HeroButton
                            variant="primary"
                            isPending={postureStarting === kind}
                            onPress={() => installPostureTool(kind, t.latest)}
                          >
                            <Download size={14} className="shrink-0" />
                            {postureStarting === kind ? "Starting…" : `Download & Install ${t.latest}`}
                          </HeroButton>
                        ) : t?.error ? (
                          <Chip color="danger" variant="soft" size="sm">unreachable</Chip>
                        ) : justInstalled ? (
                          <Chip color="success" variant="soft" size="sm">installed</Chip>
                        ) : t?.staged ? (
                          <Chip color="success" variant="soft" size="sm">up to date</Chip>
                        ) : t ? (
                          <Chip color="default" variant="soft" size="sm">not mirrored</Chip>
                        ) : (
                          <Chip color="accent" variant="soft" size="sm">auto-install</Chip>
                        )}
                      </div>
                    </div>
                  );
                })}

                {/* One check covers both tools, and it makes the same promise as
                    the trivy card's: it CHANGES NOTHING. The install is the button
                    on whichever row has an update. */}
                <div className="flex items-center gap-3 flex-wrap pt-1">
                  {!canManageSettings ? (
                    unavailableAction({
                      label: "Check Lynis & Apotrope",
                      reason: refuses("asks upstream whether a newer Lynis or Apotrope release exists"),
                      icon: <RefreshCw size={14} className="shrink-0" />,
                    })
                  ) : (
                    <Button variant="secondary" onClick={checkPostureUpdates} disabled={postureChecking}>
                      <RefreshCw size={14} className={`shrink-0 ${postureChecking ? "animate-spin" : ""}`} />
                      {postureChecking ? "Checking…" : "Check Lynis & Apotrope"}
                    </Button>
                  )}
                  {postureResult && (
                    <span className={`text-xs ${/fail|Cannot|Network|not started/i.test(postureResult) ? "text-vermelion" : "text-text-secondary"}`}>{postureResult}</span>
                  )}
                </div>
              </div>
            </Card>
            </div>

            {/* Mirrors */}
            <div id="mirrors" className="scroll-mt-4 space-y-5">
            {/* Package mirror (v2: built-in managers + on-demand app MSIs) */}
            <Card title="Package mirror" subtitle="Built-in winget/choco/choco-legacy + staged app installers">
              <Toggle k="package_mirror_retain_server" label="Keep packages on server"
                desc="When ON, staged app installers stay on this server's disk after serving, so air-gapped hosts can always provision from the mirror. When OFF, the server is a pass-through cache: it fetches the installer upstream on demand, streams it to the agent, and deletes it right after serving (saves disk, needs internet)."
                on={known ? retainPkgs : null} onToggle={() => toggleSetting("package_mirror_retain_server", known ? retainPkgs : null, (v) => setRetainPkgs(v === "true"))}
                disabled={!known || !canManageSettings || !!savingKey} reason={!canManageSettings ? manageSettings.reason : readOnlyReason} />
              <div className="pt-3 mt-1 border-t border-[var(--border-default)] space-y-3">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Mirrored managers</span>
                  <HeroButton variant="outline" size="sm" onPress={() => loadMirrors()} aria-label="Refresh mirror state">
                    {mirrorsLoading ? "Refreshing…" : "Refresh"}
                  </HeroButton>
                </div>
                {mirrorsLoading && !managers && !packages ? (
                  <div className="text-xs text-text-muted">Loading mirror state…</div>
                ) : (
                  <div className="space-y-2">
                    {[["winget", managers?.winget], ["choco", managers?.choco], ["choco-legacy", managers?.chocoLegacy]].map(([name, m]: any[]) => (
                      <div key={name} className="flex items-center justify-between gap-2 flex-wrap">
                        <span className="text-xs text-text-primary mono">{name} <span className="text-text-muted">{m?.version || ""}</span></span>
                        {m ? (
                          <Chip color="success" variant="soft" size="sm">{(m.sizeBytes / 1048576).toFixed(1)} MB mirrored</Chip>
                        ) : (
                          <Chip color="default" variant="soft" size="sm">not mirrored</Chip>
                        )}
                      </div>
                    ))}
                  </div>
                )}
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Staged apps ({stagedApps.length})</span>
                  {packages && (
                    <Chip color={packages.retained === false ? "warning" : "default"} variant="soft" size="sm">
                      {packages.retained === false ? "pass-through (not retained)" : "retained on server"}
                    </Chip>
                  )}
                </div>
                {stagedApps.length === 0 ? (
                  <div className="text-xs text-text-muted">No apps staged — nothing is pre-staged by design.</div>
                ) : (
                  <div className="space-y-2">
                    {stagedApps.map((a) => (
                      <div key={a.name} className="flex items-center justify-between gap-2 flex-wrap">
                        <span className="text-xs text-text-primary mono">{a.name} <span className="text-text-muted">{a.version}</span></span>
                        <Chip color="success" variant="soft" size="sm">{a.sizeBytes > 0 ? `${(a.sizeBytes / 1048576).toFixed(1)} MB` : "staged"}</Chip>
                      </div>
                    ))}
                  </div>
                )}
                <div className="text-xs text-text-secondary leading-relaxed">
                  Apps enter the mirror on demand only — run <span className="mono">scripts/sync-packages.ps1 -App &lt;name&gt; -Version &lt;ver&gt; -Url &lt;msi&gt;</span> on the server when an app is first needed. Managers (winget/choco/choco-legacy) are always kept, like trivy.
                </div>
              </div>
            </Card>
            </div>

            {/* Platform */}
            <div id="platform" className="scroll-mt-4 space-y-5">
            {/* Security */}

            {/* Security */}
            <Card title="Security" subtitle="Authentication, encryption, signing">
              <div className="space-y-3">
                {[
                  ["RBAC", "6 roles: SuperAdmin → TenantAdmin → Analyst → Operator → Auditor → Viewer. Enforced on all API writes."],
                  ["MFA (TOTP)", "Setup via /auth/mfa/setup → scan QR → enable. Login requires 6-digit code when enabled."],
                  ["X.509 device certs", "Each agent gets a real certificate from the embedded VMR CA on enrollment."],
                  ["Ed25519 command signing", "Remediation commands are signed; agents verify with server pubkey (fail-closed)."],
                  ["Hash-chained audit", "Each entry seals the previous: hₙ = sha256(hₙ₋₁ ‖ event). Tamper-evident, append-only."],
                ].map(([name, desc]) => (
                  <div key={name} className="py-2 border-b border-[var(--border-default)] last:border-0">
                    <div className="text-sm font-medium text-text-primary">{name}</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
                  </div>
                ))}
              </div>
            </Card>

            {/* Environment info */}
            <Card title="Environment">
              <div className="grid grid-cols-2 gap-3 text-xs">
                {[
                  // getApiBase() (not the `API` Proxy): React cannot render a
                  // Proxy object as a child — the lazy getter returns a string.
                  ["API", getApiBase()],
                  ["Database", "SQLite (Windows) or Postgres (Docker)"],
                  ["Cache", "Redis optional — in-memory fallback"],
                  ["Agent binary", "Go, single file, ~10 MB"],
                ].map(([k, v]) => (
                  <div key={k} className="bg-[var(--bg-code)] rounded p-2">
                    <div className="text-text-muted uppercase tracking-wide">{k}</div>
                    <div className="text-text-primary mt-0.5 break-all">{v}</div>
                  </div>
                ))}
              </div>
            </Card>
            </div>

            {/* AI Assistant — remains available when the floating bubble is disabled. */}
            <div id="ai-assistant" className="scroll-mt-4 space-y-5">
              <AiFeatureSettings />
            </div>

            {/* Danger zone */}
            <div id="danger" className="scroll-mt-4 space-y-5">
            {/* Danger zone */}
            <Card title="Danger zone" subtitle="Irreversible actions — proceed with care" className="border-danger/40">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-4 py-2">
                  <div>
                    <div className="text-sm font-medium text-text-primary">Reset dashboard layout</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Clears the saved widget order/hidden state (<span className="mono">vmr-dash-layout</span> in localStorage) and restores the default dashboard.</div>
                  </div>
                  <Button variant="secondary" onPress={() => openDanger("layout")}><RotateCcw size={14} className="shrink-0" />Reset layout</Button>
                </div>
                <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-text-primary">Reset settings to defaults</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Resets the keys this page manages (<span className="mono">auto_remediation_enabled=false</span>, <span className="mono">auto_verify_remediation=true</span>, <span className="mono">package_mirror_retain_server=true</span>) — other settings keys are untouched. Requires the {manageSettings.needs} role.</div>
                    {!canManageSettings && <div className="text-xs text-amber-600 dark:text-amber-400 mt-1">{manageSettings.reason}.</div>}
                  </div>
                  {canManageSettings ? (
                    /* FE-010: the usable button goes straight under Tooltip -
                       one control, one focus stop, explanation intact. */
                    <Tooltip>
                      <Button variant="secondary" onPress={() => openDanger("settings")}><RotateCcw size={14} className="shrink-0" />Reset settings</Button>
                      <Tooltip.Content>Reset auto_remediation_enabled to false</Tooltip.Content>
                    </Tooltip>
                  ) : (
                    /* MERGE RESOLUTION (P2-T6 onto P2-T11). T6's SHAPE is kept
                       wholesale: the button goes straight under <Tooltip> because
                       HeroUI's tooltip renders its own div[role=button] with
                       tabIndex 0 and never merges into its child, so the old
                       Tooltip.Trigger > span tabIndex > Button shape was THREE
                       focus stops and TWO role=button nodes for one action - a
                       pointer user clicked the real button while a keyboard user
                       tabbed onto a wrapper that announced a button name and, on
                       Enter, did nothing.

                       T6's REASON STRING is discarded, not merged. It hardcoded
                       `Requires SuperAdmin - you are ${roleLabel}`, which would
                       have restated the minimum role in a SIXTEENTH place and
                       undone the point of the sibling lane that just removed
                       fourteen of them in favour of one derived sentence. The
                       refusal text now comes from manageSettings.reason, so the
                       gate AND the sentence still come from one call. */
                    unavailableAction({ label: "Reset settings", reason: refuses("turns auto-remediation and auto-verify back to their defaults on every host"), icon: <RotateCcw size={14} className="shrink-0" /> })
                  )}
                </div>
                <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
                  <div>
                    <div className="text-sm font-semibold text-danger">Reset database (fleet data)</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Permanently deletes all devices, findings, tasks and scans. Cannot be undone.</div>
                    {!canManageSettings && <div className="text-xs text-amber-600 dark:text-amber-400 mt-1">{manageSettings.reason}.</div>}
                  </div>
                  {canManageSettings ? (
                    <Tooltip>
                      <Button variant="danger" onPress={() => openDanger("fleet")}><Trash2 size={14} className="shrink-0" />Reset fleet data</Button>
                      <Tooltip.Content>Permanently delete all fleet data</Tooltip.Content>
                    </Tooltip>
                  ) : (
                    /* Same resolution as the reset above: T6's accessible shape,
                       T11's derived refusal text. See the note there. */
                    unavailableAction({ label: "Reset fleet data", reason: refuses("permanently deletes every device, finding, task and scan in the console"), variant: "danger", icon: <Trash2 size={14} className="shrink-0" /> })
                  )}
                </div>
              </div>
            </Card>
            </div>
          </div>
          </div>
        )}
        {/* WARNING alert dialog for danger-zone actions (requires explicit action) */}
        <AlertDialog.Backdrop isOpen={!!dangerModal} onOpenChange={(open) => { if (!open) setDangerModal(null); }} isDismissable={false}>
          <AlertDialog.Container>
            <AlertDialog.Dialog aria-label="Danger zone confirmation" className="max-w-md">
              <AlertDialog.Header className="items-center text-center">
                <AlertDialog.Icon status="danger" />
                <AlertDialog.Heading>
                  {dangerModal === "layout" && "Reset dashboard layout?"}
                  {dangerModal === "settings" && "Reset settings to defaults?"}
                  {dangerModal === "fleet" && "Reset database (fleet data)?"}
                </AlertDialog.Heading>
              </AlertDialog.Header>
              <AlertDialog.Body>
                {dangerModal === "layout" && (
                  <div className="text-xs text-text-secondary">This clears <span className="mono">vmr-dash-layout</span> from this browser and restores the default widget order. No server data is affected.</div>
                )}
                {dangerModal === "settings" && (
                  <div className="text-xs text-text-secondary">This sets known settings back to defaults: <span className="mono">auto_remediation_enabled=false</span>, <span className="mono">auto_verify_remediation=true</span>, <span className="mono">package_mirror_retain_server=true</span>. Agents stop auto-patching until re-enabled.</div>
                )}
                {dangerModal === "fleet" && (
                  <div className="space-y-3">
                    <div className="text-xs text-text-secondary">This <span className="font-semibold text-danger">permanently deletes all fleet data</span>: devices, findings, remediation tasks and scans. Audit history may be preserved by the backend. <span className="font-medium">This cannot be undone.</span></div>
                    <div className="text-xs text-text-secondary">Enrolled agents detect the wipe and re-enroll automatically <span className="font-medium">while their install token is still valid (15 min)</span> — older agents must be reinstalled with a fresh token from the Devices page.</div>
                    <Input value={resetConfirm} onChange={e => setResetConfirm(e.target.value)} placeholder="Type RESET to confirm"
                      className="w-full bg-[var(--bg-input)] border border-danger/50 rounded-md px-3 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted" />
                    {resetResult && <div className="text-xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2 text-text-secondary break-all">{resetResult}</div>}
                  </div>
                )}
              </AlertDialog.Body>
              <AlertDialog.Footer>
                <Button variant="secondary" onPress={() => setDangerModal(null)}>Cancel</Button>
                {dangerModal === "fleet" ? (
                  <Button variant="danger" loading={resetBusy} disabled={resetConfirm !== "RESET"} onPress={confirmDanger}><Trash2 size={14} className="shrink-0" />Delete fleet data</Button>
                ) : (
                  <Button variant="danger" loading={resetBusy} onPress={confirmDanger}><Check size={14} className="shrink-0" />Confirm</Button>
                )}
              </AlertDialog.Footer>
            </AlertDialog.Dialog>
          </AlertDialog.Container>
        </AlertDialog.Backdrop>
      </Content>
    </Shell>
  );
}
