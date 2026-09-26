"use client";
import { useEffect, useState } from "react";
import { Check, Radar, RefreshCw, RotateCcw, Trash2 } from "lucide-react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, Skeleton } from "../../components/ui";
import { PopupToast } from "../../components/toast";
import { useAuth } from "../../components/auth";
import { AlertDialog, Alert, Chip, Input, Switch, Tooltip, Button as HeroButton } from "@heroui/react";
import { fetchApi, fetchRaw, getApiBase } from "../../components/api";


// Module-scope Toggle (hoisted out of SettingsPage so it is not re-created on
// every render). `k` is the platform-setting key — kept for readability and
// the static layout tests, not used in the render body.
function Toggle({ k, label, desc, on, onToggle, disabled, reason }: { k: string; label: string; desc: string; on: boolean; onToggle: () => void; disabled?: boolean; reason?: string }) {
  return (
    <div className="flex items-start justify-between gap-4 py-3 border-b border-[var(--border-default)] last:border-0">
      <div className="flex-1 min-w-0">
        <div className="text-sm font-medium text-text-primary">{label}</div>
        <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
        {disabled && reason && <div className="text-xs text-text-muted mt-1">{reason}</div>}
      </div>
      <div className="flex items-center gap-2 shrink-0 pt-0.5">
        <Chip color={on ? "success" : "default"} variant="soft" size="sm">{on ? "ON" : "OFF"}</Chip>
        <Tooltip>
          <Tooltip.Trigger>
            <span>
              <Switch isSelected={on} onChange={() => onToggle()} isDisabled={disabled} aria-label={label} size="sm">
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </span>
          </Tooltip.Trigger>
          <Tooltip.Content>{disabled ? reason : `Toggle ${label}`}</Tooltip.Content>
        </Tooltip>
      </div>
    </div>
  );
}

export default function SettingsPage() {
  const auth = useAuth();
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState("");
  const [autoRem, setAutoRem] = useState(false);
  const [autoVerify, setAutoVerify] = useState(true);
  // Package-mirror retention (v2): ON (default) keeps staged app MSIs on
  // server disk for air-gapped serving; OFF makes the server a pass-through
  // cache (fetch upstream, stream to agent, delete after serving).
  const [retainPkgs, setRetainPkgs] = useState(true);
  const [msgOk, setMsgOk] = useState(false);
  const [dangerModal, setDangerModal] = useState<null | "layout" | "settings" | "fleet">(null);
  const [resetConfirm, setResetConfirm] = useState("");
  const [resetResult, setResetResult] = useState("");
  const [resetBusy, setResetBusy] = useState(false);
  // Server truth (settings/routes.ts): PUT /settings and POST /settings/reset both
  // requireRole('SuperAdmin'). The UI gates to SuperAdmin-only — notably the fleet
  // reset is NOT Operator-allowed server-side, so it isn't here either.
  const canManageSettings = auth.isSuperAdmin;
  const roleLabel = auth.user?.role || "not signed in";

  useEffect(() => { auth.load(); load(); loadTrivy(); loadMirrors(); }, []);

  // --- Trivy engine & DB lifecycle ---
  const [trivy, setTrivy] = useState<any | null>(null);
  const [trivyLoading, setTrivyLoading] = useState(true);
  const [trivyChecking, setTrivyChecking] = useState(false);
  const [trivyCheckResult, setTrivyCheckResult] = useState("");

  // --- Package + manager mirrors (v2, live state) ---
  const [managers, setManagers] = useState<any | null>(null);
  const [packages, setPackages] = useState<any | null>(null);
  const [mirrorsLoading, setMirrorsLoading] = useState(true);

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
    fetchApi("/settings/trivy")
      .then(d => setTrivy(d))
      .catch(() => setTrivy(null))
      .finally(() => setTrivyLoading(false));
  }

  async function checkTrivyUpdates() {
    setTrivyChecking(true);
    setTrivyCheckResult("");
    try {
      const j = await fetchApi("/settings/trivy/check", { method: "POST", json: {} });
      const e = j.engine || {};
      if (e.error) setTrivyCheckResult(`Engine check failed: ${e.error}`);
      else if (e.updateAvailable) setTrivyCheckResult(`New engine version ${e.latest} available${j.engine?.autoSynced ? "" : " — enable auto-update or run scripts/sync-trivy.ps1"}.`);
      else setTrivyCheckResult(`Engine up to date (${e.staged}) · DB ${j.db?.ok ? "re-synced" : (j.db?.skipped || j.db?.error || "current")}.`);
      loadTrivy();
    } catch (err: any) {
      setTrivyCheckResult(err?.status === 403 ? "Requires SuperAdmin permissions." : (err?.status ? `Check failed (${err.status})${err.message ? `: ${err.message}` : ""}` : "Network error — cannot reach API (is backend on :3001?)"));
    }
    setTrivyChecking(false);
    setTimeout(() => setTrivyCheckResult(""), 12000);
  }

  function load() {
    fetchApi("/settings").then(d => {
      if (d.settings) {
        setSettings(d.settings);
        setAutoRem(d.settings.auto_remediation_enabled === "true");
        setAutoVerify(d.settings.auto_verify_remediation !== "false"); // default ON
        setRetainPkgs(d.settings.package_mirror_retain_server !== "false"); // default ON
      }
      setLoading(false);
    }).catch(() => { setLoading(false); setMsg("Cannot reach API — is backend on :3001?"); });
  }

  // Human-readable names for settings keys — the popup toast shows these,
  // never the raw snake_case key.
  const SETTING_LABELS: Record<string, string> = {
    auto_remediation_enabled: "Auto-remediation",
    auto_verify_remediation: "Auto-verify after remediation",
    package_mirror_retain_server: "Keep packages on server",
    maintenance_windows: "Maintenance windows",
  };

  async function update(key: string, value: string): Promise<boolean> {
    setMsg("");
    try {
      await fetchApi("/settings", { method: "PUT", json: { key, value } });
      const label = SETTING_LABELS[key] || key.replace(/_/g, " ");
      if (key === "auto_remediation_enabled") {
        setMsg(value === "true"
          ? "Auto-remediation is now ON — vulnerable packages will be patched automatically after each scan."
          : "Auto-remediation is now OFF — agents will no longer patch automatically.");
      } else if (key === "auto_verify_remediation") {
        setMsg(value === "true"
          ? "Auto-verify is now ON — successful tasks are re-scanned and verified automatically."
          : "Auto-verify is now OFF — successful tasks wait for a manual Verify click.");
      } else {
        setMsg(value === "true" || value === "false"
          ? `${label} is now ${value === "true" ? "ON" : "OFF"}.`
          : `${label} updated.`);
      }
      setMsgOk(true); load();
      return true;
    } catch (e: any) {
      const err = e?.status ? String(e.message || "").slice(0, 80) : "";
      setMsg(!e || e.status == null
        ? "Network error — cannot reach API (is backend on :3001?)"
        : (e.status === 401 || e.status === 403
          ? "You need SuperAdmin permissions to change settings."
          : `Couldn't save the setting (${e.status})${err ? `: ${err}` : ""}.`));
      setMsgOk(false);
      // The switch the operator just flipped is NOT in this state any more.
      // `load()` only runs on the success path, so without an explicit revert
      // the UI keeps claiming the new value until something else reloads the
      // page - an operator turning auto-remediation OFF on a 403 would keep
      // reading "OFF" while the server still patches the fleet.
      return false;
    } finally {
      setTimeout(() => setMsg(""), 5000);
    }
  }

  /**
   * Optimistic toggle with a revert-on-failure contract, shared by every
   * switch on this page. The old shape was `setX(v); update(key, ...)` in each
   * of four places, and the catch in `update` only set a message - the state
   * diverged silently. One helper, one contract, and the busy key doubles as
   * the disabled reason so a double click cannot fire two PUTs.
   */
  const [savingKey, setSavingKey] = useState<string | null>(null);
  async function toggleSetting(key: string, current: boolean, apply: (v: boolean) => void) {
    if (!canManageSettings || savingKey) return;
    const next = !current;
    apply(next);
    setSavingKey(key);
    const ok = await update(key, next ? "true" : "false");
    if (!ok) apply(current);
    setSavingKey((k) => (k === key ? null : k));
  }

  const [triggerArmed, setTriggerArmed] = useState(false);
  // Auto-rem dry-run preview (POST /remediations/preview): read-only — shows
  // what the trigger would create right now, and why anything is blocked.
  const [previewLoading, setPreviewLoading] = useState(false);
  const [preview, setPreview] = useState<any | null>(null);
  const [previewError, setPreviewError] = useState("");

  async function loadPreview() {
    setPreviewLoading(true); setPreviewError("");
    try {
      const j = await fetchApi("/remediations/preview", { method: "POST", json: {} });
      setPreview(j);
    } catch (e: any) { setPreviewError(e?.status ? (e.message || `Preview failed (${e.status})`) : "Network error — cannot reach API (is backend on :3001?)"); }
    setPreviewLoading(false);
  }

  async function triggerAll() {
    // Two-step confirm: a fleet-wide scan hits every online agent.
    if (!triggerArmed) {
      setTriggerArmed(true);
      setMsg("Click again to confirm a scan of the whole fleet");
      setMsgOk(true);
      setTimeout(() => { setTriggerArmed(false); setMsg(""); }, 6000);
      return;
    }
    setTriggerArmed(false);
    setMsg("");
    try {
      const d = await fetchApi("/scans/trigger", { method: "POST", json: { confirmAll: true } });
      // Never report "Triggered" on a 4xx/5xx — fetchApi throws, so reaching
      // here means the real success path.
      setMsg(d.message && d.message !== "Triggered" ? d.message : "Fleet scan requested — agents pick it up on their next heartbeat.");
      setMsgOk(true);
    } catch (e: any) {
      const err = e?.status ? String(e.message || "").slice(0, 100) : "";
      setMsg(!e || e.status == null
        ? "Network error — cannot reach API (is backend on :3001?)"
        : (e.status === 401 || e.status === 403
          ? "You need Operator permissions or higher to trigger scans."
          : `Couldn't start the fleet scan (${e.status})${err && err !== "{}" ? `: ${err}` : ""}.`));
      setMsgOk(false);
    }
    setTimeout(() => setMsg(""), 4000);
  }

  function openDanger(kind: "layout" | "settings" | "fleet") {
    setDangerModal(kind);
    setResetConfirm("");
    setResetResult("");
  }

  async function confirmDanger() {
    if (dangerModal === "layout") {
      try { localStorage.removeItem("vmr-dash-layout"); } catch {}
      setMsg("Dashboard layout reset to defaults");
      setMsgOk(true);
      setDangerModal(null);
      setTimeout(() => setMsg(""), 3000);
    } else if (dangerModal === "settings") {
      setResetBusy(true);
      try {
        // Known settings keys used by this page — reset exactly those.
        // Honest scope: auto-remediation OFF, auto-verify ON, package-mirror
        // retention ON. Other keys (scan_frequency_hours, default_scan_group,
        // max_findings_per_scan) are left untouched.
        const defaults: Record<string, string> = { auto_remediation_enabled: "false", auto_verify_remediation: "true", package_mirror_retain_server: "true" };
        let failed = "";
        for (const [k, v] of Object.entries(defaults)) {
          try {
            await fetchApi("/settings", {
              method: "PUT",
              json: { key: k, value: v },
            });
          } catch (e: any) {
            const err = e?.status ? String(e.message || "").slice(0, 80) : "cannot reach API";
            failed = e?.status === 401 || e?.status === 403 ? `requires SuperAdmin (${e.status})` : e?.status ? `(${e.status}): ${err}` : err;
            break;
          }
        }
        if (failed) {
          setMsg(`Couldn't reset settings${failed.startsWith("requires SuperAdmin") ? " — you need SuperAdmin permissions" : ` — ${failed}`}.`);
          setMsgOk(false);
        } else {
          setAutoRem(false);
          setAutoVerify(true);
          setRetainPkgs(true);
          load();
          setMsg("Settings were reset to defaults — auto-remediation OFF, auto-verify ON, package retention ON.");
          setMsgOk(true);
        }
      } catch {
        setMsg("Couldn't reset settings — cannot reach API (is backend on :3001?)");
        setMsgOk(false);
      }
      setResetBusy(false);
      setDangerModal(null);
      setTimeout(() => setMsg(""), 3000);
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
            setResetResult(j.code === "REAUTH_REQUIRED" ? `Session too old for fleet reset — please re-login and retry: ${err}` : r.status === 401 || r.status === 403 ? `Failed (${r.status}) — requires SuperAdmin: ${err}` : `Failed (${r.status}): ${err}`);
          } else {
            const d = j.deleted || {};
            // Close on success and hint at a refresh: the fleet lists are stale now.
            setDangerModal(null);
            setResetConfirm("");
            setResetResult("");
            setMsg(`All fleet data was deleted — devices: ${d.devices ?? "0"}, findings: ${d.findings ?? "0"}, tasks: ${d.tasks ?? "0"}, scans: ${d.scans ?? "0"}. Refresh the Devices and Findings pages to see the empty fleet.`);
            setMsgOk(true);
            setTimeout(() => setMsg(""), 6000);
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

  // Section registry: the page is organized into five anchored groups and
  // the nav below is rendered from this list (HeroUI-only controls), so
  // sections stay in sync with navigation by construction.
  const SECTIONS = [
    { id: "automation", label: "Automation" },
    { id: "scanning", label: "Scanning" },
    { id: "mirrors", label: "Mirrors" },
    { id: "platform", label: "Platform" },
    { id: "danger", label: "Danger zone" },
  ];

  function scrollToSection(id: string) {
    try { document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" }); } catch {}
  }

  return (
    <Shell active="/settings">
      <PageHeader title="Settings" subtitle="Platform configuration — global switches, scan behavior, integrations" />
      <PopupToast message={msg} ok={msgOk} onClose={() => setMsg("")} />
      <Content>
        {loading ? <div className="space-y-4"><Skeleton className="h-20" /><Skeleton className="h-20" /><Skeleton className="h-20" /></div> : (
          <div className="space-y-5 max-w-3xl">
            {/* Section nav — rendered from SECTIONS so it can't drift */}
            <div className="flex flex-wrap gap-2" role="navigation" aria-label="Settings sections">
              {SECTIONS.map((s) => (
                <HeroButton key={s.id} variant="outline" size="sm" onPress={() => scrollToSection(s.id)} aria-label={`Go to ${s.label}`}>
                  {s.label}
                </HeroButton>
              ))}
            </div>
            {/* Automation */}
            <div id="automation" className="scroll-mt-4 space-y-5">
            {/* Auto-remediation */}
            <Card title="Remediation" subtitle="Controls automatic patching behavior">
              <Toggle k="auto_remediation_enabled" label="Auto-remediation" desc="When ON: every open finding above the policy risk threshold (new discoveries AND the existing backlog) gets a pkg_update task, auto-dispatched through maintenance-window/mutex/precheck gates, re-scanned and auto-verified. Requires an auto_remediate policy (riskThreshold, allowActions, requireApproval)."
                on={autoRem} onToggle={() => toggleSetting("auto_remediation_enabled", autoRem, setAutoRem)}
                disabled={!canManageSettings || !!savingKey} reason={canManageSettings ? undefined : `Requires SuperAdmin — you are ${roleLabel}.`} />
              <Toggle k="auto_verify_remediation" label="Auto-verify after remediation" desc="When ON, a fresh scan is requested when a task succeeds, and the task is verified automatically once that inventory confirms the fix — no manual Verify click. OFF returns to the old flow: success waits for a manual Verify against whatever inventory exists."
                on={autoVerify} onToggle={() => toggleSetting("auto_verify_remediation", autoVerify, setAutoVerify)}
                disabled={!canManageSettings || !!savingKey} reason={canManageSettings ? undefined : `Requires SuperAdmin — you are ${roleLabel}.`} />
              {/* Dry-run preview: what would auto-remediation do right now? */}
              <div className="pt-2 flex items-center gap-2 flex-wrap">
                <Button variant="secondary" size="sm" loading={previewLoading} onClick={loadPreview}>Preview what would be created</Button>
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
                  on={settings.kev_two_approvals === "true"}
                  onToggle={() => update("kev_two_approvals", settings.kev_two_approvals === "true" ? "false" : "true")}
                  disabled={!canManageSettings} reason={canManageSettings ? undefined : `Requires SuperAdmin — you are ${roleLabel}.`} />
                <Toggle k="maintenance_windows" label="Maintenance windows"
                  desc="Tasks only run inside the scheduled window for each device group (with holiday blackouts), so patches never land mid-business-day. Scheduling with force:true remains the explicit break-glass override."
                  on={settings.maintenance_windows !== "false"}
                  onToggle={() => update("maintenance_windows", settings.maintenance_windows === "false" ? "true" : "false")} />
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
                  <div>
                    <div className="text-sm font-medium text-text-primary">Periodic scan interval</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Full filesystem trivy scan runs every 6 hours by default. Heartbeat every ~30 seconds.</div>
                  </div>
                  {/* color="accent": valid HeroUI v3 Chip color → brand --accent (globals.css). */}
                  <Chip color="accent" variant="soft" size="sm">6h (built-in)</Chip>
                </div>
                <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
                  <div>
                    <div className="text-sm font-medium text-text-primary">Server-side scan scheduler</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Additionally requests scans from the server (honored by every online agent) for devices no scan_freq policy covers. Policy crons (Policies page) always win.</div>
                    <div className="flex items-center gap-2 mt-2">
                      <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">group</span>
                      {/* `default_scan_group` is written by the same
                          PUT /settings route as the toggles, which is
                          requireRole('SuperAdmin') — it was the one control on
                          this card left ungated, so a TenantAdmin typed a
                          group and ate a 403. */}
                      <Input
                        defaultValue={settings.default_scan_group || "*"}
                        aria-label="Default scan scheduler group ('*' for all)"
                        className="max-w-40 mono text-xs"
                        placeholder="*"
                        disabled={!canManageSettings || !!savingKey}
                        title={canManageSettings ? undefined : `Requires SuperAdmin — you are ${roleLabel}.`}
                        onBlur={(e) => { if (!canManageSettings) return; const v = String((e.target as HTMLInputElement).value || "*").trim() || "*"; if (v !== (settings.default_scan_group || "")) update("default_scan_group", v); }}
                      />
                      {!canManageSettings && <span className="text-2xs text-text-muted">Requires SuperAdmin — you are {roleLabel}.</span>}
                    </div>
                  </div>
                  <div className="flex gap-1 shrink-0">
                    {[["Off", "0"], ["Daily", "24"], ["Weekly", "168"]].map(([label, v]) => (
                      <HeroButton key={v} size="sm" variant={(settings.scan_frequency_hours || "0") === v ? "primary" : "secondary"} onPress={() => update("scan_frequency_hours", v)}>{label}</HeroButton>
                    ))}
                  </div>
                </div>
                <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
                  <div>
                    <div className="text-sm font-medium text-text-primary">On-demand scan</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Trigger immediately via API or CLI. Agent picks up <span className="mono">run_scan</span> on next heartbeat.</div>
                  </div>
                  <Button variant="secondary" onClick={triggerAll}>{triggerArmed ? (<><Check size={14} className="shrink-0" />Confirm fleet scan</>) : (<><Radar size={14} className="shrink-0" />Trigger all</>)}</Button>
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

                {/* Unified check button */}
                <div className="flex items-center gap-3 flex-wrap">
                  <Button variant="secondary" onClick={checkTrivyUpdates} disabled={trivyChecking || !canManageSettings}>
                    <RefreshCw size={14} className={`shrink-0 ${trivyChecking ? "animate-spin" : ""}`} />
                    {trivyChecking ? "Checking…" : "Check for Updates"}
                  </Button>
                  {!canManageSettings && <span className="text-2xs text-text-muted">Requires SuperAdmin to check or change.</span>}
                  {trivyCheckResult && (
                    <span className={`text-xs ${/error|fail|Cannot|Network/i.test(trivyCheckResult) ? "text-vermilion" : "text-text-secondary"}`}>{trivyCheckResult}</span>
                  )}
                </div>

                {/* Granular auto-update toggles */}
                <Toggle k="trivy_auto_update_engine" label="Auto-update engine binary"
                  desc="When a new Trivy release is detected upstream, the server mirror fetches and stages the new build automatically. Agents provision the new engine at their next install/scan cycle."
                  on={trivy?.autoUpdateEngine ?? true}
                  onToggle={() => toggleSetting("trivy_auto_update_engine", trivy?.autoUpdateEngine ?? true, (v) => setTrivy((t: any) => ({ ...t, autoUpdateEngine: v })))}
                  disabled={!canManageSettings || !!savingKey} reason={canManageSettings ? undefined : `Requires SuperAdmin — you are ${roleLabel}`} />
                <Toggle k="trivy_auto_update_db" label="Auto-update database (trivy-db)"
                  desc="Keeps the mirrored vulnerability DB fresh — the seed re-syncs on a daily schedule (and whenever a check finds it older than 24h). Agents seed their local cache from this mirror."
                  on={trivy?.autoUpdateDb ?? true}
                  onToggle={() => toggleSetting("trivy_auto_update_db", trivy?.autoUpdateDb ?? true, (v) => setTrivy((t: any) => ({ ...t, autoUpdateDb: v })))}
                  disabled={!canManageSettings || !!savingKey} reason={canManageSettings ? undefined : `Requires SuperAdmin — you are ${roleLabel}`} />
              </div>
            </Card>

            {/* Trivy / osquery */}
            <Card title="Deep scanning tools" subtitle="Auto-installed by agents in background">
              <div className="space-y-3">
                {[
                  ["Trivy", "Full filesystem vulnerability scanner", "winget install aquasecurity.trivy / apt install trivy", "trivy"],
                  ["osquery", "SQL-based inventory (packages, ports, services, users)", "winget install osquery.osquery / apt install osquery", "osqueryi"],
                  ["Lynis", "Read-only Linux hardening audits (score + CIS-mapped findings), mirrored on this server", "agent/dist/posture/lynis-*.tar.gz", "lynis"],
                  ["Apotrope", "Read-only Windows hardening audits, 21H2+ only, mirrored on this server", "agent/dist/posture/apotrope.exe", "apotrope.exe"],
                  ["winget", "Windows package manager, auto-provisioned from this server on 21H2+", "agent/dist/managers/winget-*.msixbundle", "winget"],
                  ["Chocolatey", "Windows package manager fallback, auto-provisioned on all builds incl. 1507/Win7", "agent/dist/managers/chocolatey-*.nupkg", "choco"],
                ].map(([name, desc, install]) => (
                  <div key={name} className="flex items-start justify-between gap-4 py-2 border-b border-[var(--border-default)] last:border-0">
                    <div>
                      <div className="text-sm font-medium text-text-primary">{name}</div>
                      <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
                      <div className="text-xs font-mono text-text-muted mt-1">{install}</div>
                    </div>
                    {/* color="accent": valid HeroUI v3 Chip color → brand --accent (globals.css). */}
                    <Chip color="accent" variant="soft" size="sm">auto-install</Chip>
                  </div>
                ))}
              </div>
            </Card>
            </div>

            {/* Mirrors */}
            <div id="mirrors" className="scroll-mt-4 space-y-5">
            {/* Package mirror (v2: built-in managers + on-demand app MSIs) */}
            <Card title="Package mirror" subtitle="Built-in winget/choco/choco-legacy + staged app installers">
              <Toggle k="package_mirror_retain_server" label="Keep packages on server"
                desc="When ON, staged app installers stay on this server's disk after serving, so air-gapped hosts can always provision from the mirror. When OFF, the server is a pass-through cache: it fetches the installer upstream on demand, streams it to the agent, and deletes it right after serving (saves disk, needs internet)."
                on={retainPkgs} onToggle={() => toggleSetting("package_mirror_retain_server", retainPkgs, setRetainPkgs)}
                disabled={!canManageSettings || !!savingKey} reason={canManageSettings ? undefined : `Requires SuperAdmin — you are ${roleLabel}.`} />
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
                  <div>
                    <div className="text-sm font-medium text-text-primary">Reset settings to defaults</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Resets the keys this page manages (<span className="mono">auto_remediation_enabled=false</span>, <span className="mono">auto_verify_remediation=true</span>, <span className="mono">package_mirror_retain_server=true</span>) — other settings keys are untouched. Requires SuperAdmin.</div>
                    {!canManageSettings && <div className="text-xs text-amber-600 dark:text-amber-400 mt-1">Requires SuperAdmin — you are {roleLabel}.</div>}
                  </div>
                  <Tooltip>
                    <Tooltip.Trigger>
                      <span>
                        <Button variant="secondary" disabled={!canManageSettings} onPress={() => openDanger("settings")}><RotateCcw size={14} className="shrink-0" />Reset settings</Button>
                      </span>
                    </Tooltip.Trigger>
                    <Tooltip.Content>{canManageSettings ? "Reset auto_remediation_enabled to false" : `Requires SuperAdmin — you are ${roleLabel}`}</Tooltip.Content>
                  </Tooltip>
                </div>
                <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
                  <div>
                    <div className="text-sm font-semibold text-danger">Reset database (fleet data)</div>
                    <div className="text-xs text-text-secondary mt-1 leading-relaxed">Permanently deletes all devices, findings, tasks and scans. Cannot be undone.</div>
                    {!canManageSettings && <div className="text-xs text-amber-600 dark:text-amber-400 mt-1">Requires SuperAdmin — you are {roleLabel}.</div>}
                  </div>
                  <Tooltip>
                    <Tooltip.Trigger>
                      <span>
                        <Button variant="danger" disabled={!canManageSettings} onPress={() => openDanger("fleet")}><Trash2 size={14} className="shrink-0" />Reset fleet data</Button>
                      </span>
                    </Tooltip.Trigger>
                    <Tooltip.Content>{canManageSettings ? "Permanently delete all fleet data" : `Requires SuperAdmin — you are ${roleLabel}`}</Tooltip.Content>
                  </Tooltip>
                </div>
              </div>
            </Card>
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
