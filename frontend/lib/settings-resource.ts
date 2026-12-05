import { useEffect, useRef, useState } from "react";
import { fetchApi } from "../components/api";
import { API_CONTRACT_ERROR_CODE } from "../components/api";
import { actionResultFromResponse, type ActionResult } from "./action-result";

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

export function labelFor(key: string): string {
  return SETTING_LABELS[key] || key.replace(/_/g, " ");
}

export function readSettingsMap(body: unknown): Record<string, string> | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const raw = (body as Record<string, unknown>).settings;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof value !== "string") return null;
    out[key] = value;
  }
  return out;
}

function settingFailure(error: unknown, key: string, roleLabel: string, needsRole: string): ActionResult {
  const label = labelFor(key);
  const err = (error ?? {}) as { status?: unknown; code?: unknown; message?: unknown };
  const body: Record<string, unknown> = {};
  if (typeof err.code === "string" && err.code.trim()) body.code = err.code.trim();
  if (typeof err.message === "string" && err.message.trim()) body.error = err.message;
  const httpStatus = typeof err.status === "number" ? err.status : null;

  if (httpStatus === null) {
    if (typeof body.code === "string" && body.code === API_CONTRACT_ERROR_CODE) {
      return { ok: false, status: "danger", code: body.code, message: `${label}: ${String(body.error ?? "")}` };
    }
    return { ok: false, status: "danger", code: "NETWORK", message: `${label}: Network error — cannot reach API (is backend on :3001?)` };
  }
  const result = actionResultFromResponse({ ok: false, status: httpStatus, body });
  if (result.code === "FORBIDDEN" || result.code === "AUTH_REQUIRED") {
    return { ...result, message: `${label} needs ${needsRole} permissions — you are signed in as ${roleLabel}.` };
  }
  const code = result.code ? ` ${result.code}` : "";
  return { ...result, message: `${label} was NOT saved (${httpStatus}${code}): ${result.message}` };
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
  if (serverValue === "true" || serverValue === "false") return `${label} is now ${serverValue === "true" ? "ON" : "OFF"}.`;
  return `${label} is now ${serverValue}.`;
}

export type SettingWriter = { apply: (value: string) => void; snapshot: () => string };
export type MutationOutcome = { applied: boolean; serverValue: string | null; result: ActionResult };

type ResourceInput = {
  allowed: boolean;
  roleLabel: string;
  needs: string;
};

export function useSettingsResource(input: ResourceInput) {
  const { allowed, roleLabel, needs } = input;
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [readState, setReadState] = useState<"loading" | "ok" | "failed">("loading");
  const [notice, setNotice] = useState<ActionResult | null>(null);
  const [autoRem, setAutoRem] = useState(false);
  const [autoVerify, setAutoVerify] = useState(true);
  const [retainPkgs, setRetainPkgs] = useState(true);
  const [groupDraft, setGroupDraft] = useState<string | null>(null);
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const noticeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const readSeq = useRef(0);
  const busyRef = useRef(false);

  useEffect(() => () => { if (noticeTimer.current) clearTimeout(noticeTimer.current); }, []);

  function report(result: ActionResult) {
    if (noticeTimer.current) clearTimeout(noticeTimer.current);
    setNotice(result);
    noticeTimer.current = setTimeout(() => setNotice(null), result.status === "danger" ? 10000 : 5000);
  }

  async function load(): Promise<void> {
    const seq = ++readSeq.current;
    try {
      const body = await fetchApi("/settings");
      const map = readSettingsMap(body);
      if (map === null) {
        const error: any = new Error("The response did not carry a settings map of string values.");
        error.code = API_CONTRACT_ERROR_CODE;
        throw error;
      }
      if (seq !== readSeq.current) return;
      setSettings(map);
      setAutoRem(map.auto_remediation_enabled === "true");
      setAutoVerify(map.auto_verify_remediation !== "false");
      setRetainPkgs(map.package_mirror_retain_server !== "false");
      setReadState("ok");
      setLoading(false);
    } catch (error: any) {
      if (seq !== readSeq.current) return;
      setReadState("failed");
      setLoading(false);
      const status = typeof error?.status === "number" ? error.status : null;
      report({
        ok: false,
        status: "danger",
        code: error?.code || (status && status >= 500 ? "DB_UNAVAILABLE" : "INTERNAL"),
        message: status
          ? `Settings could not be read (${status}${error?.code ? ` ${error.code}` : ""}): ${String(error?.message || "").slice(0, 120)} — the switches below are UNKNOWN, not set.`
          : `Settings could not be read: ${String(error?.message || "network error").slice(0, 120)} — the switches below are UNKNOWN, not set.`,
      });
    }
  }

  useEffect(() => { void load(); }, []);

  async function mutateSetting(
    key: string,
    value: string,
    writer: SettingWriter,
    opts: { announce?: boolean; holdLock?: boolean } = {},
  ): Promise<MutationOutcome> {
    const announce = opts.announce !== false;
    if (!allowed) {
      const result: ActionResult = { ok: false, status: "danger", code: "FORBIDDEN", message: `${labelFor(key)} needs ${needs} permissions — you are signed in as ${roleLabel}.` };
      if (announce) report(result);
      return { applied: false, serverValue: null, result };
    }
    if (busyRef.current && !opts.holdLock) {
      const result: ActionResult = { ok: false, status: "warning", code: "CONFLICT", message: "Another settings change is still saving — wait for it to finish." };
      if (announce) report(result);
      return { applied: false, serverValue: null, result };
    }

    const snapshot = writer.snapshot();
    if (!opts.holdLock) {
      busyRef.current = true;
      setSavingKey(key);
    }
    let result: ActionResult;
    let serverValue: string | null = null;
    try {
      const body: any = await fetchApi("/settings", { method: "PUT", json: { key, value } });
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
    } catch (error) {
      result = settingFailure(error, key, roleLabel, needs);
      serverValue = null;
    } finally {
      if (!opts.holdLock) {
        busyRef.current = false;
        setSavingKey(null);
      }
    }

    writer.apply(result.ok && serverValue !== null ? serverValue : snapshot);
    if (announce) report(result);
    await load();
    return { applied: result.ok, serverValue, result };
  }

  async function toggleSetting(key: string, current: boolean | null, apply: (value: string) => void) {
    if (current === null) return;
    const next = !current;
    apply(next ? "true" : "false");
    await mutateSetting(key, next ? "true" : "false", {
      apply,
      snapshot: () => current ? "true" : "false",
    });
  }

  async function resetSettings() {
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
      for (const [key, value] of defaults) {
        const outcome = await mutateSetting(key, value, writerFor(key), { announce: false, holdLock: true });
        if (outcome.applied) applied.push(key);
        else {
          failure = outcome.result;
          break;
        }
      }
    } finally {
      busyRef.current = false;
      setSavingKey(null);
    }
    return { applied, failure, total: defaults.length };
  }

  function writerFor(key: string): SettingWriter {
    const patch = (value: string) => setSettings((prev) => ({ ...prev, [key]: value }));
    switch (key) {
      case "auto_remediation_enabled":
        return { apply: (value) => setAutoRem(value === "true"), snapshot: () => autoRem ? "true" : "false" };
      case "auto_verify_remediation":
        return { apply: (value) => setAutoVerify(value === "true"), snapshot: () => autoVerify ? "true" : "false" };
      case "package_mirror_retain_server":
        return { apply: (value) => setRetainPkgs(value === "true"), snapshot: () => retainPkgs ? "true" : "false" };
      case "default_scan_group":
        return { apply: (value) => { patch(value); setGroupDraft(value); }, snapshot: () => settings.default_scan_group ?? "*" };
      default:
        return { apply: patch, snapshot: () => settings[key] ?? "" };
    }
  }

  const known = readState === "ok";
  const readOnlyReason = known ? undefined : "Unknown — the server did not answer. Reload to read the current values.";
  return {
    settings, setSettings, loading, readState, notice, setNotice, report, autoRem, setAutoRem,
    autoVerify, setAutoVerify, retainPkgs, setRetainPkgs, groupDraft, setGroupDraft, savingKey,
    known, readOnlyReason, load, mutateSetting, toggleSetting, writerFor, resetSettings,
  };
}

export type SettingsResource = ReturnType<typeof useSettingsResource>;
