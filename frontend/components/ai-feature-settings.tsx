"use client";

import { useCallback, useEffect, useRef, useState, type ChangeEvent } from "react";
import { Alert, Chip, Input, ListBox, Select, Switch } from "@heroui/react";
import { describeApiFailure, fetchApi, API_CONTRACT_ERROR_CODE } from "./api";
import { Button, Card, Skeleton } from "./ui";
import { useCapability } from "./rbac";
import { unavailableReason } from "../lib/unavailable-action";
import { useLatestRequest } from "../lib/latest-request";
import {
  isAiConfig,
  isAiTenantConfig,
  isAiUsage,
  notifyAiConfigChanged,
  type AiConfig,
  type AiContextPolicy,
  type AiFeatureFlags,
  type AiTenantConfigInput,
  type AiUsageView,
} from "../lib/ai-types";
import { AiSettingsModal } from "./ai-settings-modal";
import { AiUsageDashboard } from "./ai-usage-dashboard";

const FEATURE_ROWS: ReadonlyArray<{
  key: keyof AiFeatureFlags;
  label: string;
  description: string;
}> = [
  { key: "assistantEnabled", label: "AI assistant", description: "Show the floating assistant and allow chat/provider-test requests. Credentials remain manageable here when this is off." },
  { key: "contextEnabled", label: "Page context", description: "Let the server resolve the selected finding or device under the caller's tenant and role. Off overrides the saved policy." },
  { key: "navigationHelpEnabled", label: "Navigation help", description: "Include the server-owned VMR navigation reference in answers." },
  { key: "remediationGuidanceEnabled", label: "Remediation guidance", description: "Include the server-owned remediation workflow, approval, maintenance-window, and verification guidance." },
  { key: "actionChipsEnabled", label: "Action chips", description: "Allow pages to publish deterministic, separately permission-gated actions to the assistant. Model text can never create an action." },
  { key: "historyEnabled", label: "Conversation history", description: "Allow users to opt in per conversation. Only you can open your threads; tenant admins cannot browse them. Thread text is encrypted and deleted after 30 days of inactivity." },
];

const POLICY_OPTIONS = [
  { id: "off", label: "Off — no record context" },
  { id: "metadata_only", label: "Metadata only — CVE/package/risk" },
  { id: "full", label: "Full — curated finding/device context" },
] as const;

function contractError(message: string): Error {
  return Object.assign(new Error(message), { code: API_CONTRACT_ERROR_CODE });
}

function formatCount(value: number): string {
  return value.toLocaleString("en-US");
}

/** Tenant-scoped AI controls. This component never derives permission from a role literal. */
export function AiFeatureSettings() {
  const capability = useCapability("manage_ai_settings");
  const canUseAi = useCapability("use_ai_assistant");
  const latest = useLatestRequest();
  const usageLatest = useLatestRequest();
  const [config, setConfig] = useState<AiConfig | null>(null);
  const [readState, setReadState] = useState<"loading" | "ok" | "failed">("loading");
  const [usage, setUsage] = useState<AiUsageView | null>(null);
  const [usageState, setUsageState] = useState<"idle" | "loading" | "ok" | "failed">("loading");
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [capDraft, setCapDraft] = useState("");
  const [credentialsOpen, setCredentialsOpen] = useState(false);
  const [usageOpen, setUsageOpen] = useState(false);
  const busyRef = useRef(false);

  const load = useCallback(async (): Promise<void> => {
    const request = latest.begin();
    setReadState("loading");
    setError("");
    try {
      const body: unknown = await fetchApi("/ai/config");
      if (!latest.isCurrent(request.ticket)) return;
      if (!isAiConfig(body)) throw contractError("The AI configuration response did not match the server contract.");
      setConfig(body);
      setReadState("ok");
    } catch (failure) {
      if (!latest.isCurrent(request.ticket)) return;
      setConfig(null);
      setReadState("failed");
      setError(describeApiFailure(failure, "AI settings could not be read."));
    } finally {
      latest.settle(request.ticket);
    }
  }, [latest]);

  const loadUsage = useCallback(async (): Promise<void> => {
    if (!canUseAi.allowed) {
      setUsage(null);
      setUsageState("idle");
      return;
    }
    const request = usageLatest.begin();
    setUsageState("loading");
    try {
      const body: unknown = await fetchApi("/ai/usage");
      if (!usageLatest.isCurrent(request.ticket)) return;
      if (!isAiUsage(body)) throw contractError("The AI usage response did not match the server contract.");
      setUsage(body);
      setUsageState("ok");
    } catch {
      if (!usageLatest.isCurrent(request.ticket)) return;
      setUsage(null);
      setUsageState("failed");
    } finally {
      usageLatest.settle(request.ticket);
    }
  }, [usageLatest, canUseAi.allowed]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => { void loadUsage(); }, [loadUsage]);
  useEffect(() => {
    setCapDraft(config?.monthlyTokenCap === null || config?.monthlyTokenCap === undefined ? "" : String(config.monthlyTokenCap));
  }, [config?.monthlyTokenCap]);

  async function persist(patch: AiTenantConfigInput, key: string): Promise<void> {
    if (!capability.allowed || !config || readState !== "ok" || busyRef.current) return;
    const before = config;
    busyRef.current = true;
    setSavingKey(key);
    setError("");
    setConfig((current) => current ? {
      ...current,
      ...patch,
      features: { ...current.features, ...patch },
      enabled: !current.operatorDisabled && (patch.assistantEnabled ?? current.features.assistantEnabled),
    } : current);

    try {
      const stored: unknown = await fetchApi("/ai/config", { method: "PUT", json: patch });
      if (!isAiTenantConfig(stored)) throw contractError("The server accepted the AI change but did not return a valid stored configuration.");
      setConfig((current) => current ? {
        ...current,
        ...stored,
        features: stored,
        enabled: !current.operatorDisabled && stored.assistantEnabled,
      } : current);
      notifyAiConfigChanged();
    } catch (failure) {
      setConfig(before);
      setError(`AI settings were not saved: ${describeApiFailure(failure, "the request failed")}`);
    } finally {
      busyRef.current = false;
      setSavingKey(null);
    }
  }

  function toggle(key: keyof AiFeatureFlags, current: boolean): void {
    void persist({ [key]: !current }, key);
  }

  function savePolicy(value: unknown): void {
    if (value !== "off" && value !== "metadata_only" && value !== "full") return;
    void persist({ contextPolicy: value as AiContextPolicy }, "contextPolicy");
  }

  function saveCap(): void {
    const raw = capDraft.trim();
    if (!raw) { void persist({ monthlyTokenCap: null }, "monthlyTokenCap"); return; }
    if (!/^\d+$/.test(raw)) { setError("Monthly token cap must be a whole number, or blank for no cap."); return; }
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value < 0 || value > 2_147_483_647) {
      setError("Monthly token cap must be between 0 and 2,147,483,647, or blank for no cap.");
      return;
    }
    void persist({ monthlyTokenCap: value }, "monthlyTokenCap");
  }

  const unknownReason = readState === "failed"
    ? "Unknown — the server did not answer the AI configuration read. Retry before changing this setting."
    : readState === "loading"
      ? "Loading the current AI settings from the server."
      : savingKey !== null
        ? "Another AI settings change is still saving."
        : undefined;
  const disabledReason = !capability.allowed ? capability.reason : unknownReason;
  const usageSummary = (
    <div className="border-t border-[var(--border-default)] pt-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="text-sm font-medium text-text-primary">Current month usage</div>
          <div className="mt-1 text-xs leading-relaxed text-text-secondary">
            API-reported token totals for this month. The monthly cap is a soft tenant-wide limit.
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {usage ? <Chip color="default" variant="soft" size="sm">{usage.scope === "tenant" ? "Tenant aggregate" : "Your usage"}</Chip> : null}
          <Button variant="secondary" size="sm" onPress={() => setUsageOpen(true)}>View usage</Button>
        </div>
      </div>

      {usageState === "loading" ? (
        <div role="status" className="mt-3 space-y-2">
          <span className="sr-only">Loading current-month usage</span>
          <Skeleton className="h-4 w-48" />
          <Skeleton className="h-12 w-full" />
        </div>
      ) : usageState === "failed" ? (
        <div role="alert" className="mt-3 flex flex-wrap items-center gap-2 text-xs text-danger">
          <span>Current-month usage could not be read.</span>
          <Button variant="secondary" size="sm" onPress={() => void loadUsage()}>Retry usage</Button>
        </div>
      ) : usage ? (
        <>
          <div className="mt-3 grid gap-2 sm:grid-cols-3">
            <div className="rounded border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-2">
              <div className="text-2xs uppercase tracking-wide text-text-muted">Prompt tokens</div>
              <div className="mono mt-1 text-sm text-text-primary">{formatCount(usage.totals.promptTokens)}</div>
            </div>
            <div className="rounded border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-2">
              <div className="text-2xs uppercase tracking-wide text-text-muted">Completion tokens</div>
              <div className="mono mt-1 text-sm text-text-primary">{formatCount(usage.totals.completionTokens)}</div>
            </div>
            <div className="rounded border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-2">
              <div className="text-2xs uppercase tracking-wide text-text-muted">Monthly cap</div>
              <div className="mono mt-1 text-sm text-text-primary">
                {readState === "loading" ? "Loading" : readState !== "ok" || !config ? "Unknown" : config.monthlyTokenCap === null ? "No cap" : formatCount(config.monthlyTokenCap)}
              </div>
            </div>
          </div>
          <div className="mt-1 text-2xs text-text-muted">
            {usage.scope === "tenant"
              ? "Totals include every user in this tenant."
              : "Totals include only your requests; the cap applies to the whole tenant."}
          </div>
        </>
      ) : null}
    </div>
  );

  return (
    <>
      <Card
        title="AI Assistant"
        subtitle="BYOK provider access, server-resolved context, and advisory-only assistance"
        actions={<Chip color={config?.enabled ? "success" : "default"} variant="soft" size="sm">{readState === "loading" ? "loading" : config?.enabled ? "enabled" : "disabled"}</Chip>}
      >
        <div className="space-y-4">
          {config?.operatorDisabled ? (
            <Alert status="warning">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description className="text-xs">
                  <strong>Disabled by operator.</strong> VMR_AI_DISABLED=1 overrides every tenant setting. This banner is read-only; an operator must change the server environment.
                </Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}
          {config?.keySource === "lab" ? (
            <Alert status="warning">
              <Alert.Indicator />
              <Alert.Content><Alert.Description className="text-xs">Lab key material is in use. Configure the production vault before storing team credentials on a production server.</Alert.Description></Alert.Content>
            </Alert>
          ) : null}
          {error ? (
            <Alert status="danger">
              <Alert.Indicator />
              <Alert.Content><Alert.Description className="text-xs">{error}</Alert.Description></Alert.Content>
            </Alert>
          ) : null}
          {readState === "failed" ? <Button variant="secondary" size="sm" onPress={() => void load()}>Retry AI settings</Button> : null}

          {canUseAi.allowed ? usageSummary : (
            <div className="border-t border-[var(--border-default)] pt-4 text-xs leading-relaxed text-text-secondary">
              AI usage is unavailable for your role. {canUseAi.reason}
            </div>
          )}

          <div>
            {FEATURE_ROWS.map((row) => {
              const value = config ? config.features[row.key] : null;
              // Everything except the master switch depends on the assistant
              // being on. A master that is off must visibly hold the dependent
              // switches disabled, even though their saved values stay intact
              // for when it is turned back on.
              const dependent = row.key !== "assistantEnabled";
              const masterOff = dependent && config?.features.assistantEnabled === false;
              const disabled = !capability.allowed || readState !== "ok" || savingKey !== null || masterOff;
              const rowReason = masterOff && capability.allowed && readState === "ok" && savingKey === null
                ? "Turn on the AI assistant to change this setting."
                : disabledReason;
              return (
                <div key={row.key} className={`flex items-start justify-between gap-4 border-b border-[var(--border-default)] py-3 last:border-0 ${masterOff ? "opacity-60" : ""}`}>
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-text-primary">{row.label}</div>
                    <div className="mt-1 text-xs leading-relaxed text-text-secondary">{row.description}</div>
                    {disabled && rowReason ? <div className="mt-1 text-xs text-text-muted">{rowReason}</div> : null}
                  </div>
                  <div className="flex shrink-0 items-center gap-2 pt-0.5">
                    <Chip color={value === null ? "warning" : value ? "success" : "default"} variant="soft" size="sm">
                      {value === null ? "unknown" : value ? "ON" : "OFF"}
                    </Chip>
                    <Switch
                      aria-label={row.label}
                      size="sm"
                      isSelected={value === true}
                      isDisabled={disabled}
                      onChange={() => { if (config) toggle(row.key, config.features[row.key]); }}
                    >
                      <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
                    </Switch>
                    {disabled && rowReason ? unavailableReason(row.label, rowReason) : null}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="grid gap-4 border-t border-[var(--border-default)] pt-4 md:grid-cols-2">
            <div className="flex h-full flex-col">
              <div className="mb-1 text-sm font-medium text-text-primary">Context policy</div>
              <div className="mb-2 text-xs leading-relaxed text-text-secondary">The server re-resolves the pointer. Full context still excludes raw command output, credentials, enrollment material, and host IP.</div>
              <Select
                aria-label="AI context policy"
                value={config?.contextPolicy ?? null}
                onChange={savePolicy}
                isDisabled={!capability.allowed || readState !== "ok" || savingKey !== null}
                className="mt-auto w-full"
              >
                <Select.Trigger className="h-10 w-full rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-3 py-2 text-sm text-text-primary">
                  <Select.Value /><Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    {POLICY_OPTIONS.map((option) => <ListBox.Item key={option.id} id={option.id}>{option.label}</ListBox.Item>)}
                  </ListBox>
                </Select.Popover>
              </Select>
              {disabledReason ? unavailableReason("AI context policy", disabledReason) : null}
              {!capability.allowed ? <div className="mt-1 text-xs text-text-muted">{capability.reason}</div> : null}
            </div>
            <div className="flex h-full flex-col">
              <label htmlFor="ai-monthly-token-cap" className="mb-1 block text-sm font-medium text-text-primary">Monthly AI token cap</label>
              <div className="mb-2 text-xs leading-relaxed text-text-secondary">Soft tenant-wide cap including a bounded output reservation. Blank means no cap.</div>
              <div className="mt-auto flex items-center gap-2">
                <Input
                  id="ai-monthly-token-cap"
                  aria-label="Monthly AI token cap"
                  type="number"
                  min={0}
                  max={2_147_483_647}
                  value={capDraft}
                  onChange={(event: string | ChangeEvent<HTMLInputElement>) => setCapDraft(typeof event === "string" ? event : event.target.value)}
                  disabled={!capability.allowed || readState !== "ok" || savingKey !== null}
                  className="h-10 w-40 mono"
                  placeholder="No cap"
                />
                <Button variant="secondary" size="sm" onPress={saveCap} disabled={!capability.allowed || readState !== "ok" || savingKey !== null}>Save token cap</Button>
                {disabledReason ? unavailableReason("Monthly AI token cap", disabledReason) : null}
              </div>
              {!capability.allowed ? <div className="mt-1 text-xs text-text-muted">{capability.reason}</div> : null}
            </div>
          </div>

          {canUseAi.allowed ? (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-default)] pt-4">
              <div className="text-xs text-text-secondary">Personal keys stay write-only. Team endpoints and defaults are limited to tenant administrators.</div>
              <Button variant="secondary" size="sm" onPress={() => setCredentialsOpen(true)}>Configure AI credential</Button>
            </div>
          ) : null}
        </div>
      </Card>
      {canUseAi.allowed ? (
        <AiSettingsModal open={credentialsOpen} onClose={() => setCredentialsOpen(false)} onSaved={() => void load()} />
      ) : null}
      <AiUsageDashboard open={canUseAi.allowed && usageOpen} onClose={() => setUsageOpen(false)} />
    </>
  );
}
