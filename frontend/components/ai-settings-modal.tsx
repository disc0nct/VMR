"use client";

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Accordion, Alert, Chip, Input, Label, ListBox, Modal, Select, Switch, TextField, ToggleButton, ToggleButtonGroup } from "@heroui/react";
import { describeApiFailure, fetchApi, fetchNoContent, API_CONTRACT_ERROR_CODE } from "./api";
import { Button, ErrorState, Skeleton } from "./ui";
import { useCapability } from "./rbac";
import { unavailableReason } from "../lib/unavailable-action";
import { streamAiTest } from "../lib/ai-stream";
import {
  AI_PROVIDER_IDS,
  isAiConfig,
  isAiCredentialMetadata,
  isAiCredentials,
  isAiModelsResponse,
  notifyAiConfigChanged,
  type AiConfig,
  type AiCredentialInput,
  type AiCredentialMetadata,
  type AiCredentialScope,
  type AiCredentials,
  type AiModelInfo,
  type AiNetworkMode,
  type AiProviderId,
} from "../lib/ai-types";

const PROVIDER_OPTIONS: ReadonlyArray<{ id: AiProviderId; label: string }> = [
  { id: "openai", label: "OpenAI" },
  { id: "anthropic", label: "Anthropic" },
  { id: "gemini", label: "Gemini (OpenAI-compatible)" },
  { id: "ollama", label: "Ollama (local)" },
  { id: "vllm", label: "vLLM (local)" },
  { id: "lmstudio", label: "LM Studio (local)" },
  { id: "openrouter", label: "OpenRouter" },
  { id: "nvidia", label: "NVIDIA NIM" },
  { id: "opencode-go", label: "OpenCode Go" },
  { id: "opencode-console", label: "OpenCode Console" },
  { id: "custom", label: "Custom OpenAI-compatible" },
];
const LOCAL_PROVIDERS = new Set<AiProviderId>(["ollama", "vllm", "lmstudio"]);
const CUSTOM_MODEL_VALUE = "__custom_model__";
type Scope = AiCredentialScope;
type ModelReadState = "idle" | "loading" | "ok" | "failed";

type CredentialForm = {
  provider: AiProviderId;
  model: string;
  baseUrl: string;
  clearBaseUrl: boolean;
  networkMode: AiNetworkMode;
  apiKey: string;
  enabled: boolean;
};

function emptyForm(): CredentialForm {
  return { provider: "openai", model: "", baseUrl: "", clearBaseUrl: false, networkMode: "cloud", apiKey: "", enabled: true };
}

function formFor(credential: AiCredentialMetadata | null): CredentialForm {
  if (!credential) return emptyForm();
  return {
    provider: credential.provider,
    model: credential.model,
    // Only tenant admins receive the full stored team endpoint; other roles get no URL.
    baseUrl: credential.baseUrl ?? "",
    clearBaseUrl: false,
    networkMode: credential.networkMode,
    apiKey: "",
    enabled: credential.enabled,
  };
}

function contractError(message: string): Error {
  return Object.assign(new Error(message), { code: API_CONTRACT_ERROR_CODE });
}

function safeBaseUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || url.protocol === "http:") &&
      !url.username && !url.password && !url.search && !url.hash;
  } catch {
    return false;
  }
}

function sourceLabel(source: "user" | "tenant" | "env"): string {
  return source === "user" ? "Personal credential" : source === "tenant" ? "Team default" : "Deployment environment";
}

function compactTokens(value: number): string {
  if (value >= 1_000_000) return `${Math.round(value / 1_000_000)}M`;
  if (value >= 1000) return `${Math.round(value / 1000)}K`;
  return String(value);
}

function endpointHost(value: string): string {
  try {
    return new URL(value).host;
  } catch {
    return "";
  }
}

function isCustomEndpoint(credential: AiCredentialMetadata | null): boolean {
  return !!credential && (credential.provider === "custom" || !!credential.baseUrl);
}

/** BYOK credential settings. Existing secrets are never returned to or rendered by this form. */
export function AiSettingsModal({
  open,
  onClose,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  onSaved?: () => void;
}) {
  const useAi = useCapability("use_ai_assistant");
  const manageTeam = useCapability("manage_ai_settings");
  const [credentials, setCredentials] = useState<AiCredentials | null>(null);
  const [config, setConfig] = useState<AiConfig | null>(null);
  const [readState, setReadState] = useState<"loading" | "ok" | "failed">("loading");
  const [scope, setScope] = useState<Scope>("me");
  const scopeRef = useRef<Scope>("me");
  const [form, setForm] = useState<CredentialForm>(emptyForm);
  const [reveal, setReveal] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [busy, setBusy] = useState<"save" | "test" | "delete" | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [refreshWarning, setRefreshWarning] = useState("");
  const [testText, setTestText] = useState("");
  const [restoreDeleteFocus, setRestoreDeleteFocus] = useState(false);
  const [models, setModels] = useState<AiModelInfo[]>([]);
  const [modelReadState, setModelReadState] = useState<ModelReadState>("idle");
  const [manualModel, setManualModel] = useState(true);
  const [modelRefreshNonce, setModelRefreshNonce] = useState(0);
  const [endpointOpen, setEndpointOpen] = useState(false);
  const generation = useRef(0);
  const modelGeneration = useRef(0);
  const manualIntentRef = useRef(false);
  const loadedModelRequest = useRef("");
  const busyRef = useRef(false);
  const openRef = useRef(open);
  const testAbort = useRef<AbortController | null>(null);
  const modelAbort = useRef<AbortController | null>(null);
  const errorRef = useRef<HTMLDivElement | null>(null);
  const readErrorRef = useRef<HTMLDivElement | null>(null);

  useLayoutEffect(() => { openRef.current = open; }, [open]);
  useLayoutEffect(() => { scopeRef.current = scope; }, [scope]);

  useEffect(() => {
    if (!open || !error || readState !== "ok") return;
    errorRef.current?.focus();
  }, [error, open, readState]);

  useEffect(() => {
    if (!open || readState !== "failed") return;
    readErrorRef.current?.focus();
  }, [open, readState]);

  const selectedCredential = credentials
    ? scope === "me" ? credentials.mine : credentials.tenantDefault
    : null;
  // Discovery is strictly scope-local: the Personal tab uses the personal row
  // and the Team tab uses the team row. Falling back to `auto` let the Team
  // tab refresh models with a personal key (and vice versa), so a scope with
  // no saved key looked configured when it was not.
  const discoveryScope: Scope = scope;
  const scopeHasStoredKey = !!selectedCredential &&
    (!!selectedCredential.last4 || LOCAL_PROVIDERS.has(selectedCredential.provider));
  const canDiscoverModels = !!selectedCredential &&
    scopeHasStoredKey &&
    form.provider === selectedCredential.provider;
  const modelRequestKey = canDiscoverModels
    ? `${scope}:${selectedCredential.keyRef}:${selectedCredential.provider}:${selectedCredential.baseUrl ?? ""}`
    : null;

  useEffect(() => {
    if (!open || readState !== "ok" || busy !== null || !modelRequestKey) {
      modelAbort.current?.abort();
      return;
    }
    const requestToken = `${modelRequestKey}:${modelRefreshNonce}`;
    if (loadedModelRequest.current === requestToken) return;
    const controller = new AbortController();
    const current = ++modelGeneration.current;
    modelAbort.current?.abort();
    modelAbort.current = controller;
    setModels([]);
    setModelReadState("loading");
    const refreshQuery = modelRefreshNonce > 0 ? "&refresh=1" : "";
    // Bound the wait: the egress timeout (120s) only covers the provider call,
    // not a wedged backend/DB read in front of it. A hung discovery must
    // surface as failed+retryable, never as perpetual loading.
    const timeoutSignal = AbortSignal.timeout(30_000);
    const requestSignal = typeof AbortSignal.any === 'function'
      ? AbortSignal.any([controller.signal, timeoutSignal])
      : controller.signal;
    void fetchApi(`/ai/models?scope=${discoveryScope}${refreshQuery}`, { signal: requestSignal }).then((body: unknown) => {
      if (!openRef.current || modelGeneration.current !== current) return;
      // Aborted by the busy/scope early-return branch below (which does not
      // bump the generation): no successor run owns the state, so falling
      // silent would leave "loading" - and a disabled Refresh - forever.
      if (controller.signal.aborted) { setModelReadState("idle"); return; }
      if (!isAiModelsResponse(body)) throw contractError("The model-list response did not match the server contract.");
      loadedModelRequest.current = requestToken;
      setModels(body.models);
      setModelReadState("ok");
      if (!manualIntentRef.current) setManualModel(body.models.length === 0);
    }).catch(() => {
      if (!openRef.current || modelGeneration.current !== current) return;
      if (controller.signal.aborted) { setModelReadState("idle"); return; }
      loadedModelRequest.current = requestToken;
      setModels([]);
      setModelReadState("failed");
      setManualModel(true);
    });
    return () => controller.abort();
  }, [open, readState, busy, modelRequestKey, modelRefreshNonce, discoveryScope]);

  const load = useCallback(async (): Promise<void> => {
    const current = ++generation.current;
    setReadState("loading");
    clearFeedback();
    setApiKey("");
    setReveal(false);
    setConfirmDelete(false);
    setRestoreDeleteFocus(false);
    scopeRef.current = "me";
    setScope("me");
    try {
      const [credentialBody, configBody]: unknown[] = await Promise.all([
        fetchApi("/ai/credentials"),
        fetchApi("/ai/config"),
      ]);
      if (!openRef.current || generation.current !== current) return;
      if (!isAiCredentials(credentialBody)) throw contractError("The credential metadata response did not match the server contract.");
      if (!isAiConfig(configBody)) throw contractError("The AI configuration response did not match the server contract.");
      setCredentials(credentialBody);
      setConfig(configBody);
      setForm(formFor(credentialBody.mine));
      setEndpointOpen(isCustomEndpoint(credentialBody.mine));
      setModels([]);
      setModelReadState("idle");
      setManualModel(!credentialBody.mine);
      manualIntentRef.current = false;
      setModelRefreshNonce(0);
      loadedModelRequest.current = "";
      setReadState("ok");
    } catch (failure) {
      if (!openRef.current || generation.current !== current) return;
      setCredentials(null);
      setConfig(null);
      setReadState("failed");
      showError(describeApiFailure(failure, "AI credentials could not be read."));
    }
  }, []);

  useEffect(() => {
    if (open) void load();
    else {
      generation.current += 1;
      modelGeneration.current += 1;
      modelAbort.current?.abort();
      testAbort.current?.abort();
      setApiKey("");
      setReveal(false);
      setConfirmDelete(false);
    }
  }, [open, load]);

  useEffect(() => () => {
    generation.current += 1;
    modelGeneration.current += 1;
    modelAbort.current?.abort();
    testAbort.current?.abort();
  }, []);

  function setApiKey(apiKey: string): void {
    setForm((current) => ({ ...current, apiKey }));
  }

  function clearFeedback(): void {
    setError("");
    setNotice("");
    setRefreshWarning("");
    setTestText("");
  }

  function showError(message: string): void {
    setError(message);
    setNotice("");
    setRefreshWarning("");
    setTestText("");
  }

  function changeApiKey(apiKey: string): void {
    clearFeedback();
    setApiKey(apiKey);
  }

  function changeEnabled(enabled: boolean): void {
    clearFeedback();
    setForm((current) => ({ ...current, enabled }));
  }

  function changeBaseUrl(baseUrl: string): void {
    clearFeedback();
    setForm((current) => ({ ...current, baseUrl, clearBaseUrl: false }));
  }

  function changeNetworkMode(networkMode: AiNetworkMode): void {
    clearFeedback();
    setForm((current) => ({ ...current, networkMode }));
  }

  function openDeleteConfirm(): void {
    setRestoreDeleteFocus(false);
    setConfirmDelete(true);
  }

  function cancelDelete(): void {
    setConfirmDelete(false);
    setRestoreDeleteFocus(true);
  }

  function closeModal(): void {
    generation.current += 1;
    modelGeneration.current += 1;
    openRef.current = false;
    modelAbort.current?.abort();
    testAbort.current?.abort();
    setApiKey("");
    setReveal(false);
    setConfirmDelete(false);
    setRestoreDeleteFocus(false);
    setEndpointOpen(false);
    setBusy(null);
    onClose();
  }

  function resetModelDiscovery(manual: boolean): void {
    modelGeneration.current += 1;
    modelAbort.current?.abort();
    loadedModelRequest.current = "";
    manualIntentRef.current = false;
    setModelRefreshNonce(0);
    setModels([]);
    setModelReadState("idle");
    setManualModel(manual);
  }

  function changeScope(next: unknown): void {
    if (!manageTeam.allowed || (next !== "me" && next !== "tenant-default")) return;
    scopeRef.current = next;
    setScope(next);
    const nextCredential = next === "me" ? credentials?.mine ?? null : credentials?.tenantDefault ?? null;
    setForm(formFor(nextCredential));
    setEndpointOpen(isCustomEndpoint(nextCredential));
    resetModelDiscovery(!nextCredential);
    setApiKey("");
    setReveal(false);
    setConfirmDelete(false);
    setRestoreDeleteFocus(false);
    clearFeedback();
  }

  function changeProvider(next: unknown): void {
    if (typeof next !== "string" || !(AI_PROVIDER_IDS as readonly string[]).includes(next)) return;
    const provider = next as AiProviderId;
    const providerChanged = provider !== selectedCredential?.provider;
    const clearStoredEndpoint = scope === "tenant-default" && providerChanged && provider !== "custom" &&
      !!(selectedCredential?.baseUrl || selectedCredential?.baseUrlHost);
    setForm((current) => ({
      ...current,
      provider,
      model: "",
      baseUrl: "",
      clearBaseUrl: clearStoredEndpoint,
      networkMode: LOCAL_PROVIDERS.has(provider) ? "local" : "cloud",
    }));
    setEndpointOpen(provider === "custom");
    resetModelDiscovery(true);
    setApiKey("");
    clearFeedback();
  }

  function changeModel(next: unknown): void {
    if (next === CUSTOM_MODEL_VALUE) {
      clearFeedback();
      manualIntentRef.current = true;
      setManualModel(true);
      return;
    }
    if (typeof next !== "string") return;
    if (!models.some((model) => model.id === next) && next !== form.model) return;
    clearFeedback();
    manualIntentRef.current = false;
    setManualModel(false);
    setForm((current) => ({ ...current, model: next }));
  }

  function changeManualModel(value: string): void {
    clearFeedback();
    manualIntentRef.current = true;
    setManualModel(true);
    setForm((current) => ({ ...current, model: value }));
  }

  function refreshModels(): void {
    setModelRefreshNonce((current) => current + 1);
  }

  async function refreshConfig(current: number): Promise<void> {
    const body: unknown = await fetchApi("/ai/config");
    if (!openRef.current || generation.current !== current || !isAiConfig(body)) return;
    setConfig(body);
  }

  async function save(runTest: boolean): Promise<void> {
    if (!useAi.allowed || readState !== "ok" || busy || busyRef.current) return;
    if (runTest && config?.enabled !== true) return;
    const savingScope = scope;
    const savingForm = form;
    const savingCredential = selectedCredential;
    if (savingScope === "tenant-default" && !manageTeam.allowed) return;
    const model = savingForm.model.trim();
    const baseUrl = savingForm.baseUrl.trim();
    const apiKey = savingForm.apiKey.trim();
    if (!model && !apiKey && !LOCAL_PROVIDERS.has(savingForm.provider) && savingCredential?.provider === savingForm.provider) {
      showError("Enter a model ID before saving.");
      return;
    }
    if (savingScope === "tenant-default" && savingForm.provider === "custom" && savingForm.clearBaseUrl) {
      showError("A custom team provider endpoint cannot be cleared.");
      return;
    }
    if (savingScope === "tenant-default" && savingForm.provider === "custom" && !baseUrl && !savingCredential?.baseUrlHost) {
      showError("A new custom team provider requires its base URL.");
      return;
    }
    if (savingScope === "tenant-default" && baseUrl && !safeBaseUrl(baseUrl)) {
      showError("Base URL must be an absolute HTTP(S) URL without credentials, query, or fragment.");
      return;
    }
    if (!savingCredential && savingForm.networkMode === "cloud" && !apiKey) {
      showError("A new cloud credential requires an API key. Local providers may be keyless.");
      return;
    }

    const current = ++generation.current;
    busyRef.current = true;
    setBusy(runTest ? "test" : "save");
    setError("");
    setNotice("");
    setRefreshWarning("");
    setTestText("");
    setRestoreDeleteFocus(false);
    const path = savingScope === "me" ? "/ai/credentials/me" : "/ai/credentials/tenant-default";
    const storedBaseUrl = savingCredential?.baseUrl ?? "";
    const payload: AiCredentialInput = {
      provider: savingForm.provider,
      model,
      enabled: savingForm.enabled,
      ...(apiKey ? { apiKey } : {}),
      ...(savingScope === "tenant-default" ? {
        networkMode: savingForm.networkMode,
        ...(baseUrl && baseUrl !== storedBaseUrl ? { baseUrl } : {}),
        ...(savingForm.clearBaseUrl ? { clearBaseUrl: true } : {}),
      } : {}),
    };

    try {
      const body: unknown = await fetchApi(path, { method: "PUT", json: payload });
      if (!openRef.current || generation.current !== current) return;
      if (!isAiCredentialMetadata(body)) throw contractError("The server accepted the credential but did not return valid secret-free metadata.");
      setCredentials((previous) => previous ? {
        ...previous,
        ...(savingScope === "me" ? { mine: body } : { tenantDefault: body }),
      } : previous);
      // Durable mutations refresh every surface even when a queued scope switch
      // means this response must not hydrate another scope's form fields.
      notifyAiConfigChanged();
      try { onSaved?.(); } catch { /* the credential write is already durable */ }
      if (scopeRef.current !== savingScope) {
        try { await refreshConfig(current); } catch { /* the global notification already fired */ }
        return;
      }
      setForm(formFor(body));
      setEndpointOpen(isCustomEndpoint(body));
      resetModelDiscovery(false);
      setApiKey("");
      setReveal(false);
      setNotice(runTest ? "Credential saved. Testing the provider connection…" : "Credential saved. The key field was cleared.");
      try {
        await refreshConfig(current);
      } catch {
        if (openRef.current && generation.current === current) {
          setRefreshWarning("Active provider status could not be refreshed.");
        }
      }
      if (!openRef.current || generation.current !== current) return;

      if (runTest) {
        const controller = new AbortController();
        testAbort.current = controller;
        let text = "";
        let terminal = false;
        await streamAiTest({ credentialScope: savingScope }, controller.signal, (event) => {
          if (!openRef.current || generation.current !== current || controller.signal.aborted) return;
          if (event.type === "delta") {
            text += event.data.text;
            setTestText(text);
          } else if (event.type === "done") {
            terminal = true;
            setNotice("Provider connection succeeded.");
          } else if (event.type === "error") {
            terminal = true;
            showError(`${event.data.code}: ${event.data.message}`);
          }
        });
        if (openRef.current && generation.current === current && !controller.signal.aborted && !terminal) {
          showError("AI_INCOMPLETE_STREAM: The provider test ended before completion.");
        }
      }
    } catch (failure) {
      if (openRef.current && generation.current === current) {
        showError(describeApiFailure(failure, runTest ? "The credential test failed." : "The credential was not saved."));
      }
    } finally {
      busyRef.current = false;
      setApiKey("");
      setReveal(false);
      testAbort.current = null;
      if (openRef.current && generation.current === current) setBusy(null);
    }
  }

  async function remove(): Promise<void> {
    if (!confirmDelete || !useAi.allowed || readState !== "ok" || busy || busyRef.current) return;
    if (scope === "tenant-default" && !manageTeam.allowed) return;
    const deletingScope = scope;
    const current = ++generation.current;
    busyRef.current = true;
    setBusy("delete");
    setError("");
    setNotice("");
    setRefreshWarning("");
    setTestText("");
    setRestoreDeleteFocus(false);
    try {
      await fetchNoContent(deletingScope === "me" ? "/ai/credentials/me" : "/ai/credentials/tenant-default", { method: "DELETE" });
      if (!openRef.current || generation.current !== current) return;
      setCredentials((previous) => previous ? {
        ...previous,
        ...(deletingScope === "me" ? { mine: null } : { tenantDefault: null }),
      } : previous);
      notifyAiConfigChanged();
      try { onSaved?.(); } catch { /* the deletion is already durable */ }
      if (scopeRef.current !== deletingScope) {
        try { await refreshConfig(current); } catch { /* the global notification already fired */ }
        return;
      }
      setForm(emptyForm());
      setEndpointOpen(false);
      resetModelDiscovery(true);
      setApiKey("");
      setConfirmDelete(false);
      setNotice("Credential deleted. Resolution now falls through to the next enabled source.");
      try {
        await refreshConfig(current);
      } catch {
        if (openRef.current && generation.current === current) {
          setRefreshWarning("Active provider status could not be refreshed.");
        }
      }
    } catch (failure) {
      if (openRef.current && generation.current === current) showError(describeApiFailure(failure, "The credential was not deleted."));
    } finally {
      busyRef.current = false;
      if (openRef.current && generation.current === current) setBusy(null);
    }
  }

  const activeSource = config?.resolvedProvider ? sourceLabel(config.resolvedProvider.source) : "Not configured";
  const aiStateLabel = config?.operatorDisabled
    ? "Operator disabled"
    : config && !config.enabled
      ? "Disabled"
      : config?.resolvedProvider
        ? "Enabled"
        : "No active credential";
  const aiStateColor: "warning" | "success" | "default" = config?.operatorDisabled || config?.enabled === false
    ? "warning"
    : config?.resolvedProvider ? "success" : "default";
  const sourceDotClass = config?.operatorDisabled || config?.enabled === false
    ? "bg-[var(--warning)]"
    : config?.resolvedProvider ? "bg-[var(--accent)]" : "bg-[var(--text-muted)]";
  // First-time setup may save WITHOUT a model: discovery is scope-local and
  // needs the saved row, so requiring a model to save made discovery
  // unreachable for anyone who did not already know a model ID (type key ->
  // Refresh disabled, Save disabled without model). A key-only save persists
  // model "" (preserved on later updates when blank), discovery then loads,
  // and picking a model enables the final save. Editing a STORED credential
  // for the SAME provider still requires a model, so clearing the field
  // cannot blank a working row. Testing always requires a model.
  const canSaveWithoutModel = !!form.apiKey.trim()
    || LOCAL_PROVIDERS.has(form.provider)
    || !selectedCredential
    || selectedCredential.provider !== form.provider;
  const canSave = useAi.allowed && readState === "ok" && busy === null && (!!form.model.trim() || canSaveWithoutModel);
  const canTest = canSave && !!form.model.trim() && config?.enabled === true;
  const savedModelOmitted = !!form.model && !models.some((model) => model.id === form.model);
  const modelOptions: AiModelInfo[] = savedModelOmitted
    ? [...models, { id: form.model, label: `${form.model} (saved)` }]
    : models;
  const selectedModelInfo = models.find((model) => model.id === form.model) ?? null;
  const providerSummary = PROVIDER_OPTIONS.find((option) => option.id === form.provider)?.label ?? form.provider;
  const endpointSummary = form.clearBaseUrl && form.provider !== "custom"
    ? "Preset endpoint"
    : endpointHost(form.baseUrl) || selectedCredential?.baseUrlHost || (form.provider === "custom" ? "Endpoint required" : "Preset endpoint");
  const showModelSelect = !manualModel && modelReadState !== "failed";
  const modelStatus = modelReadState === "loading"
    ? "Loading provider models…"
    : modelReadState === "failed"
      ? "Model list unavailable. Enter a model ID manually."
      : modelReadState === "ok" && models.length === 0
        ? "This provider did not return a model list. Enter a model ID manually."
        : !modelRequestKey
          ? `Save this ${scope === "me" ? "personal" : "team"} provider once to discover its models, or enter a model ID manually.`
          : "";

  return (
    <Modal.Backdrop isOpen={open} onOpenChange={(next) => { if (!next) closeModal(); }}>
      <Modal.Container scroll="inside">
        <Modal.Dialog aria-label="AI provider credentials" className="sm:max-w-3xl">
          <Modal.CloseTrigger />
          <Modal.Header>
            <div>
              <div className="font-semibold text-text-primary">AI provider credentials</div>
              <div className="text-xs leading-relaxed text-text-muted">
                One credential per scope. API keys are write-only and stay on the server. Resolution: personal override → enabled team default → deployment environment.
              </div>
            </div>
          </Modal.Header>
          <Modal.Body>
            <div className="space-y-4">
              {config?.keySource === "lab" ? (
                <Alert status="warning"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">Lab key material is in use. Do not store production credentials until the server vault is configured.</Alert.Description></Alert.Content></Alert>
              ) : null}
              {config?.enabled === false ? (
                <Alert status="warning"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{config.operatorDisabled ? "AI is disabled by the deployment operator for this installation. Credentials can be saved but not tested until AI is re-enabled." : "AI is disabled for this tenant. Credentials can be saved but not tested until AI is re-enabled."}</Alert.Description></Alert.Content></Alert>
              ) : null}
              {readState === "loading" ? (
                <div className="space-y-3" role="status" aria-busy="true" aria-label="Loading AI credential settings">
                  <span className="sr-only">Loading AI credential settings…</span>
                  <div aria-hidden="true" className="space-y-3">
                    <Skeleton className="h-16 w-full" />
                    <div className="grid gap-4 sm:grid-cols-2">
                      <Skeleton className="h-10 w-full" />
                      <Skeleton className="h-10 w-full" />
                    </div>
                    <Skeleton className="h-20 w-full" />
                  </div>
                </div>
              ) : null}
              {readState === "failed" ? (
                <div ref={readErrorRef} role="alert" tabIndex={-1} className="rounded-lg outline-none">
                  <ErrorState message={error || "AI credentials could not be read."} onRetry={() => void load()} />
                </div>
              ) : null}

              {readState === "ok" ? (
                <>
                  <section aria-label="Active AI source" className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/50 p-3">
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <span aria-hidden="true" className={`h-2.5 w-2.5 shrink-0 rounded-full ${sourceDotClass}`} />
                      <div className="min-w-0">
                        <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Active source</div>
                        <div className="truncate text-sm font-semibold text-text-primary">{activeSource}</div>
                      </div>
                    </div>
                    <div className="flex w-full min-w-0 items-center gap-1.5 sm:w-auto sm:shrink-0">
                      {config?.resolvedProvider ? (
                        <>
                          <Chip color="accent" variant="soft" size="sm" className="shrink-0">{config.resolvedProvider.provider}</Chip>
                          <Chip color="default" variant="soft" size="sm" className="mono min-w-0 flex-1 max-w-full sm:flex-none">
                            <span className="block truncate">{config.resolvedProvider.model}</span>
                          </Chip>
                          {config ? <Chip color={aiStateColor} variant="soft" size="sm" className="shrink-0">{aiStateLabel}</Chip> : null}
                        </>
                      ) : (
                        <>
                          <Chip color="warning" variant="soft" size="sm" className="shrink-0">not configured</Chip>
                          {config ? <Chip color={aiStateColor} variant="soft" size="sm" className="shrink-0">{aiStateLabel}</Chip> : null}
                        </>
                      )}
                    </div>
                  </section>

                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--border-default)] p-3">
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-text-primary">Credential scope</div>
                      <div className="text-2xs leading-relaxed text-text-muted">Personal keys override the shared team default for this tenant.</div>
                    </div>
                    {manageTeam.allowed ? (
                      <ToggleButtonGroup
                        aria-label="Credential scope"
                        selectionMode="single"
                        disallowEmptySelection
                        size="sm"
                        isDisabled={busy !== null}
                        selectedKeys={[scope]}
                        onSelectionChange={(keys) => changeScope([...keys][0])}
                        className="shrink-0"
                      >
                        <ToggleButton id="me">Personal</ToggleButton>
                        <ToggleButton id="tenant-default">Team default</ToggleButton>
                      </ToggleButtonGroup>
                    ) : <div className="text-sm font-medium text-text-primary">Personal credential</div>}
                  </div>

                  <form id="ai-credential-form" onSubmit={(event) => { event.preventDefault(); void save(false); }} className="space-y-4">
                    <fieldset disabled={busy !== null} className="space-y-4">
                    <section className="space-y-3 rounded-lg border border-[var(--border-default)] p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-2xs font-mono font-semibold uppercase tracking-[0.08em] text-text-muted">Connection</div>
                        <div className="text-2xs text-text-muted">{providerSummary} · {form.networkMode === "local" ? "Local network" : "Cloud egress"}</div>
                      </div>
                      <div className="grid gap-4 sm:grid-cols-2">
                        <div className="flex min-w-0 flex-col">
                          <div className="flex h-8 items-center">
                            <div className="text-sm font-medium text-text-primary">Provider</div>
                          </div>
                          <div className="mt-1">
                            <Select aria-label="AI provider" value={form.provider} onChange={changeProvider} isDisabled={busy !== null}>
                              <Select.Trigger className="w-full rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-3 py-2 text-sm text-text-primary">
                                <Select.Value /><Select.Indicator />
                              </Select.Trigger>
                              <Select.Popover><ListBox>
                                {PROVIDER_OPTIONS.map((option) => <ListBox.Item key={option.id} id={option.id}>{option.label}</ListBox.Item>)}
                              </ListBox></Select.Popover>
                            </Select>
                          </div>
                        </div>
                        <div className="flex min-w-0 flex-col">
                          <div className="flex h-8 items-center justify-between gap-2">
                            <div className="text-sm font-medium text-text-primary">Model</div>
                            <Button type="button" variant="ghost" size="sm" className="shrink-0" disabled={busy !== null || !modelRequestKey || modelReadState === "loading"} onPress={refreshModels}>Refresh models</Button>
                          </div>
                          <div className="mt-1">
                            {showModelSelect ? (
                              <Select aria-label="AI model" value={form.model || null} onChange={changeModel} isDisabled={busy !== null} placeholder="Choose a model" className="w-full">
                                <Select.Trigger className="w-full rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-3 py-2 text-sm text-text-primary">
                                  <Select.Value /><Select.Indicator />
                                </Select.Trigger>
                                <Select.Popover><ListBox>
                                  {modelOptions.map((model) => (
                                    <ListBox.Item key={model.id} id={model.id} textValue={model.label}>
                                      {model.label}{model.deprecated ? " (deprecated)" : ""}
                                    </ListBox.Item>
                                  ))}
                                  <ListBox.Item id={CUSTOM_MODEL_VALUE} textValue="Custom model ID…">Custom model ID…</ListBox.Item>
                                </ListBox></Select.Popover>
                              </Select>
                            ) : (
                              <TextField name="ai-model" value={form.model} onChange={changeManualModel} isDisabled={busy !== null} className="w-full">
                                <Input aria-label="Custom model ID" placeholder="Provider model ID" className="w-full mono text-sm" autoComplete="off" />
                              </TextField>
                            )}
                          </div>
                          {selectedModelInfo && (selectedModelInfo.contextWindow || selectedModelInfo.maxOutput || selectedModelInfo.deprecated) ? (
                            <div role="group" aria-label="Model metadata" className="mt-1 flex flex-wrap items-center gap-1.5">
                              {selectedModelInfo.contextWindow ? <Chip color="default" variant="soft" size="sm">{compactTokens(selectedModelInfo.contextWindow)} context</Chip> : null}
                              {selectedModelInfo.maxOutput ? <Chip color="default" variant="soft" size="sm">{compactTokens(selectedModelInfo.maxOutput)} output</Chip> : null}
                              {selectedModelInfo.deprecated ? <Chip color="warning" variant="soft" size="sm">Deprecated</Chip> : null}
                            </div>
                          ) : null}
                          {modelStatus ? <div role="status" className="mt-1 text-2xs leading-relaxed text-text-muted">{modelStatus}</div> : null}
                        </div>
                      </div>
                    </section>

                    {manageTeam.allowed && scope === "tenant-default" ? (
                      <Accordion
                        className="rounded-lg border border-[var(--border-default)] px-3"
                        hideSeparator
                        allowsMultipleExpanded={false}
                        expandedKeys={endpointOpen ? ["endpoint"] : []}
                        onExpandedChange={(keys) => setEndpointOpen(keys.has("endpoint"))}
                      >
                        <Accordion.Item id="endpoint">
                          <Accordion.Heading>
                            <Accordion.Trigger className="flex w-full items-center gap-2 py-3 text-left">
                              <span className="text-xs font-semibold uppercase tracking-wide text-text-primary">Advanced endpoint settings</span>
                              <span className="mono truncate text-2xs text-text-muted">{endpointSummary}</span>
                              <Accordion.Indicator className="ml-auto shrink-0" />
                            </Accordion.Trigger>
                          </Accordion.Heading>
                          <Accordion.Panel>
                            <Accordion.Body>
                              <div className={`grid gap-4 pb-3 ${form.provider === "custom" ? "sm:grid-cols-2" : ""}`}>
                                {form.provider === "custom" ? (
                                  <TextField name="ai-team-base-url" value={form.baseUrl} onChange={changeBaseUrl} isDisabled={busy !== null} className="w-full">
                                    <Label className="mb-1 block text-xs font-medium text-text-primary">Team base URL</Label>
                                    <Input aria-label="Team base URL" placeholder={selectedCredential?.baseUrlHost ?? "https://models.example/v1"} className="w-full mono text-xs" autoComplete="off" />
                                  </TextField>
                                ) : null}
                                <div>
                                  <div className="mb-1 text-xs font-medium text-text-primary">Network mode</div>
                                  <Select aria-label="Team network mode" value={form.networkMode} isDisabled={busy !== null} onChange={(value) => {
                                    if (value === "cloud" || value === "local") changeNetworkMode(value);
                                  }}>
                                    <Select.Trigger className="w-full rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-3 py-2 text-sm text-text-primary"><Select.Value /><Select.Indicator /></Select.Trigger>
                                    <Select.Popover><ListBox>
                                      <ListBox.Item id="cloud">Cloud — HTTPS egress policy</ListBox.Item>
                                      <ListBox.Item id="local">Local — operator origin allowlist</ListBox.Item>
                                    </ListBox></Select.Popover>
                                  </Select>
                                </div>
                                <div className="text-xs leading-relaxed text-text-muted sm:col-span-2">
                                  {form.provider === "custom"
                                    ? <>Custom endpoints are tenant-admin managed. The URL must be an absolute HTTP(S) URL without credentials, query, or fragment. Tenant admins cannot widen the operator&apos;s egress allowlists.</>
                                    : <>This provider uses its preset endpoint, so no base URL is needed. Choose Custom OpenAI-compatible to set one. Tenant admins cannot widen the operator&apos;s egress allowlists.</>}
                                  {selectedCredential?.baseUrlHost ? (
                                    <div className="mt-2 flex flex-wrap items-center gap-2">
                                      <Button type="button" variant="secondary" size="sm" disabled={busy !== null || form.provider === "custom"} onPress={() => { clearFeedback(); setForm((current) => ({ ...current, baseUrl: "", clearBaseUrl: true })); }}>Clear team endpoint</Button>
                                      {form.provider === "custom" ? <><span>Custom endpoints cannot be cleared; choose a preset provider first.</span>{unavailableReason("Clear team endpoint", "Custom endpoints cannot be cleared; choose a preset provider first.")}</> : <span>Explicit clear restores the provider preset.</span>}
                                    </div>
                                  ) : null}
                                </div>
                              </div>
                            </Accordion.Body>
                          </Accordion.Panel>
                        </Accordion.Item>
                      </Accordion>
                    ) : null}

                    <section className="space-y-3 rounded-lg border border-[var(--border-default)] p-3">
                      <div className="text-2xs font-mono font-semibold uppercase tracking-[0.08em] text-text-muted">Credential</div>
                      <TextField name="ai-api-key" value={form.apiKey} onChange={changeApiKey} isDisabled={busy !== null} className="w-full">
                        <Label className="mb-1 block text-xs font-medium text-text-primary">API key</Label>
                        <div className="flex items-center gap-2">
                          <Input
                            aria-label="API key"
                            type={reveal ? "text" : "password"}
                            disabled={busy !== null}
                            autoComplete="new-password"
                            placeholder={selectedCredential?.last4 ? `Stored key ends in ${selectedCredential.last4} — leave blank to preserve` : "Enter a new API key"}
                            className="w-full mono text-sm"
                          />
                          <Button type="button" variant="ghost" size="sm" disabled={busy !== null} onPress={() => setReveal((value) => !value)} aria-label={reveal ? "Hide API key" : "Show API key"}>
                            {reveal ? "Hide" : "Show"}
                          </Button>
                        </div>
                      </TextField>
                      {selectedCredential?.last4 ? <div className="text-2xs text-text-muted">Stored key ends in {selectedCredential.last4}. The server never returns the key itself.</div> : null}

                      <div className="flex items-start justify-between gap-4 rounded-md border border-[var(--border-default)] p-3">
                        <div className="min-w-0 flex-1">
                          <div className="text-sm font-medium text-text-primary">Use this AI credential</div>
                          <div className="mt-1 text-xs leading-relaxed text-text-secondary">When disabled, this row is skipped and resolution falls back to an enabled team default, then the deployment environment.</div>
                        </div>
                        <Switch aria-label="Use this AI credential" size="sm" isSelected={form.enabled} isDisabled={busy !== null} onChange={changeEnabled} className="shrink-0">
                          <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
                        </Switch>
                      </div>
                    </section>
                    </fieldset>
                  </form>
                </>
              ) : null}
            </div>
          </Modal.Body>
          {readState === "ok" ? (
            <Modal.Footer className="border-t border-[var(--border-default)] pt-3">
              <div className="flex w-full flex-col gap-2">
                {error ? (
                  <div ref={errorRef} id="ai-settings-error" role="alert" tabIndex={-1} className="rounded-lg outline-none">
                    <Alert status="danger"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{error}</Alert.Description></Alert.Content></Alert>
                  </div>
                ) : null}
                {refreshWarning ? (
                  <div role="status" data-tone="warning" className="flex items-center gap-2 rounded-lg border border-[var(--warning)] bg-[var(--bg-code)]/50 px-3 py-2">
                    <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-[var(--warning)]" />
                    <span className="text-xs text-text-primary">{refreshWarning}</span>
                  </div>
                ) : null}
                {notice === "Provider connection succeeded." ? (
                  <div role="status" data-tone="success" className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/50 px-3 py-2">
                    <div className="flex items-center gap-2">
                      <span aria-hidden="true" className="h-2 w-2 rounded-full bg-[var(--accent)]" />
                      <span className="text-xs font-medium text-text-primary">Provider connection succeeded.</span>
                    </div>
                    <span className="text-2xs text-text-muted">Verified by a live provider test.</span>
                  </div>
                ) : notice ? (
                  <div role="status" data-tone="success" className="flex items-center gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/50 px-3 py-2">
                    <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-[var(--accent)]" />
                    <span className="text-xs text-text-primary">{notice}</span>
                  </div>
                ) : null}
                {testText ? (
                  <details className="max-h-40 overflow-y-auto rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)] p-2">
                    <summary className="cursor-pointer select-none text-2xs font-medium text-text-secondary">Provider response</summary>
                    <div className="mt-1 max-h-32 overflow-y-auto text-xs whitespace-pre-wrap break-words text-text-primary">{testText}</div>
                  </details>
                ) : null}

                {confirmDelete ? (
                  <div role="alertdialog" aria-labelledby="ai-delete-confirm-title" aria-describedby="ai-delete-confirm-description" className="rounded-lg border border-[var(--danger)] bg-[var(--bg-surface)] p-3">
                    <div id="ai-delete-confirm-title" className="text-sm font-medium text-text-primary">Delete this credential?</div>
                    <div id="ai-delete-confirm-description" className="mt-1 text-xs text-text-secondary">The stored secret is deleted. Resolution falls through to the next enabled source.</div>
                    <div className="mt-3 flex flex-wrap gap-2">
                      <Button variant="danger" size="sm" autoFocus loading={busy === "delete"} disabled={busy !== null} onPress={() => void remove()}>Confirm delete</Button>
                      <Button variant="secondary" size="sm" disabled={busy !== null} onPress={cancelDelete}>Cancel</Button>
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-col gap-2 pt-2 sm:flex-row sm:items-center">
                    <div className="min-w-0 sm:mr-auto">
                      {selectedCredential ? <Button type="button" variant="ghost" size="sm" autoFocus={restoreDeleteFocus} disabled={busy !== null} onPress={openDeleteConfirm}>Delete credential</Button> : null}
                    </div>
                    <div className="flex flex-wrap items-center justify-end gap-2">
                      <Button type="button" variant="secondary" size="sm" loading={busy === "test"} disabled={!canTest} onPress={() => void save(true)}>Save &amp; test</Button>
                      <Button type="submit" form="ai-credential-form" variant="primary" size="sm" loading={busy === "save"} disabled={!canSave}>Save</Button>
                    </div>
                  </div>
                )}
              </div>
            </Modal.Footer>
          ) : null}
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
