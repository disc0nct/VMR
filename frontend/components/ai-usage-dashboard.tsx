"use client";

import { useCallback, useEffect, useRef, useState, type ChangeEvent } from "react";
import { Alert, Input, Modal } from "@heroui/react";
import { describeApiFailure, fetchApi, fetchNoContent } from "./api";
import { Button, Skeleton } from "./ui";
import { useCapability } from "./rbac";
import { useLatestRequest } from "../lib/latest-request";
import {
  isAiUsage,
  type AiPricingRow,
  type AiUsageDay,
  type AiUsageModel,
  type AiUsageView,
} from "../lib/ai-types";

export type AiUsageRangePreset = "month" | "7d" | "30d" | "90d" | "custom";
type FixedPreset = Exclude<AiUsageRangePreset, "custom">;
type PricingFailure = { modelKey: string; message: string } | null;

const DAY_MS = 86_400_000;
const MAX_RANGE_DAYS = 366;
const RATE_PATTERN = /^(?:0|[1-9]\d*)(?:\.\d{1,6})?$/;

function utcDay(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function utcDayMs(day: string): number {
  return Date.parse(`${day}T00:00:00.000Z`);
}

function isExactUtcDay(day: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  const ms = utcDayMs(day);
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === day;
}

function shiftDay(day: string, delta: number): string {
  return utcDay(new Date(utcDayMs(day) + delta * DAY_MS));
}

/** Inclusive UTC range for a fixed preset. */
export function usageRangeForPreset(
  preset: FixedPreset,
  now: Date = new Date(),
): { from: string; to: string } {
  const to = utcDay(now);
  if (preset === "month") {
    return {
      from: `${to.slice(0, 8)}01`,
      to,
    };
  }
  const days = preset === "7d" ? 7 : preset === "30d" ? 30 : 90;
  return { from: shiftDay(to, -(days - 1)), to };
}

/** "" when valid, otherwise the message the operator needs. */
export function validateUsageRange(from: string, to: string): string {
  if (!isExactUtcDay(from)) {
    return "Choose a valid from date.";
  }
  if (!isExactUtcDay(to)) {
    return "Choose a valid to date.";
  }
  if (from > to) return "From date must be on or before the to date.";
  if ((utcDayMs(to) - utcDayMs(from)) / DAY_MS + 1 > MAX_RANGE_DAYS) {
    return `Usage ranges are limited to ${MAX_RANGE_DAYS} days.`;
  }
  return "";
}

function formatCount(value: number): string {
  return new Intl.NumberFormat("en-US").format(value);
}

function formatTokens(value: number): string {
  if (value < 1_000) return formatCount(value);
  return new Intl.NumberFormat("en-US", {
    notation: "compact",
    maximumFractionDigits: 2,
  }).format(value);
}

function formatUsd(microUsd: number, maximumFractionDigits = 2): string {
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: 2,
    maximumFractionDigits,
  }).format(microUsd / 1_000_000);
}

function formatDay(day: string): string {
  const ms = utcDayMs(day);
  if (!Number.isFinite(ms)) return day;
  return new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  }).format(new Date(ms));
}

function dateValue(event: string | ChangeEvent<HTMLInputElement>): string {
  return typeof event === "string" ? event : event.target.value;
}

function rateInput(microUsd: number | undefined): string {
  if (microUsd === undefined) return "";
  return String(Number((microUsd / 1_000_000).toFixed(6)));
}

function priceFor(prices: AiPricingRow[], model: AiUsageModel): AiPricingRow | undefined {
  return prices.find((price) => price.provider === model.provider && price.model === model.model);
}

function sameModel(left: AiUsageModel | null, right: AiUsageModel): boolean {
  return left !== null && left.provider === right.provider && left.model === right.model;
}

/** Row costs keep four decimals, with an explicit non-zero floor. */
function formatRowCost(microUsd: number): string {
  if (microUsd === 0) return "$0.0000";
  if (microUsd > 0 && microUsd < 50) return "< $0.0001";
  return formatUsd(microUsd, 4);
}

function renderLegend() {
  return (
    <div className="mt-2 flex flex-wrap items-center gap-3 text-2xs text-text-muted">
      <span className="inline-flex items-center gap-1"><span aria-hidden="true" className="h-2 w-2 rounded-sm" style={{ background: "var(--accent)" }} />Prompt</span>
      <span className="inline-flex items-center gap-1"><span aria-hidden="true" className="h-2 w-2 rounded-sm" style={{ background: "var(--warning)" }} />Completion</span>
    </div>
  );
}

function renderDailyChart(days: AiUsageDay[]) {
  if (days.length === 0) return null;
  const shown = days.slice(-60);
  const maxTokens = Math.max(
    1,
    ...shown.map((day) => day.promptTokens + day.completionTokens),
  );
  return (
    <section aria-labelledby="ai-usage-daily-title" className="mt-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id="ai-usage-daily-title" className="text-sm font-semibold text-text-primary">Daily tokens</h3>
        <span className="text-2xs text-text-muted">UTC days</span>
      </div>
      {days.length > 60 ? (
        <p className="mt-1 text-2xs text-text-muted">Showing the most recent 60 days.</p>
      ) : null}
      <div
        data-ai-usage-chart="true"
        role="img"
        aria-label={`Daily token usage chart for ${shown.length} days: prompt and completion tokens per UTC day.`}
        className="mt-2 space-y-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-3"
      >
        {shown.map((day) => {
          const total = day.promptTokens + day.completionTokens;
          const promptWidth = total === 0 ? 0 : (day.promptTokens / maxTokens) * 100;
          const completionWidth = total === 0 ? 0 : (day.completionTokens / maxTokens) * 100;
          return (
            <div key={day.day} data-ai-usage-day={day.day} className="grid grid-cols-[3.5rem_1fr] items-center gap-2">
              <span className="text-2xs text-text-muted">{formatDay(day.day)}</span>
              <div aria-hidden="true" className="flex h-2 overflow-hidden rounded-sm bg-[var(--border-default)]/40">
                <span data-ai-usage-bar="prompt" className="block h-full shrink-0" style={{ width: `${promptWidth}%`, background: "var(--accent)" }} />
                <span data-ai-usage-bar="completion" className="block h-full shrink-0" style={{ width: `${completionWidth}%`, background: "var(--warning)" }} />
              </div>
            </div>
          );
        })}
      </div>
      {renderLegend()}
      <details className="mt-2">
        <summary className="cursor-pointer text-2xs text-text-secondary">View daily data</summary>
        <div className="mt-2 overflow-x-auto">
          <table aria-label="Daily usage data" className="w-full min-w-[28rem] text-left text-2xs">
            <thead className="text-text-muted">
              <tr><th scope="col" className="py-1 pr-3">Day</th><th scope="col" className="py-1 pr-3">Prompt</th><th scope="col" className="py-1 pr-3">Completion</th><th scope="col" className="py-1 pr-3">Requests</th></tr>
            </thead>
            <tbody>
              {shown.map((day) => (
                <tr key={day.day} className="border-t border-[var(--border-default)]">
                  <th scope="row" className="py-1 pr-3 font-normal text-text-primary">{formatDay(day.day)}</th>
                  <td className="py-1 pr-3 mono">{formatCount(day.promptTokens)}</td>
                  <td className="py-1 pr-3 mono">{formatCount(day.completionTokens)}</td>
                  <td className="py-1 pr-3 mono">{formatCount(day.requests)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  );
}

function renderModelTable({
  models,
  prices,
  canEdit,
  busy,
  onEdit,
}: {
  models: AiUsageModel[];
  prices: AiPricingRow[];
  canEdit: boolean;
  busy: boolean;
  onEdit: (model: AiUsageModel) => void;
}) {
  return (
    <section aria-labelledby="ai-usage-models-title" className="mt-5">
      <h3 id="ai-usage-models-title" className="text-sm font-semibold text-text-primary">By model</h3>
      <div className="mt-2 overflow-x-auto">
        <table aria-label="Usage by model" className="w-full min-w-[42rem] text-left text-xs">
          <thead className="text-text-muted">
            <tr>
              <th scope="col" className="py-1.5 pr-3">Model</th>
              <th scope="col" className="py-1.5 pr-3 text-right">Requests</th>
              <th scope="col" className="py-1.5 pr-3 text-right">Prompt</th>
              <th scope="col" className="py-1.5 pr-3 text-right">Completion</th>
              <th scope="col" className="py-1.5 pr-3 text-right">Estimated cost</th>
              {canEdit ? <th scope="col" className="py-1.5 text-right">Rate</th> : null}
            </tr>
          </thead>
          <tbody>
            {models.map((model) => {
              const price = priceFor(prices, model);
              return (
                <tr key={`${model.provider}:${model.model}`} data-ai-usage-model={`${model.provider}:${model.model}`} className="border-t border-[var(--border-default)]">
                  <th scope="row" className="py-2 pr-3 font-medium text-text-primary">
                    <span className="mono">{model.provider} / {model.model}</span>
                    {model.estimated ? <span className="ml-2 rounded bg-warning/10 px-1.5 py-0.5 text-2xs text-warning">Estimated tokens</span> : null}
                  </th>
                  <td className="py-2 pr-3 text-right mono">{formatCount(model.requests)}</td>
                  <td className="py-2 pr-3 text-right mono">{formatTokens(model.promptTokens)}</td>
                  <td className="py-2 pr-3 text-right mono">{formatTokens(model.completionTokens)}</td>
                  <td className="py-2 pr-3 text-right mono">
                    {model.costMicroUsd === null
                      ? <span data-ai-no-rate="true" data-tone="warning" className="rounded bg-warning/10 px-1.5 py-0.5 text-warning">No rate</span>
                      : formatRowCost(model.costMicroUsd)}
                  </td>
                  {canEdit ? (
                    <td className="py-2 text-right">
                      <Button variant="ghost" size="sm" disabled={busy} onPress={() => onEdit(model)}>
                        {price ? "Edit rate" : "Set rate"}
                      </Button>
                    </td>
                  ) : null}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p data-ai-scroll-cue="model" className="mt-1 text-2xs text-text-muted sm:hidden">
        {canEdit ? "Swipe horizontally to see all rate columns." : "Swipe horizontally to see all columns."}
      </p>
    </section>
  );
}

function renderUserTable(users: AiUsageView["byUser"]) {
  return (
    <section aria-labelledby="ai-usage-users-title" className="mt-5">
      <h3 id="ai-usage-users-title" className="text-sm font-semibold text-text-primary">By user</h3>
      <div className="mt-2 overflow-x-auto">
        <table aria-label="Usage by user" className="w-full min-w-[34rem] text-left text-xs">
          <thead className="text-text-muted">
            <tr><th scope="col" className="py-1.5 pr-3">User</th><th scope="col" className="py-1.5 pr-3 text-right">Requests</th><th scope="col" className="py-1.5 pr-3 text-right">Tokens</th><th scope="col" className="py-1.5 text-right">Estimated cost</th></tr>
          </thead>
          <tbody>
            {users.map((user) => (
              <tr key={user.userId} data-ai-usage-user={user.userId} className="border-t border-[var(--border-default)]">
                <th scope="row" className="py-2 pr-3 font-normal text-text-primary">{user.userLabel ?? "Deleted user"}</th>
                <td className="py-2 pr-3 text-right mono">{formatCount(user.requests)}</td>
                <td className="py-2 pr-3 text-right mono">{formatTokens(user.promptTokens + user.completionTokens)}</td>
                <td className="py-2 text-right mono">
                  {formatRowCost(user.costMicroUsd)}
                  {user.unpricedRequests > 0 ? <div className="text-2xs font-normal text-warning">{formatCount(user.unpricedRequests)} unpriced</div> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p data-ai-scroll-cue="user" className="mt-1 text-2xs text-text-muted sm:hidden">Swipe horizontally to see all columns.</p>
    </section>
  );
}

/** Aggregate AI usage and administrator-entered model rates. */
export function AiUsageDashboard({
  open,
  onClose,
  now,
}: {
  open: boolean;
  onClose: () => void;
  /** Test seam for deterministic preset ranges; production uses the wall clock. */
  now?: () => Date;
}) {
  const manage = useCapability("manage_ai_settings");
  const latest = useLatestRequest();
  const initialRange = usageRangeForPreset("month", now?.() ?? new Date());
  const [preset, setPreset] = useState<AiUsageRangePreset>("month");
  const [range, setRange] = useState(initialRange);
  const [customFrom, setCustomFrom] = useState(initialRange.from);
  const [customTo, setCustomTo] = useState(initialRange.to);
  const [customError, setCustomError] = useState("");
  const [usage, setUsage] = useState<AiUsageView | null>(null);
  const [readState, setReadState] = useState<"idle" | "loading" | "ok" | "failed">("idle");
  const [error, setError] = useState("");
  const [editor, setEditor] = useState<AiUsageModel | null>(null);
  const [promptRate, setPromptRate] = useState("");
  const [completionRate, setCompletionRate] = useState("");
  const [pricingBusy, setPricingBusy] = useState(false);
  const [pricingError, setPricingError] = useState<PricingFailure>(null);
  const rangeRef = useRef(range);
  const pricingBusyRef = useRef(false);

  const load = useCallback(async (next: { from: string; to: string }): Promise<void> => {
    const request = latest.begin();
    setReadState("loading");
    setError("");
    try {
      const body: unknown = await fetchApi(
        `/ai/usage?from=${encodeURIComponent(next.from)}&to=${encodeURIComponent(next.to)}`,
        { signal: request.signal },
      );
      if (!latest.isCurrent(request.ticket)) return;
      if (!isAiUsage(body)) throw new Error("The AI usage response did not match the server contract.");
      setUsage(body);
      setReadState("ok");
    } catch (failure) {
      if (!latest.isCurrent(request.ticket)) return;
      setError(describeApiFailure(failure, "AI usage could not be read."));
      setReadState("failed");
    } finally {
      latest.settle(request.ticket);
    }
  }, [latest]);

  useEffect(() => {
    if (!open) return;
    if (preset !== "custom") {
      const resolved = usageRangeForPreset(preset, now?.() ?? new Date());
      if (resolved.from !== range.from || resolved.to !== range.to) {
        rangeRef.current = resolved;
        setCustomFrom(resolved.from);
        setCustomTo(resolved.to);
        setRange(resolved);
        return;
      }
    }
    rangeRef.current = range;
    void load(range);
  }, [load, open, range.from, range.to]);

  useEffect(() => {
    if (open) return;
    setEditor(null);
    setPricingError(null);
    setCustomError("");
  }, [open]);

  useEffect(() => {
    if (!editor) return;
    const frame = requestAnimationFrame(() => {
      const input = document.getElementById("ai-price-prompt");
      input?.scrollIntoView?.({ block: "nearest" });
      input?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [editor]);

  function choosePreset(next: AiUsageRangePreset): void {
    if (pricingBusyRef.current) return;
    setPreset(next);
    setCustomError("");
    if (next === "custom") {
      setCustomFrom(range.from);
      setCustomTo(range.to);
      return;
    }
    const resolved = usageRangeForPreset(next, now?.() ?? new Date());
    rangeRef.current = resolved;
    setCustomFrom(resolved.from);
    setCustomTo(resolved.to);
    setRange(resolved);
  }

  function applyCustom(): void {
    if (pricingBusyRef.current) return;
    const invalid = validateUsageRange(customFrom, customTo);
    if (invalid) {
      setCustomError(invalid);
      return;
    }
    setCustomError("");
    setPreset("custom");
    rangeRef.current = { from: customFrom, to: customTo };
    setRange(rangeRef.current);
  }

  function openEditor(model: AiUsageModel): void {
    if (!manage.allowed || pricingBusy) return;
    const price = usage ? priceFor(usage.prices, model) : undefined;
    setEditor(model);
    setPromptRate(rateInput(price?.promptRateMicroUsdPerMillion));
    setCompletionRate(rateInput(price?.completionRateMicroUsdPerMillion));
    setPricingError(null);
  }

  function closeEditor(): void {
    if (pricingBusyRef.current) return;
    setEditor(null);
    setPricingError(null);
  }

  function closeDashboard(): void {
    if (pricingBusyRef.current || pricingBusy) return;
    setEditor(null);
    setPricingError(null);
    setCustomError("");
    onClose();
  }

  async function saveRate(): Promise<void> {
    const target = editor;
    if (!manage.allowed || !target || pricingBusyRef.current) return;
    const targetKey = `${target.provider}:${target.model}`;
    const prompt = promptRate.trim();
    const completion = completionRate.trim();
    if (!RATE_PATTERN.test(prompt) || !RATE_PATTERN.test(completion) ||
      Number(prompt) > 2000 || Number(completion) > 2000) {
      setPricingError({ modelKey: targetKey, message: "Enter a USD rate from 0 to 2000 with up to 6 decimals." });
      return;
    }
    pricingBusyRef.current = true;
    setPricingBusy(true);
    setPricingError(null);
    try {
      await fetchApi("/ai/pricing", {
        method: "PUT",
        json: {
          provider: target.provider,
          model: target.model,
          promptUsdPerMillion: Number(prompt),
          completionUsdPerMillion: Number(completion),
        },
      });
      setEditor((current) => sameModel(current, target) ? null : current);
      setPricingError((current) => current?.modelKey === targetKey ? null : current);
      await load(rangeRef.current);
    } catch (failure) {
      setPricingError({
        modelKey: targetKey,
        message: describeApiFailure(failure, "The AI rate could not be saved."),
      });
    } finally {
      pricingBusyRef.current = false;
      setPricingBusy(false);
    }
  }

  async function removeRate(): Promise<void> {
    const target = editor;
    if (!manage.allowed || !target || pricingBusyRef.current) return;
    const targetKey = `${target.provider}:${target.model}`;
    pricingBusyRef.current = true;
    setPricingBusy(true);
    setPricingError(null);
    try {
      await fetchNoContent("/ai/pricing", {
        method: "DELETE",
        json: { provider: target.provider, model: target.model },
      });
      setEditor((current) => sameModel(current, target) ? null : current);
      setPricingError((current) => current?.modelKey === targetKey ? null : current);
      await load(rangeRef.current);
    } catch (failure) {
      setPricingError({
        modelKey: targetKey,
        message: describeApiFailure(failure, "The AI rate could not be removed."),
      });
    } finally {
      pricingBusyRef.current = false;
      setPricingBusy(false);
    }
  }

  const totals = usage?.totals;
  const unpricedModels = usage
    ? usage.byModel.filter((model) =>
      model.costMicroUsd === null &&
      (model.requests > 0 || model.promptTokens + model.completionTokens > 0),
    ).length
    : 0;
  const unpriced = (totals?.unpricedRequests ?? 0) > 0 || unpricedModels > 0;
  const editorPrice = editor && usage ? priceFor(usage.prices, editor) : undefined;
  const editorKey = editor ? `${editor.provider}:${editor.model}` : "";
  const editorError = editor && pricingError?.modelKey === editorKey ? pricingError.message : "";

  return (
    <Modal.Backdrop isOpen={open} onOpenChange={(next) => { if (!next) closeDashboard(); }}>
      <Modal.Container scroll="inside">
        <Modal.Dialog aria-label="AI usage and cost" className="sm:max-w-4xl">
          <Modal.CloseTrigger />
          <Modal.Header>
            <div>
              <div className="font-semibold text-text-primary">AI usage and cost</div>
              <div className="mt-1 text-xs leading-relaxed text-text-muted">
                Aggregate usage for the selected UTC range. Costs are estimated from administrator-entered rates.
              </div>
            </div>
          </Modal.Header>
          <Modal.Body>
            <div data-ai-usage-dashboard="true" className="space-y-4">
              <div className="flex flex-wrap gap-1.5" role="group" aria-label="Usage range">
                {([
                  ["month", "This month"],
                  ["7d", "Last 7 days"],
                  ["30d", "Last 30 days"],
                  ["90d", "Last 90 days"],
                  ["custom", "Custom"],
                ] as const).map(([value, label]) => (
                  <Button
                    key={value}
                    variant={preset === value ? "primary" : "secondary"}
                    size="sm"
                    disabled={pricingBusy}
                    aria-pressed={preset === value}
                    onPress={() => choosePreset(value)}
                  >
                    {label}
                  </Button>
                ))}
              </div>

              {preset === "custom" ? (
                <div className="flex flex-wrap items-end gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-2.5">
                  <Input type="date" aria-label="From date" value={customFrom} onChange={(event) => setCustomFrom(dateValue(event))} className="mono w-full sm:w-40" disabled={pricingBusy} />
                  <Input type="date" aria-label="To date" value={customTo} onChange={(event) => setCustomTo(dateValue(event))} className="mono w-full sm:w-40" disabled={pricingBusy} />
                  <Button variant="secondary" size="sm" disabled={pricingBusy} onPress={applyCustom}>Apply</Button>
                  {customError ? <p role="alert" className="w-full text-2xs text-danger">{customError}</p> : null}
                </div>
              ) : null}

              {readState === "loading" || readState === "idle" ? (
                <div role="status" className="space-y-2">
                  <span className="sr-only">Loading AI usage</span>
                  <Skeleton className="h-16 w-full" />
                  <Skeleton className="h-16 w-full" />
                </div>
              ) : readState === "failed" ? (
                <Alert status="danger" className="items-start">
                  <Alert.Indicator />
                  <Alert.Content>
                    <Alert.Description className="text-xs">{error}</Alert.Description>
                    <div className="pt-2"><Button variant="secondary" size="sm" onPress={() => void load(range)}>Retry usage</Button></div>
                  </Alert.Content>
                </Alert>
              ) : usage && totals ? (
                <>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                    <div data-ai-total="requests" className="rounded-lg border border-[var(--border-default)] bg-surface p-2.5">
                      <div className="text-2xs uppercase tracking-wide text-text-muted">Requests</div>
                      <div className="mono mt-1 text-lg text-text-primary">{formatCount(totals.requests)}</div>
                    </div>
                    <div data-ai-total="tokens" className="rounded-lg border border-[var(--border-default)] bg-surface p-2.5">
                      <div className="text-2xs uppercase tracking-wide text-text-muted">Tokens</div>
                      <div className="mono mt-1 text-lg text-text-primary">{formatTokens(totals.promptTokens + totals.completionTokens)}</div>
                      <div className="text-2xs text-text-muted">{formatTokens(totals.promptTokens)} prompt · {formatTokens(totals.completionTokens)} completion</div>
                    </div>
                    <div data-ai-total="cost" className="rounded-lg border border-[var(--border-default)] bg-surface p-2.5">
                      <div className="text-2xs uppercase tracking-wide text-text-muted">Estimated cost</div>
                      <div className="mono mt-1 text-lg text-text-primary">{formatUsd(totals.costMicroUsd, 2)}</div>
                      <div className="text-2xs text-text-muted">{formatCount(totals.pricedRequests)} priced requests · Estimated, not an invoice.</div>
                    </div>
                    <div data-ai-total="unpriced" data-tone={unpriced ? "warning" : undefined} className={`rounded-lg border p-2.5 ${unpriced ? "border-warning/40 bg-warning/5" : "border-[var(--border-default)] bg-surface"}`}>
                      <div className="text-2xs uppercase tracking-wide text-text-muted">Unpriced requests</div>
                      <div className="mono mt-1 text-lg text-text-primary">{formatCount(totals.unpricedRequests)}</div>
                      {unpriced ? (
                        <div data-ai-unpriced-warning="true" className="text-2xs text-warning">
                          {unpricedModels > 0
                            ? `${unpricedModels} ${unpricedModels === 1 ? "model needs" : "models need"} a rate`
                            : `${formatCount(totals.unpricedRequests)} unpriced ${totals.unpricedRequests === 1 ? "request" : "requests"}`}
                        </div>
                      ) : null}
                    </div>
                  </div>

                  {usage.byDay.length === 0 ? (
                    <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-4 text-sm text-text-secondary">
                      No AI usage recorded in this range.
                    </div>
                  ) : (
                    <>
                      {renderDailyChart(usage.byDay)}
                      {renderModelTable({ models: usage.byModel, prices: usage.prices, canEdit: manage.allowed, busy: pricingBusy, onEdit: openEditor })}
                      {usage.scope === "tenant" ? (
                        renderUserTable(usage.byUser)
                      ) : (
                        <p className="mt-5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-3 text-xs text-text-secondary">
                          Only your usage is shown. Tenant administrators can see per-user aggregates.
                        </p>
                      )}
                    </>
                  )}

                  {editor && manage.allowed ? (
                    <section data-ai-price-editor="true" aria-label={`Rate for ${editor.provider} ${editor.model}`} className="rounded-lg border border-[var(--border-accent)] bg-accent/5 p-3">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="text-sm font-medium text-text-primary">Rate for <span className="mono">{editor.provider} / {editor.model}</span></div>
                        <Button variant="ghost" size="sm" disabled={pricingBusy} onPress={closeEditor}>Cancel</Button>
                      </div>
                      <p className="mt-1 text-2xs leading-relaxed text-text-secondary">Rates are entered by an administrator. Costs are estimates, not an invoice.</p>
                      <p className="mt-1 text-2xs leading-relaxed text-text-muted">A model without a rate stays unpriced, never free.</p>
                      <div className="mt-2 grid gap-2 sm:grid-cols-2">
                        <label className="text-2xs text-text-muted">
                          Prompt USD per 1M tokens
                          <Input id="ai-price-prompt" autoFocus aria-label="Prompt rate USD per 1M tokens" type="number" min={0} max={2000} step={0.000001} value={promptRate} onChange={(event) => setPromptRate(dateValue(event))} className="mono mt-1 w-full" disabled={pricingBusy} />
                        </label>
                        <label className="text-2xs text-text-muted">
                          Completion USD per 1M tokens
                          <Input aria-label="Completion rate USD per 1M tokens" type="number" min={0} max={2000} step={0.000001} value={completionRate} onChange={(event) => setCompletionRate(dateValue(event))} className="mono mt-1 w-full" disabled={pricingBusy} />
                        </label>
                      </div>
                      {editorError ? <p role="alert" className="mt-2 text-xs text-danger">{editorError}</p> : null}
                      <div className="mt-2 flex flex-wrap justify-end gap-2">
                        {editorPrice ? <Button variant="danger" size="sm" disabled={pricingBusy} onPress={() => void removeRate()}>Remove</Button> : null}
                        <Button variant="primary" size="sm" disabled={pricingBusy} onPress={() => void saveRate()}>Save</Button>
                      </div>
                    </section>
                  ) : null}

                  <p className="border-t border-[var(--border-default)] pt-3 text-2xs leading-relaxed text-text-muted">
                    UTC days · Requests counted from this release onward · Aggregate only — no prompt, answer, or transcript content.
                  </p>
                </>
              ) : null}
            </div>
          </Modal.Body>
          <Modal.Footer className="border-t border-[var(--border-default)] pt-3">
            <div className="flex w-full justify-end">
              <Button variant="secondary" size="sm" aria-label="Close usage dashboard" disabled={pricingBusy} onPress={closeDashboard}>Close</Button>
            </div>
          </Modal.Footer>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
