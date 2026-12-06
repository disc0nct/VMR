"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import {
  AlertTriangle,
  Activity,
  ArrowLeft,
  Bot,
  Check,
  ChevronDown,
  Copy,
  Download,
  History,
  MessageSquarePlus,
  RotateCcw,
  Send,
  Settings2,
  Sparkles,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { Card, Chip, Kbd, Label, ScrollShadow, Surface, Switch, TextArea, TextField, Toolbar } from "@heroui/react";
import { useAuth, type AuthUser } from "./auth";
import { useRole } from "./rbac";
import { useAiActionRegistry, usePageContext, useSetAiActionChipsEnabled } from "./page-context";
import { fetchApi, fetchNoContent, API_CONTRACT_ERROR_CODE } from "./api";
import { Button, EmptyState, Skeleton } from "./ui";
import { AiMarkdown } from "./ai-markdown";
import { useAiChat } from "../lib/use-ai-chat";
import { useLatestRequest } from "../lib/latest-request";
import {
  AI_CONFIG_CHANGED_EVENT,
  AI_OPEN_EVENT,
  isAiConfig,
  isAiContextPreview,
  isAiTerminalThreadErrorCode,
  isAiThreadDetail,
  isAiThreadMetadata,
  isAiThreadPage,
  type AiConfig,
  type AiContextPolicy,
  type AiContextPreview,
  type AiGroundingLink,
  type AiMeta,
  type AiThreadDetail,
  type AiThreadMetadata,
} from "../lib/ai-types";
import type { AiChatMessage } from "../lib/use-ai-chat";
import { AiSettingsModal } from "./ai-settings-modal";

type PointerType = "finding" | "device" | "page";

const QUICK_STARTS: Record<PointerType | "none", readonly [string, string, string]> = {
  finding: [
    "Summarize this finding",
    "Explain the remediation options",
    "What should I verify before closing this?",
  ],
  device: [
    "Summarize this device",
    "Explain patch priorities",
    "What should I check before remediation?",
  ],
  page: [
    "Summarize this page",
    "What stands out here?",
    "What should I do next?",
  ],
  none: [
    "What can you help with?",
    "How do I triage a finding?",
    "Explain the remediation workflow",
  ],
};

const POLICY_LABEL: Record<AiContextPolicy, string> = {
  off: "Off",
  metadata_only: "Metadata only",
  full: "Full",
};

const POLICY_DETAIL: Record<AiContextPolicy, string> = {
  off: "No record or page context is sent.",
  metadata_only: "CVE, package, and risk metadata for the selected record, plus page summaries.",
  full: "Curated record and page context, never raw evidence or command output.",
};

const PREVIEW_DEBOUNCE_MS = 250;

const GROUNDING_KIND_LABEL: Record<AiGroundingLink["kind"], string> = {
  finding: "Finding",
  device: "Device",
  evidence: "Evidence",
  task: "Task",
  page: "Page",
};

const PREVIEW_FIELD_GROUPS: Record<string, string> = {
  evidence: "Evidence fields",
  remediationTasks: "Remediation task fields",
  findings: "Finding fields",
  device: "Device fields",
};

const PREVIEW_FIELD_GROUP_ORDER = ["record", "evidence", "remediationTasks", "findings", "device"] as const;

function previewFieldGroups(preview: AiContextPreview): { key: string; label: string; fields: string[] }[] {
  const primary = preview.pointer.type === "finding" ? "Finding fields" : preview.pointer.type === "page" ? "Page fields" : "Device fields";
  const groups = new Map<string, { label: string; fields: string[] }>();
  for (const field of preview.fields) {
    const head = field.split(".")[0];
    const key = PREVIEW_FIELD_GROUPS[head] ? head : "record";
    let group = groups.get(key);
    if (!group) {
      group = { label: key === "record" ? primary : PREVIEW_FIELD_GROUPS[key]!, fields: [] };
      groups.set(key, group);
    }
    group.fields.push(field);
  }
  const rank = (key: string): number => {
    const index = PREVIEW_FIELD_GROUP_ORDER.indexOf(key as typeof PREVIEW_FIELD_GROUP_ORDER[number]);
    return index === -1 ? PREVIEW_FIELD_GROUP_ORDER.length : index;
  };
  return [...groups.entries()]
    .sort(([left], [right]) => rank(left) - rank(right))
    .map(([key, group]) => ({ key, ...group }));
}

function escapeMarkdownText(value: string): string {
  return value.replace(/[\\[\]]/g, "\\$&");
}

function escapeMarkdownHref(value: string): string {
  return value.replace(/[\s()]/g, (character) => encodeURIComponent(character));
}

function groundingMarkdown(links: AiGroundingLink[]): string {
  return links
    .map((link) => `[${GROUNDING_KIND_LABEL[link.kind]}: ${escapeMarkdownText(link.label)}](${escapeMarkdownHref(link.href)})`)
    .join(" · ");
}

/** Plain anchors rendered from a server manifest; never inferred from model text. */
function groundingLinks(links: AiGroundingLink[], keyPrefix: string) {
  return links.map((link) => (
    <a
      key={`${keyPrefix}-${link.kind}-${link.id}`}
      href={link.href}
      target="_blank"
      rel="noreferrer"
      data-ai-grounding-kind={link.kind}
      className="min-w-0 break-words underline decoration-[var(--border-default)] underline-offset-2 hover:text-text-primary"
    >
      <span className="text-text-muted">{GROUNDING_KIND_LABEL[link.kind]}:</span> {link.label}
    </a>
  ));
}

const FOCUSABLE_SELECTOR = [
  "button:not([disabled])",
  "a[href]",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(",");

/**
 * True when focus must be pulled back into the assistant sheet. A topmost
 * external dialog (AI Settings, action-chip modals) owns focus while open, so
 * its fields and close-return target must not be stolen by the sheet guard.
 */
export function shouldContainAssistantFocus(
  panel: HTMLElement | null,
  target: EventTarget | null,
): boolean {
  if (!panel) return false;
  const node = target as Node | null;
  if (node && panel.contains(node)) return false;
  const element = target as Element | null;
  if (!element || typeof element.closest !== "function") return true;
  const dialog = element.closest('[role="dialog"]');
  if (!dialog || dialog === panel || panel.contains(dialog)) return true;
  const external = Array.from(document.querySelectorAll<HTMLElement>('[role="dialog"]'))
    .filter((candidate) =>
      candidate !== panel &&
      !panel.contains(candidate) &&
      candidate.getAttribute("aria-hidden") !== "true",
    );
  const topmost = external.at(-1);
  // A dialog that is not the topmost one does not own focus; a portal the test
  // host cannot enumerate is treated as external rather than stolen.
  return topmost !== undefined && topmost !== dialog;
}

function trapMobileTab(event: React.KeyboardEvent<HTMLElement>): void {
  if (event.key !== "Tab") return;
  const root = event.currentTarget as HTMLElement;
  const controls = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR))
    .filter((control) => control.tabIndex !== -1 && control.getAttribute("aria-hidden") !== "true");
  if (controls.length === 0) return;
  const first = controls[0];
  const last = controls[controls.length - 1];
  const active = document.activeElement as HTMLElement | null;
  if (event.shiftKey && (active === first || !root.contains(active))) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && (active === last || !root.contains(active))) {
    event.preventDefault();
    first.focus();
  }
}

function contractError(message: string): Error {
  return Object.assign(new Error(message), { code: API_CONTRACT_ERROR_CODE });
}

function sourceName(source: "user" | "tenant" | "env"): string {
  return source === "user" ? "personal" : source === "tenant" ? "team" : "environment";
}

function pointerNoun(type: PointerType): string {
  return type === "finding" ? "this finding" : type === "page" ? "this page" : "this device";
}

function typeLabel(type: PointerType): string {
  return type === "finding" ? "Finding" : type === "page" ? "Page" : "Device";
}

function providerLine(provider: { provider: string; model: string } | null): string {
  return provider ? `${provider.provider} / ${provider.model}` : "No provider configured";
}

function pointerLine(pointer: { type: PointerType; id: string; label?: string } | null): string {
  return pointer ? `${typeLabel(pointer.type)} · ${pointer.label ?? pointer.id}` : "No page context";
}

function isTerminalThreadError(error: { code: string } | null, savedThread: boolean): boolean {
  return savedThread && error !== null && isAiTerminalThreadErrorCode(error.code);
}

export function savedThreadErrorMessage(
  error: { code: string; message: string },
  savedThread: boolean,
): string {
  if (!savedThread) return error.message;
  if (error.code === "AI_THREAD_TURN_IN_PROGRESS") {
    return "A turn is already in progress for this saved conversation.";
  }
  if (error.code === "AI_THREAD_TURN_STATE") {
    return "That saved turn can no longer be retried.";
  }
  if (error.code === "AI_THREAD_LIMIT") {
    return "This saved conversation has reached its 500-message limit.";
  }
  return error.message;
}

function formatThreadDate(value: string): string {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : "Unknown date";
}

function threadMessageCount(count: number): string {
  return count === 1 ? "1 message" : `${count} messages`;
}

/** Preserve stored text and manifests exactly; never re-resolve a historical pointer. */
function storedChatMessages(thread: AiThreadDetail): AiChatMessage[] {
  return thread.messages.map((message) => {
    if (message.role === "user") return { role: "user", text: message.text };
    const hasProvenance = message.provider !== null && message.model !== null &&
      message.source !== null && message.contextPolicy !== null;
    const meta: AiMeta | undefined = hasProvenance ? {
      provider: message.provider!,
      model: message.model!,
      source: message.source!,
      contextPolicy: message.contextPolicy!,
      context: message.contextType !== null && message.contextId !== null
        ? { type: message.contextType, id: message.contextId, label: message.contextLabel ?? message.contextId }
        : null,
      contextPreview: message.contextPreview,
      requestId: message.id,
    } : undefined;
    return {
      role: "assistant",
      text: message.text,
      ...(meta ? { meta } : {}),
      contextPreview: message.contextPreview,
    };
  });
}

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

/** Windows-safe timestamped transcript name. Colons are invalid on Windows. */
export function transcriptFilename(now: Date): string {
  const stamp = [
    now.getFullYear(),
    pad2(now.getMonth() + 1),
    pad2(now.getDate()),
    "-",
    pad2(now.getHours()),
    pad2(now.getMinutes()),
    pad2(now.getSeconds()),
  ].join("");
  return `vmr-ai-transcript-${stamp}.md`;
}

/** Copy with the existing console's deliberate async-clipboard-first fallback. */
async function copyText(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && typeof navigator.clipboard?.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to the legacy path (non-secure contexts / denied permission).
  }
  try {
    if (typeof document === "undefined") return false;
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const copied = typeof document.execCommand === "function" ? document.execCommand("copy") : false;
    area.remove();
    return copied;
  } catch {
    return false;
  }
}

function downloadText(filename: string, text: string): boolean {
  let url: string | null = null;
  try {
    const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
    url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    try {
      anchor.click();
    } finally {
      anchor.remove();
    }
    return true;
  } catch {
    return false;
  } finally {
    if (url !== null) {
      const created = url;
      setTimeout(() => URL.revokeObjectURL(created), 0);
    }
  }
}

/** Stable identity for the session boundary, including legacy users without an id. */
export function aiAssistantOwnerKey(user: AuthUser | null): string {
  if (!user) return "signed-out";
  return [user.tenantId ?? "", user.id ?? "", user.email.trim().toLowerCase(), user.role].join("\u001f");
}

/** Persistent layout-level assistant, remounted synchronously when the owner changes. */
export function AiAssistant() {
  const { user } = useAuth();
  return <AiAssistantSession key={aiAssistantOwnerKey(user)} user={user} />;
}

/** The session-owned assistant state. A key change discards transcript/config/draft/open before paint. */
export function AiAssistantSession({ user }: { user: AuthUser | null }) {
  const pathname = usePathname();
  const router = useRouter();
  const { can } = useRole();
  const permitted = !!user && pathname !== "/login" && can("use_ai_assistant");
  const pointer = usePageContext();
  const chat = useAiChat();
  const latestConfig = useLatestRequest();
  const previewLatest = useLatestRequest();
  const historyLatest = useLatestRequest();
  const threadLatest = useLatestRequest();
  const [config, setConfig] = useState<AiConfig | null>(null);
  const [configState, setConfigState] = useState<"idle" | "loading" | "ok" | "failed">("idle");
  const [preview, setPreview] = useState<AiContextPreview | null>(null);
  const [previewState, setPreviewState] = useState<"idle" | "loading" | "ok" | "failed">("idle");
  // The pointer the current/last read was ISSUED for. Comparing the manifest
  // against this, rather than only against the live pointer, separates two
  // different states: a stale read after navigation (a fresh read is pending)
  // and a completed read whose manifest names another record (a real defect).
  const [previewRequestedFor, setPreviewRequestedFor] = useState<{ type: PointerType; id: string } | null>(null);
  const [open, setOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [contextOpen, setContextOpen] = useState(false);
  const [draft, setDraft] = useState("");
  const [mobile, setMobile] = useState(false);
  const [pendingOpen, setPendingOpen] = useState(false);
  const [copyFeedback, setCopyFeedback] = useState<{ id: string; ok: boolean } | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyState, setHistoryState] = useState<"idle" | "loading" | "ok" | "failed">("idle");
  const [threads, setThreads] = useState<AiThreadMetadata[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [openingThreadId, setOpeningThreadId] = useState<string | null>(null);
  const [historyError, setHistoryError] = useState("");
  const [openError, setOpenError] = useState("");
  const [deleteCandidate, setDeleteCandidate] = useState<AiThreadMetadata | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState("");
  const [activeThreadId, setActiveThreadId] = useState<string | null>(null);
  const [threadTruncation, setThreadTruncation] = useState<{ hidden: number } | null>(null);
  const [saveConversation, setSaveConversation] = useState(false);
  const [creatingThread, setCreatingThread] = useState(false);
  const [cleaningUpCreatedThread, setCleaningUpCreatedThread] = useState(false);
  const [saveError, setSaveError] = useState("");
  const transcriptRef = useRef<HTMLDivElement>(null);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const creatingThreadRef = useRef(false);
  const cleaningUpCreatedThreadRef = useRef(false);
  const deletingRef = useRef(false);
  const pendingHistoryAssociationClear = useRef(false);
  const [savedErrorThreadId, setSavedErrorThreadId] = useState<string | null>(null);

  const loadConfig = useCallback(async (): Promise<void> => {
    if (!permitted) {
      setConfig(null);
      setConfigState("idle");
      return;
    }
    const request = latestConfig.begin();
    // A refresh after saving credentials must not unmount the open Modal.
    setConfigState((current) => current === "ok" ? "ok" : "loading");
    try {
      const body: unknown = await fetchApi("/ai/config");
      if (!latestConfig.isCurrent(request.ticket)) return;
      if (!isAiConfig(body)) throw contractError("The AI configuration response did not match the server contract.");
      setConfig(body);
      setConfigState("ok");
    } catch {
      if (!latestConfig.isCurrent(request.ticket)) return;
      setConfig(null);
      setConfigState("failed");
      // Fail closed; the Settings surface offers the actionable retry.
    } finally {
      latestConfig.settle(request.ticket);
    }
  }, [permitted, latestConfig]);

  useEffect(() => { void loadConfig(); }, [loadConfig]);
  useEffect(() => {
    if (!permitted) return;
    const refresh = () => { void loadConfig(); };
    window.addEventListener(AI_CONFIG_CHANGED_EVENT, refresh);
    return () => window.removeEventListener(AI_CONFIG_CHANGED_EVENT, refresh);
  }, [permitted, loadConfig]);

  useEffect(() => () => {
    if (copyTimer.current !== null) clearTimeout(copyTimer.current);
  }, []);

  const clearConversation = chat.clear;
  const stopConversation = chat.stop;
  const hydrateConversation = chat.hydrate;

  const loadHistory = useCallback(async (cursor?: string): Promise<void> => {
    const request = historyLatest.begin();
    setHistoryError("");
    if (cursor) setLoadingMore(true);
    else {
      setHistoryState("loading");
      setThreads([]);
      setNextCursor(null);
    }
    try {
      const body: unknown = await fetchApi(
        cursor ? `/ai/threads?cursor=${encodeURIComponent(cursor)}` : "/ai/threads",
        { signal: request.signal },
      );
      if (!historyLatest.isCurrent(request.ticket)) return;
      if (!isAiThreadPage(body)) throw contractError("The conversation history response did not match the server contract.");
      setThreads((current) => {
        if (!cursor) return body.threads;
        const seen = new Set(current.map((thread) => thread.id));
        return [...current, ...body.threads.filter((thread) => !seen.has(thread.id))];
      });
      setNextCursor(body.nextCursor);
      setHistoryState("ok");
    } catch {
      if (!historyLatest.isCurrent(request.ticket)) return;
      setHistoryError("Conversation history could not be loaded.");
      if (!cursor) {
        setThreads([]);
        setNextCursor(null);
        setHistoryState("failed");
      }
    } finally {
      if (historyLatest.isCurrent(request.ticket)) {
        setLoadingMore(false);
        historyLatest.settle(request.ticket);
      }
    }
  }, [historyLatest]);

  const openThread = useCallback(async (thread: Pick<AiThreadMetadata, "id">): Promise<void> => {
    if (cleaningUpCreatedThreadRef.current) return;
    const request = threadLatest.begin();
    setOpeningThreadId(thread.id);
    setOpenError("");
    try {
      const body: unknown = await fetchApi(`/ai/threads/${encodeURIComponent(thread.id)}`, { signal: request.signal });
      if (!threadLatest.isCurrent(request.ticket)) return;
      const detail = body && typeof body === "object" && !Array.isArray(body)
        ? (body as { thread?: unknown }).thread
        : undefined;
      if (!isAiThreadDetail(detail)) throw contractError("The saved conversation did not match the server contract.");
      hydrateConversation(storedChatMessages(detail));
      const hidden = Math.max(0, detail.messageCount - detail.messages.length);
      setThreadTruncation(hidden > 0 ? { hidden } : null);
      setActiveThreadId(detail.id);
      setSavedErrorThreadId(detail.id);
      setSaveConversation(true);
      setSaveError("");
      setDraft("");
      setHistoryOpen(false);
      setDeleteCandidate(null);
      requestAnimationFrame(() => document.getElementById("ai-composer")?.focus());
    } catch {
      if (!threadLatest.isCurrent(request.ticket)) return;
      setOpenError("This conversation could not be opened.");
    } finally {
      if (threadLatest.isCurrent(request.ticket)) {
        setOpeningThreadId(null);
        threadLatest.settle(request.ticket);
      }
    }
  }, [hydrateConversation, threadLatest]);

  function reopenActiveThread(): void {
    if (cleaningUpCreatedThreadRef.current) return;
    const threadId = activeThreadId ?? savedErrorThreadId;
    if (threadId) void openThread({ id: threadId });
  }

  const cancelPendingThreadRead = useCallback((): void => {
    const invalidator = threadLatest.begin();
    threadLatest.settle(invalidator.ticket);
    setOpeningThreadId(null);
  }, [threadLatest]);

  /** The one transition out of History. Every caller cancels a pending detail first. */
  const leaveHistory = useCallback((focusComposer = false): void => {
    cancelPendingThreadRead();
    setHistoryOpen(false);
    setDeleteCandidate(null);
    setOpenError("");
    if (focusComposer) {
      requestAnimationFrame(() => document.getElementById("ai-composer")?.focus());
    }
  }, [cancelPendingThreadRead]);

  function openHistory(): void {
    if (cleaningUpCreatedThreadRef.current) return;
    cancelPendingThreadRead();
    setHistoryOpen(true);
    setOpenError("");
    setDeleteCandidate(null);
    setDeleteError("");
    void loadHistory();
  }

  function closeHistory(): void {
    leaveHistory(true);
  }

  useEffect(() => {
    if (config?.features.historyEnabled !== false) return;
    leaveHistory();
    setSaveConversation(false);
    setSaveError("");
    if (activeThreadId !== null && (chat.status === "sending" || chat.status === "streaming")) {
      // The backend may commit this turn. Do not manufacture a "not saved"
      // answer while it is live; clear the now-disabled association on settle.
      pendingHistoryAssociationClear.current = true;
      return;
    }
    pendingHistoryAssociationClear.current = false;
    setActiveThreadId(null);
    if (chat.status !== "error") setSavedErrorThreadId(null);
  }, [activeThreadId, chat.status, config?.features.historyEnabled, leaveHistory]);

  useEffect(() => {
    if (!pendingHistoryAssociationClear.current) return;
    if (chat.status === "sending" || chat.status === "streaming") return;
    pendingHistoryAssociationClear.current = false;
    setActiveThreadId(null);
    if (chat.status !== "error") setSavedErrorThreadId(null);
  }, [chat.status]);

  useEffect(() => {
    if (!open || !historyOpen) return;
    const frame = requestAnimationFrame(() => document.getElementById("ai-history-back")?.focus());
    return () => cancelAnimationFrame(frame);
  }, [open, historyOpen]);

  useEffect(() => {
    const media = window.matchMedia("(max-width: 1023px)");
    const update = () => setMobile(media.matches);
    update();
    media.addEventListener?.("change", update);
    return () => media.removeEventListener?.("change", update);
  }, []);

  useEffect(() => {
    if (!open || !mobile) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const panel = document.getElementById("ai-assistant-panel");
    // A closing external dialog can return focus to a background trigger in the
    // same task the sheet guard redirects it, which re-fires focusin. Without
    // this brake the two owners recursively call focus() until the stack dies.
    // One deferred correction then wins the hand-off without recursion, so the
    // modal still owns focus after the outside dialog has finished restoring it.
    let redirecting = false;
    let settleTimer: ReturnType<typeof setTimeout> | null = null;
    const focusFirst = () => {
      const first = panel?.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
      if (first) first.focus();
      else panel?.focus();
    };
    const keepFocusInside = (event: FocusEvent) => {
      if (redirecting) return;
      if (!shouldContainAssistantFocus(panel, event.target)) return;
      redirecting = true;
      try {
        focusFirst();
      } finally {
        if (settleTimer !== null) clearTimeout(settleTimer);
        settleTimer = setTimeout(() => {
          settleTimer = null;
          redirecting = false;
          if (panel && !panel.contains(document.activeElement)) focusFirst();
        }, 0);
      }
    };
    document.addEventListener("focusin", keepFocusInside, true);
    return () => {
      if (settleTimer !== null) clearTimeout(settleTimer);
      document.body.style.overflow = previous;
      document.removeEventListener("focusin", keepFocusInside, true);
    };
  }, [open, mobile]);

  const visible = permitted && configState === "ok" && !!config &&
    config.enabled && !config.operatorDisabled && config.features.assistantEnabled;
  const chipsEnabled = visible && config?.features.actionChipsEnabled === true;
  const historyEnabled = config?.features.historyEnabled === true;
  const { actions, run: runAction } = useAiActionRegistry();
  useSetAiActionChipsEnabled(chipsEnabled);
  useEffect(() => {
    if (!permitted) return;
    const openAssistant = () => {
      if (visible) {
        setOpen(true);
        requestAnimationFrame(() => document.getElementById("ai-composer")?.focus());
      } else {
        setPendingOpen(true);
      }
    };
    window.addEventListener(AI_OPEN_EVENT, openAssistant);
    return () => window.removeEventListener(AI_OPEN_EVENT, openAssistant);
  }, [permitted, visible]);
  useEffect(() => {
    if (!visible || !pendingOpen) return;
    setPendingOpen(false);
    setOpen(true);
  }, [visible, pendingOpen]);
  useEffect(() => {
    if (visible) return;
    leaveHistory();
    setOpen(false);
    setSettingsOpen(false);
    stopConversation();
  }, [visible, leaveHistory, stopConversation]);

  useEffect(() => {
    if (!open) return;
    document.getElementById("ai-composer")?.focus();
    const root = document.documentElement;
    const updateHeight = () => {
      const viewport = typeof window !== "undefined" ? window.visualViewport : undefined;
      const height = viewport?.height ?? (typeof window !== "undefined" ? window.innerHeight : undefined);
      if (typeof height !== "number" || !Number.isFinite(height) || height <= 0) return;
      if (typeof root.style?.setProperty === "function") root.style.setProperty("--visual-viewport-height", `${Math.round(height)}px`);
      else (root.style as unknown as Record<string, string>)["--visual-viewport-height"] = `${Math.round(height)}px`;
    };
    updateHeight();
    const viewport = typeof window !== "undefined" ? window.visualViewport : undefined;
    viewport?.addEventListener("resize", updateHeight);
    window.addEventListener("resize", updateHeight);
    return () => {
      viewport?.removeEventListener("resize", updateHeight);
      window.removeEventListener("resize", updateHeight);
      root.style?.removeProperty?.("--visual-viewport-height");
    };
  }, [open]);

  useEffect(() => {
    const container = transcriptRef.current;
    if (!open || !container) return;
    // The empty state is a prompt, not a thread. Scrolling it to the bottom
    // clips the top of the card on the short desktop panel.
    if (chat.messages.length === 0) {
      container.scrollTop = 0;
      return;
    }
    // On completion, align the latest assistant card's top (identity,
    // provider/model, Copy, start of the text) instead of the absolute bottom.
    // At 730 px a tall answer otherwise leaves its header above the viewport.
    if (chat.status === "done") {
      const assistants = container.querySelectorAll<HTMLElement>('[data-message-role="assistant"]');
      const latest = assistants[assistants.length - 1];
      if (latest && typeof latest.getBoundingClientRect === "function") {
        const containerTop = container.getBoundingClientRect().top;
        const latestTop = latest.getBoundingClientRect().top;
        const offset = latestTop - containerTop;
        if (offset < 0 || offset > 24) {
          container.scrollTop = Math.max(0, container.scrollTop + offset - 8);
        }
        return;
      }
    }
    container.scrollTop = container.scrollHeight;
  }, [open, chat.messages, chat.status]);

  function closePanel(): void {
    leaveHistory();
    setOpen(false);
    // The FAB is visibility:hidden while the panel is open. Wait for React's
    // committed render before asking the browser to focus it.
    requestAnimationFrame(() => document.getElementById("ai-assistant-fab")?.focus());
  }

  async function cleanupEmptyCreatedThread(threadId: string): Promise<void> {
    // Synchronous lock: a Retry or new send must not target this thread between
    // the failed turn and the conditional delete's verdict.
    cleaningUpCreatedThreadRef.current = true;
    setCleaningUpCreatedThread(true);
    try {
      try {
        await fetchNoContent(`/ai/threads/${encodeURIComponent(threadId)}?ifEmpty=1`, { method: "DELETE" });
      } catch {
        // 409 means a reservation exists; any other failure is also
        // non-destructive. Preserve the original chat error and leave the
        // thread for Retry/Reopen.
        return;
      }
      setThreads((current) => current.filter((thread) => thread.id !== threadId));
      setActiveThreadId((current) => current === threadId ? null : current);
      setSavedErrorThreadId((current) => current === threadId ? null : current);
    } finally {
      cleaningUpCreatedThreadRef.current = false;
      setCleaningUpCreatedThread(false);
    }
  }

  async function send(text: string, options?: { appendUser?: boolean }): Promise<void> {
    const message = text.trim();
    if (!message || chat.status === "sending" || chat.status === "streaming" || creatingThreadRef.current || cleaningUpCreatedThreadRef.current) return;
    setSaveError("");
    let threadId = saveConversation && config?.features.historyEnabled === true ? activeThreadId : null;
    let createdHere: string | null = null;
    if (saveConversation && config?.features.historyEnabled === true && threadId === null) {
      creatingThreadRef.current = true;
      setCreatingThread(true);
      try {
        const body: unknown = await fetchApi("/ai/threads", { method: "POST", json: { firstPrompt: message } });
        const created = body && typeof body === "object" && !Array.isArray(body)
          ? (body as { thread?: unknown }).thread
          : undefined;
        if (!isAiThreadMetadata(created)) throw contractError("The saved conversation did not match the server contract.");
        threadId = created.id;
        createdHere = created.id;
        setActiveThreadId(created.id);
        setSavedErrorThreadId(created.id);
        setThreadTruncation(null);
        setSaveConversation(true);
        setThreads((current) => [created, ...current.filter((thread) => thread.id !== created.id)]);
      } catch {
        setSaveError("The conversation could not be saved. Your draft is still here; nothing was sent.");
        return;
      } finally {
        creatingThreadRef.current = false;
        setCreatingThread(false);
      }
    }
    if (!threadId) setSavedErrorThreadId(null);
    setDraft("");
    const completed = await chat.send(message, {
      ...(threadId ? { threadId } : {}),
      appendUser: options?.appendUser !== false,
    });
    if (!completed && createdHere) await cleanupEmptyCreatedThread(createdHere);
  }

  function retryLocalConversation(): void {
    if (cleaningUpCreatedThreadRef.current) return;
    setSavedErrorThreadId(null);
    void chat.retry();
  }

  function newChat(): void {
    if (cleaningUpCreatedThreadRef.current) return;
    leaveHistory();
    clearConversation();
    setActiveThreadId(null);
    setSavedErrorThreadId(null);
    setThreadTruncation(null);
    setSaveError("");
    setDraft("");
    requestAnimationFrame(() => document.getElementById("ai-composer")?.focus());
  }

  async function confirmDelete(): Promise<void> {
    if (!deleteCandidate || deletingRef.current) return;
    const target = deleteCandidate;
    deletingRef.current = true;
    setDeleting(true);
    setDeleteError("");
    try {
      await fetchNoContent(`/ai/threads/${encodeURIComponent(target.id)}`, { method: "DELETE" });
      setThreads((current) => current.filter((thread) => thread.id !== target.id));
      if (activeThreadId === target.id) {
        clearConversation();
        setActiveThreadId(null);
        setSavedErrorThreadId(null);
        setThreadTruncation(null);
        setSaveConversation(false);
        setSaveError("");
        setDraft("");
        setHistoryOpen(false);
        requestAnimationFrame(() => document.getElementById("ai-composer")?.focus());
      } else {
        // The deleted row may BE the keyset cursor. Reload page one instead of
        // handing a now-deleted cursor to the next Load more request.
        void loadHistory();
      }
      setDeleteCandidate(null);
    } catch {
      setDeleteError("This conversation could not be deleted. Try again.");
    } finally {
      deletingRef.current = false;
      setDeleting(false);
    }
  }

  function flashCopy(id: string, ok: boolean): void {
    if (copyTimer.current !== null) clearTimeout(copyTimer.current);
    setCopyFeedback({ id, ok });
    copyTimer.current = setTimeout(() => setCopyFeedback(null), 2_000);
  }

  async function copyAnswer(id: string, text: string): Promise<void> {
    flashCopy(id, await copyText(text));
  }

  async function copyTranscript(text: string): Promise<void> {
    flashCopy("transcript", await copyText(text));
  }

  function openUsage(): void {
    leaveHistory();
    setOpen(false);
    if (pathname === "/settings") {
      // Same-page deep links do not remount Settings. Updating the hash fires
      // its hashchange listener; the direct scroll also handles the case where
      // the hash is already #ai-assistant and no hashchange is emitted.
      window.location.hash = "ai-assistant";
      requestAnimationFrame(() => {
        const target = document.getElementById("ai-assistant");
        if (!target) return;
        if (typeof target.scrollIntoView === "function") target.scrollIntoView({ behavior: "auto", block: "start" });
        target.focus?.({ preventScroll: true });
      });
      return;
    }
    router.push("/settings#ai-assistant");
  }

  const configured = !!config?.resolvedProvider;
  const configuredContextPolicy: AiContextPolicy = config?.features.contextEnabled ? config.contextPolicy : "off";
  const pointerType = pointer?.type;
  const pointerId = pointer?.id;

  // The manifest describes the NEXT message. Read it only when the panel is
  // open, a provider is configured, and context is actually on; pointer or
  // policy changes reset the state so an old preview can never sit under a new
  // pointer. LatestRequest is the correctness boundary: a superseded fetch
  // (or one whose timer was still pending) cannot write state.
  useEffect(() => {
    if (!open || !configured || configuredContextPolicy === "off" || !pointerType || !pointerId) {
      const invalidator = previewLatest.begin();
      previewLatest.settle(invalidator.ticket);
      setPreview(null);
      setPreviewRequestedFor(null);
      setPreviewState("idle");
      return;
    }
    setPreview(null);
    setPreviewRequestedFor({ type: pointerType, id: pointerId });
    setPreviewState("loading");
    const request = previewLatest.begin();
    const timer = setTimeout(() => {
      void (async () => {
        try {
          const body: unknown = await fetchApi(
            `/ai/context-preview?type=${encodeURIComponent(pointerType)}&id=${encodeURIComponent(pointerId)}`,
            { signal: request.signal },
          );
          if (!previewLatest.isCurrent(request.ticket)) return;
          const manifest = body && typeof body === "object" && !Array.isArray(body)
            ? (body as { preview?: unknown }).preview
            : undefined;
          if (!isAiContextPreview(manifest)) throw contractError("The AI context preview did not match the server contract.");
          setPreview(manifest);
          setPreviewState("ok");
        } catch {
          if (!previewLatest.isCurrent(request.ticket)) return;
          setPreview(null);
          setPreviewState("failed");
        } finally {
          previewLatest.settle(request.ticket);
        }
      })();
    }, PREVIEW_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [open, configured, configuredContextPolicy, pointerType, pointerId, previewLatest]);

  if (!visible || !config) return null;

  const streaming = chat.status === "sending" || chat.status === "streaming";
  const busy = streaming || creatingThread || cleaningUpCreatedThread;
  // A manifest may only describe the pointer it was resolved for. Until the
  // response for the CURRENT pointer arrives, an older manifest is a stale
  // request in flight, not a failure. It becomes `failed` only when a completed
  // read's own manifest names a different pointer than the one requested.
  // Without that distinction a normal pointer change paints "Preview
  // unavailable" for one frame before the reset effect runs.
  const previewRequestedForCurrent = previewRequestedFor !== null &&
    pointerType !== undefined && pointerId !== undefined &&
    previewRequestedFor.type === pointerType && previewRequestedFor.id === pointerId;
  const previewMatchesPointer = preview !== null && previewRequestedForCurrent &&
    preview.pointer.type === pointerType && preview.pointer.id === pointerId;
  const currentPreview = previewState === "ok" && previewMatchesPointer ? preview : null;
  const shownPreviewState: "idle" | "loading" | "ok" | "failed" =
    previewState === "ok" && !previewRequestedForCurrent
      ? "loading"
      : previewState === "ok" && !previewMatchesPointer
        ? "failed"
        : previewState;
  const displayedPolicy = currentPreview?.policy ?? configuredContextPolicy;
  // The capsule and disclosure describe the NEXT message, so they follow the
  // current config. Answers carry their own per-turn AiMeta for history.
  const currentProvider = config.resolvedProvider;
  const contextLabel = pointer ? pointer.label ?? pointer.id : null;
  const hasContent = chat.messages.length > 0 || draft.trim().length > 0;
  const lastMessage = chat.messages.at(-1);
  const lastCompleted = chat.status === "done" && lastMessage?.role === "assistant";
  const showSavedRetry = activeThreadId !== null && !busy && chat.status !== "error" &&
    (lastMessage?.role === "user" || (chat.persisted === false && !lastCompleted));
  const lastPrompt = [...chat.messages].reverse().find((message) => message.role === "user")?.text ?? "";
  // Disabling history mid-thread keeps the local transcript, so hidden + live
  // remains the same truthful total while the notice is shown.
  const threadMessageTotal = threadTruncation ? threadTruncation.hidden + chat.messages.length : 0;
  const showThreadTruncation = threadTruncation !== null && chat.messages.length < threadMessageTotal;
  const quickStarts = QUICK_STARTS[pointer?.type ?? "none"];
  const suggestedNext = quickStarts.slice(1);
  const pointerText = pointerLine(pointer);
  const providerText = providerLine(currentProvider);
  const messageCountLabel = chat.messages.length === 1 ? "1 message" : `${chat.messages.length} messages`;
  const statusText = chat.status === "sending"
    ? "Sending…"
    : chat.status === "streaming"
      ? "Generating…"
      : chat.status === "done"
        ? "Answer complete"
        : chat.status === "error"
          ? "Answer failed"
          : chat.messages.length > 0
            ? "Ready"
            : "";
  const savedThreadActionId = activeThreadId ?? savedErrorThreadId;
  const savedThreadContext = savedThreadActionId !== null || chat.threadMode !== null;
  const savedThreadError = savedThreadContext && chat.status === "error";
  const terminalThreadError = isTerminalThreadError(chat.error, savedThreadContext);
  const errorMessage = chat.error
    ? savedThreadErrorMessage(chat.error, savedThreadContext)
    : "";
  const saveStateText = !historyEnabled
    ? ""
    : creatingThread
      ? "Saving…"
      : savedThreadContext
        ? savedThreadError
          ? chat.threadMode === "regenerate"
            ? chat.persisted === false
              ? "Previous answer kept — it was not saved."
              : "Saved — previous answer was kept."
            : chat.threadMode === "retry"
              ? terminalThreadError
                ? "Retry was refused — the saved conversation was not changed."
                : "Not saved — the last turn failed."
              : terminalThreadError
                ? "The saved conversation was not changed."
                : "Not saved — the last turn failed."
          : chat.persisted === false
            ? "Not saved — the last answer is only in this tab."
            : chat.persisted === true
              ? "Saved"
              : "Saved conversation"
        : saveConversation
          ? "Not saved yet — the first send will create this thread."
          : "Not saved — this conversation stays in this tab.";

  function buildTranscript(): string {
    const lines = [
      "# Ask AI transcript",
      "",
      `- Date: ${new Date().toISOString()}`,
      `- Page: ${pathname}`,
      `- Next message context: ${pointerText} (${POLICY_LABEL[displayedPolicy]})`,
      `- Next message provider: ${providerText}${currentProvider ? ` (${sourceName(currentProvider.source)} key)` : ""}`,
      "",
    ];
    for (const message of chat.messages) {
      if (message.role === "user") {
        lines.push("## You", "", message.text, "");
        continue;
      }
      const stamp = message.meta;
      const preview = stamp?.contextPreview ?? message.contextPreview ?? null;
      if (!stamp) {
        lines.push("## AI", "");
        if (preview && preview.grounding.length > 0) {
          const approximate = preview.truncated ? " (approximate — context was truncated)" : "";
          lines.push(`- Grounded in: ${groundingMarkdown(preview.grounding)}${approximate}`);
        } else if (preview?.truncated) {
          lines.push("- Grounded in: none (approximate — context was truncated)");
        }
        lines.push("", message.text, "");
        continue;
      }
      lines.push(`## AI — ${providerLine(stamp)} (${sourceName(stamp.source)} key)`, "");
      const context = stamp.context
        ? `${typeLabel(stamp.context.type)} · ${stamp.context.label}`
        : "No page context";
      lines.push(`- Context: ${context} (${POLICY_LABEL[stamp.contextPolicy]})`);
      if (preview && preview.grounding.length > 0) {
        const approximate = preview.truncated ? " (approximate — context was truncated)" : "";
        lines.push(`- Grounded in: ${groundingMarkdown(preview.grounding)}${approximate}`);
      } else if (preview?.truncated) {
        lines.push("- Grounded in: none (approximate — context was truncated)");
      }
      lines.push("", message.text, "");
    }
    return `${lines.join("\n").trimEnd()}\n`;
  }

  function downloadTranscript(): void {
    flashCopy("download", downloadText(transcriptFilename(new Date()), buildTranscript()));
  }

  function feedbackLabel(id: string): string | null {
    if (!copyFeedback || copyFeedback.id !== id) return null;
    if (id === "download") return copyFeedback.ok ? "Downloaded" : "Download failed";
    return copyFeedback.ok ? "Copied" : "Copy failed";
  }

  return (
    <>
      <Button
        id="ai-assistant-fab"
        variant="primary"
        size="sm"
        className={`fixed bottom-24 right-4 z-40 h-11 gap-2 rounded-full px-4 shadow-lg sm:right-6 ${open ? "invisible pointer-events-none" : ""}`}
        aria-label="Open AI assistant"
        aria-expanded={open}
        aria-controls="ai-assistant-panel"
        aria-hidden={open ? true : undefined}
        onPress={() => setOpen(true)}
      >
        <Sparkles size={16} aria-hidden="true" />
        Ask AI
      </Button>

      {open ? (
        <aside
          id="ai-assistant-panel"
          role="dialog"
          tabIndex={-1}
          aria-modal={mobile ? "true" : "false"}
          aria-labelledby="ai-assistant-heading"
          className="fixed inset-x-0 top-0 bottom-0 z-40 flex h-[100dvh] max-h-[var(--visual-viewport-height,100dvh)] flex-col border-[var(--border-default)] bg-surface pb-[env(safe-area-inset-bottom)] shadow-2xl lg:inset-x-auto lg:bottom-4 lg:left-auto lg:right-6 lg:top-16 lg:h-auto lg:max-h-none lg:w-[26rem] lg:rounded-2xl lg:border lg:pb-0"
          onKeyDown={(event) => {
            if (event.key === "Escape" && historyOpen && !settingsOpen) {
              event.preventDefault();
              event.stopPropagation();
              closeHistory();
              return;
            }
            if (mobile && !settingsOpen) {
              trapMobileTab(event);
              if (event.key !== "Escape") return;
            }
            if (event.key !== "Escape" || settingsOpen) return;
            event.preventDefault();
            event.stopPropagation();
            closePanel();
          }}
        >
          <header className="flex shrink-0 items-start justify-between gap-3 border-b border-[var(--border-default)] p-3 pb-2">
            <div className="flex min-w-0 flex-1 items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-accent/10 text-accent"><Bot size={18} aria-hidden="true" /></div>
              <div className="min-w-0 flex-1">
                <h2 id="ai-assistant-heading" className="display text-base font-semibold text-text-primary">Ask AI</h2>
                <div className="mt-0.5 truncate text-2xs leading-relaxed text-text-muted">Read-only guidance · server-resolved context</div>
              </div>
            </div>
            <Toolbar aria-label="Assistant actions" className="flex shrink-0 items-center gap-0.5">
              <Button variant="ghost" size="sm" isIconOnly aria-label="New chat" title="New chat" disabled={busy || !hasContent} onPress={newChat}>
                <MessageSquarePlus size={16} aria-hidden="true" />
              </Button>
              {historyEnabled ? (
                <Button variant="ghost" size="sm" isIconOnly aria-label="History" title="Conversation history" disabled={busy} onPress={openHistory}>
                  <History size={16} aria-hidden="true" />
                </Button>
              ) : null}
              <Button variant="ghost" size="sm" className="gap-1 px-2" aria-label="Usage" title="AI usage" onPress={openUsage}>
                <Activity size={14} aria-hidden="true" />
                <span className="text-2xs">Usage</span>
              </Button>
              <Button variant="ghost" size="sm" isIconOnly aria-label="AI settings" onPress={() => setSettingsOpen(true)}><Settings2 size={16} aria-hidden="true" /></Button>
              <Button variant="ghost" size="sm" isIconOnly aria-label="Close AI assistant" onPress={closePanel}><X size={16} aria-hidden="true" /></Button>
            </Toolbar>
          </header>

          {historyOpen ? (
            <div id="ai-history-panel" role="region" aria-label="Conversation history" className="min-h-0 flex-1 overflow-y-auto p-4">
              <div className="mb-4 flex items-center justify-between gap-2">
                <Button id="ai-history-back" variant="ghost" size="sm" className="gap-1 px-2" onPress={closeHistory}>
                  <ArrowLeft size={14} aria-hidden="true" />
                  Back to conversation
                </Button>
                {historyState === "ok" ? <span className="text-2xs text-text-muted">{threads.length} shown</span> : null}
              </div>
              <h3 className="text-sm font-semibold text-text-primary">Conversation history</h3>
              <p className="mt-1 text-xs leading-relaxed text-text-secondary">Only you can see these conversations. Tenant admins cannot browse them.</p>

              {openError ? (
                <div role="alert" className="mt-3 rounded-lg border border-danger/40 bg-danger/5 p-3 text-xs text-danger">{openError}</div>
              ) : null}
              {historyError ? (
                <div role="alert" className="mt-3 flex flex-wrap items-center gap-2 rounded-lg border border-danger/40 bg-danger/5 p-3 text-xs text-danger">
                  <span>{historyError}</span>
                  <Button variant="secondary" size="sm" onPress={() => void loadHistory(nextCursor ?? undefined)}>Retry history</Button>
                </div>
              ) : null}
              {deleteError ? (
                <div role="alert" className="mt-3 rounded-lg border border-danger/40 bg-danger/5 p-3 text-xs text-danger">{deleteError}</div>
              ) : null}

              {historyState === "loading" ? (
                <div role="status" className="mt-4 space-y-2">
                  <span className="sr-only">Loading conversations…</span>
                  <span className="text-xs text-text-secondary">Loading conversations…</span>
                  <Skeleton className="h-16 w-full" />
                  <Skeleton className="h-16 w-full" />
                </div>
              ) : historyState === "failed" ? null : threads.length === 0 ? (
                <Card variant="transparent" className="mt-4 gap-0 rounded-xl border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-4">
                  <div className="text-sm font-medium text-text-primary">No saved conversations yet.</div>
                  <p className="mt-1 text-xs leading-relaxed text-text-secondary">Turn on Save this conversation, then send a message to create your first thread.</p>
                </Card>
              ) : (
                <>
                  <ul aria-label="Saved conversations" className="mt-4 space-y-2">
                    {threads.map((thread) => (
                      <li key={thread.id} data-ai-thread-id={thread.id}>
                        <Card variant="transparent" className="gap-0 rounded-xl border border-[var(--border-default)] bg-surface p-2">
                        <div className="flex items-start gap-2">
                          <div className="min-w-0 flex-1">
                            <Button
                              variant="ghost"
                              size="sm"
                              className="w-full justify-start px-2 text-xs font-medium"
                              aria-label={`Resume ${thread.title}`}
                              disabled={busy || openingThreadId !== null || deleting}
                              onPress={() => void openThread(thread)}
                            >
                              <span className="w-full truncate text-left text-text-primary">{thread.title}</span>
                            </Button>
                            <div className="px-2 text-2xs text-text-muted">
                              {openingThreadId === thread.id ? "Opening…" : `${formatThreadDate(thread.updatedAt)} · ${threadMessageCount(thread.messageCount)}`}
                            </div>
                          </div>
                          <Button
                            variant="ghost"
                            size="sm"
                            isIconOnly
                            aria-label={`Delete ${thread.title}`}
                            title={`Delete ${thread.title}`}
                            disabled={busy || openingThreadId !== null || deleting}
                            onPress={() => { setDeleteCandidate(thread); setDeleteError(""); }}
                          >
                            <Trash2 size={14} aria-hidden="true" />
                          </Button>
                        </div>
                        {deleteCandidate?.id === thread.id ? (
                          <div role="alert" className="mt-2 rounded-lg border border-danger/40 bg-danger/5 p-2.5">
                            <div className="text-xs text-text-primary">Delete this conversation? This cannot be undone.</div>
                            <div className="mt-2 flex justify-end gap-2">
                              <Button variant="ghost" size="sm" disabled={deleting} onPress={() => setDeleteCandidate(null)}>Cancel delete</Button>
                              <Button variant="danger" size="sm" disabled={deleting} onPress={() => void confirmDelete()}>{deleting ? "Deleting…" : "Confirm delete"}</Button>
                            </div>
                          </div>
                        ) : null}
                        </Card>
                      </li>
                    ))}
                  </ul>
                  {nextCursor ? (
                    <Button variant="secondary" size="sm" className="mt-3 w-full" disabled={loadingMore || busy} onPress={() => void loadHistory(nextCursor)}>
                      {loadingMore ? "Loading…" : "Load more"}
                    </Button>
                  ) : null}
                </>
              )}
            </div>
          ) : (
            <>
          <Surface variant="transparent" className="shrink-0 space-y-1.5 border-b border-[var(--border-default)] px-4 py-2">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-2xs uppercase tracking-[0.08em] text-text-muted">Context</div>
                <div className="mt-0.5 flex min-w-0 items-center gap-1.5">
                  <span className="min-w-0 flex-1 truncate text-xs font-medium text-text-primary">{pointerText}</span>
                  <span data-ai-policy="capsule" className="shrink-0"><Chip size="sm" variant="secondary" color="default" className="h-5 border border-[var(--border-default)] px-1.5 text-2xs">{POLICY_LABEL[displayedPolicy]}</Chip></span>
                </div>
              </div>
              <Button variant="ghost" size="sm" className="shrink-0 px-2 text-2xs" onPress={() => setSettingsOpen(true)}>Change</Button>
            </div>
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0 truncate text-2xs text-text-muted">
                {currentProvider ? <><span className="mono text-text-secondary">{providerText}</span> · {sourceName(currentProvider.source)}</> : providerText}
              </div>
              <Button
                variant="ghost"
                size="sm"
                className="shrink-0 gap-1 px-2 text-2xs"
                aria-expanded={contextOpen}
                aria-controls="ai-context-sent-details"
                onPress={() => setContextOpen((value) => !value)}
              >
                Context sent
                <ChevronDown size={12} aria-hidden="true" className={contextOpen ? "rotate-180" : ""} />
              </Button>
            </div>
            {contextOpen ? (
              <Surface variant="transparent" id="ai-context-sent-details" role="region" aria-label="Context sent details" className="space-y-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/50 p-2.5 text-2xs leading-relaxed text-text-secondary">
                <div className="font-medium text-text-primary">Applies to your next message.</div>
                <dl className="grid grid-cols-[auto_1fr] gap-x-2 gap-y-1">
                  <dt className="text-text-muted">Provider</dt><dd className="mono break-all text-text-secondary">{providerText}</dd>
                  <dt className="text-text-muted">Credential source</dt><dd className="capitalize">{currentProvider ? sourceName(currentProvider.source) : "none"}</dd>
                  <dt className="text-text-muted">Policy</dt><dd data-ai-policy="row">{POLICY_LABEL[displayedPolicy]} — {POLICY_DETAIL[displayedPolicy]}</dd>
                  <dt className="text-text-muted">Pointer</dt><dd>{pointer ? pointerText : "None — no record context will be sent"}</dd>
                </dl>
                <div data-ai-context-preview="true" className="space-y-1.5 border-t border-[var(--border-default)] pt-2">
                  {!configured ? (
                    <p><span className="font-medium text-text-primary">No provider is configured.</span> Nothing will be sent with your next message. Add a provider in Settings first.</p>
                  ) : configuredContextPolicy === "off" ? (
                    <p><span className="font-medium text-text-primary">Context is off.</span> No record context will be sent with your next message.</p>
                  ) : !pointer ? (
                    <p>No record is selected. No record context will be sent with your next message.</p>
                  ) : shownPreviewState === "failed" ? (
                    <p><span className="font-medium text-text-primary">Preview unavailable.</span> The server preview could not be loaded, so no fields are shown.</p>
                  ) : shownPreviewState === "loading" || shownPreviewState === "idle" ? (
                    <p>Checking context…</p>
                  ) : currentPreview ? (
                    currentPreview.policy === "off" ? (
                      <p><span className="font-medium text-text-primary">Context is off.</span> No record context will be sent with your next message.</p>
                    ) : (
                      <>
                        {currentPreview.truncated ? (
                          <p className="flex items-start gap-1.5 rounded-md border border-warning/40 bg-warning/5 p-2">
                            <AlertTriangle size={12} className="mt-0.5 shrink-0 text-warning" aria-hidden="true" />
                            <span><span className="font-medium text-text-primary">Approximate preview</span> — the server shortened this context to fit the model window, so the fields and links below are not exact.</span>
                          </p>
                        ) : null}
                        <div>
                          <div className="font-medium text-text-primary">Included fields{currentPreview.truncated ? " (approximate)" : ""}</div>
                          {currentPreview.fields.length === 0 ? <p>No fields were included.</p> : (
                            <div className="mt-1 space-y-1">
                              {previewFieldGroups(currentPreview).map((group) => (
                                <div key={group.key}>
                                  <div className="text-text-muted">{group.label}</div>
                                  <div className="break-words text-text-secondary">{group.fields.join(", ")}</div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                        {currentPreview.grounding.length > 0 ? (
                          <div data-ai-grounding="preview">
                            <div className="font-medium text-text-primary">Grounded in{currentPreview.truncated ? " (approximate)" : ""}</div>
                            <div className="mt-0.5 flex flex-wrap gap-x-2 gap-y-1">
                              {groundingLinks(currentPreview.grounding, "preview")}
                            </div>
                          </div>
                        ) : null}
                      </>
                    )
                  ) : null}
                </div>
                <p>The server re-resolves the selected record under your tenant and role. Raw evidence, command output, credentials, enrollment material, and host IP are never sent.</p>
              </Surface>
            ) : null}
            <div role="status" aria-live="polite" className="min-h-4 text-2xs text-text-secondary">{statusText}</div>
          </Surface>

          {chipsEnabled && actions.length > 0 ? (
            <div role="group" aria-label="Page actions" className="flex shrink-0 flex-nowrap gap-2 overflow-x-auto border-b border-[var(--border-default)] px-4 py-1.5">
              {actions.map((action) => (
                <Button key={action.id} variant="secondary" size="sm" data-ai-action-id={action.id} onPress={() => runAction(action.id)}>
                  {action.label}
                </Button>
              ))}
            </div>
          ) : null}

          {chat.messages.length > 0 ? (
            <div className="flex shrink-0 items-center justify-between gap-2 border-b border-[var(--border-default)] px-4 py-1.5">
              <span className="text-2xs text-text-muted">{messageCountLabel}</span>
              <div className="flex items-center gap-0.5">
                {copyFeedback && (copyFeedback.id === "transcript" || copyFeedback.id === "download") ? (
                  <span role="status" className={`text-2xs ${copyFeedback.ok ? "text-success" : "text-danger"}`}>
                    {copyFeedback.id === "download" ? (copyFeedback.ok ? "Downloaded" : "Download failed") : (copyFeedback.ok ? "Copied" : "Copy failed")}
                  </span>
                ) : null}
                <Button variant="ghost" size="sm" isIconOnly aria-label="Copy transcript" title="Copy transcript" onPress={() => void copyTranscript(buildTranscript())}><Copy size={14} aria-hidden="true" /></Button>
                <Button variant="ghost" size="sm" isIconOnly aria-label="Download transcript" title="Download transcript" onPress={downloadTranscript}><Download size={14} aria-hidden="true" /></Button>
              </div>
            </div>
          ) : null}

          <ScrollShadow ref={transcriptRef} data-ai-transcript="true" size={24} className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4">
            {showThreadTruncation ? (
              <div
                data-ai-thread-truncation="true"
                role="status"
                className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)]/40 px-3 py-2 text-2xs leading-relaxed text-text-secondary"
              >
                Showing the most recent {chat.messages.length} of {threadMessageTotal} messages.
              </div>
            ) : null}
            {!configured ? (
              <EmptyState
                icon="M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2.1 2.1m8.6 8.6 2.1 2.1M5.6 18.4l2.1-2.1m8.6-8.6 2.1-2.1"
                title="Connect an AI provider"
                description="No personal, team, or deployment credential resolved. Add a personal key, or ask a tenant administrator for a team default."
                action={<Button variant="primary" size="sm" onPress={() => setSettingsOpen(true)}>Configure</Button>}
              />
            ) : chat.messages.length === 0 ? (
              <>
                <Card variant="transparent" className="gap-0 rounded-xl border border-[var(--border-default)] bg-[var(--bg-code)]/40 p-2.5">
                  <div className="flex items-center gap-2 text-sm font-medium text-text-primary"><Sparkles size={15} className="text-accent" aria-hidden="true" />Ask about this page</div>
                  <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                    {pointer
                      ? displayedPolicy === "off"
                        ? `Page context is off, so ${pointerNoun(pointer.type)} will not be sent. Ask a general question, or turn context on in Settings.`
                        : `The server will resolve ${pointerNoun(pointer.type)} under your tenant and role. Raw evidence and command output are never sent.`
                      : "No record is selected. Ask a general question about findings, remediation, or the console."}
                  </p>
                </Card>
                <div className="space-y-1.5">
                  {quickStarts.map((suggestion) => <Button key={suggestion} variant="secondary" size="sm" className="w-full justify-start" disabled={busy} onPress={() => void send(suggestion)}>{suggestion}</Button>)}
                </div>
              </>
            ) : (
              chat.messages.map((message, index) => {
                const assistant = message.role === "assistant";
                const isLast = index === chat.messages.length - 1;
                const copyId = `answer-${index}`;
                const answerOrdinal = chat.messages
                  .slice(0, index + 1)
                  .filter((candidate) => candidate.role === "assistant").length;
                const copyLabel = `Copy answer ${answerOrdinal}`;
                const messageProvider = message.meta ?? currentProvider;
                const answerFeedback = feedbackLabel(copyId);
                const answerPreview = assistant ? message.meta?.contextPreview ?? message.contextPreview ?? null : null;
                const answerGrounding = !!answerPreview && (answerPreview.grounding.length > 0 || answerPreview.truncated);
                return (
                  <div key={index} data-message-role={message.role}>
                  <Card variant="transparent" className={`gap-0 rounded-xl border p-3 ${assistant ? "mr-2 border-[var(--border-accent)] bg-surface" : "ml-6 border-[var(--border-default)] bg-[var(--bg-code)]"}`}>
                    <div className="mb-1 flex items-center justify-between gap-2">
                      <div className="text-2xs font-semibold uppercase tracking-wide text-text-muted">{assistant ? "AI" : "You"}</div>
                      {assistant ? (
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span className="min-w-0 truncate text-2xs text-text-muted">{providerLine(messageProvider)}</span>
                          {answerFeedback ? <span role="status" className={`text-2xs ${copyFeedback?.ok ? "text-success" : "text-danger"}`}>{answerFeedback}</span> : null}
                          <Button variant="ghost" size="sm" isIconOnly aria-label={copyLabel} title={copyLabel} onPress={() => void copyAnswer(copyId, message.text)}>
                            {copyFeedback?.id === copyId && copyFeedback.ok ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                          </Button>
                        </div>
                      ) : null}
                    </div>
                    {assistant ? (
                      <AiMarkdown>{message.text}</AiMarkdown>
                    ) : (
                      <p className="whitespace-pre-wrap break-words text-sm leading-relaxed text-text-primary">{message.text}</p>
                    )}
                    {assistant && answerGrounding && answerPreview ? (
                      <div data-ai-grounding="answer" className="mt-2 border-t border-[var(--border-default)] pt-2">
                        {answerPreview.grounding.length > 0 ? (
                          <>
                            <div className="text-2xs font-medium text-text-muted">Grounded in{answerPreview.truncated ? " (approximate)" : ""}</div>
                            <div className="mt-0.5 flex flex-wrap gap-x-2 gap-y-1 text-2xs">
                              {groundingLinks(answerPreview.grounding, `answer-${index}`)}
                            </div>
                          </>
                        ) : null}
                        {answerPreview.truncated ? (
                          <p className="mt-1 flex items-start gap-1 text-2xs text-text-muted">
                            <AlertTriangle size={11} className="mt-0.5 shrink-0 text-warning" aria-hidden="true" />
                            <span>Approximate — the context for this answer was truncated to fit the model.</span>
                          </p>
                        ) : null}
                      </div>
                    ) : null}
                    {assistant && isLast && lastCompleted ? (
                      <div className="mt-2 flex justify-end">
                        {activeThreadId && chat.persisted === false ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="gap-1 px-2 text-2xs"
                            disabled={busy}
                            onPress={() => {
                              if (cleaningUpCreatedThreadRef.current) return;
                              void chat.retry({ threadId: activeThreadId, threadMode: "retry" });
                            }}
                          >
                            <RotateCcw size={12} aria-hidden="true" />Retry
                          </Button>
                        ) : (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="gap-1 px-2 text-2xs"
                            disabled={busy}
                            onPress={() => {
                              if (cleaningUpCreatedThreadRef.current) return;
                              if (activeThreadId) void chat.retry({ threadId: activeThreadId, threadMode: "regenerate" });
                              else retryLocalConversation();
                            }}
                          >
                            <RotateCcw size={12} aria-hidden="true" />Regenerate
                          </Button>
                        )}
                      </div>
                    ) : null}
                  </Card>
                  </div>
                );
              })
            )}
            {showSavedRetry ? (
              <div
                data-ai-saved-retry="true"
                data-ai-unanswered-turn={lastMessage?.role === "user" ? "true" : undefined}
                className="rounded-xl border border-warning/40 bg-warning/5 p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-text-primary">
                      {lastMessage?.role === "user" ? "This saved turn has no answer yet." : "This saved answer was not saved."}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                      Retry reuses the stored user message and does not create a duplicate.
                    </p>
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="gap-1"
                    disabled={busy}
                    onPress={() => {
                      if (cleaningUpCreatedThreadRef.current) return;
                      if (activeThreadId) void chat.retry({ threadId: activeThreadId, threadMode: "retry" });
                    }}
                  >
                    <RotateCcw size={13} aria-hidden="true" />Retry
                  </Button>
                </div>
              </div>
            ) : null}
            {busy && !chat.messages.some((message) => message.role === "assistant") ? <Skeleton className="h-16 w-full" /> : null}
            {lastCompleted ? (
              <div className="space-y-2">
                <div className="text-2xs font-semibold uppercase tracking-[0.08em] text-text-muted">Suggested next</div>
                <div className="flex flex-wrap gap-2">
                  {suggestedNext.map((prompt) => <Button key={prompt} variant="secondary" size="sm" disabled={busy} onPress={() => void send(prompt)}>{prompt}</Button>)}
                </div>
              </div>
            ) : null}
            {chat.status === "error" && chat.error ? (
              <div role="alert" className="rounded-xl border border-danger/40 bg-danger/5 p-3">
                <div className="flex items-start gap-2">
                  <AlertTriangle size={15} className="mt-0.5 shrink-0 text-danger" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-text-primary">The answer could not be completed</div>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">{errorMessage}</p>
                    {chat.error.code ? (
                      <details className="mt-1.5 text-2xs text-text-muted">
                        <summary className="cursor-pointer">Error details</summary>
                        <div className="mono mt-1 break-all">{chat.error.code}</div>
                      </details>
                    ) : null}
                    <div className="mt-2 flex flex-wrap justify-end gap-2">
                      {terminalThreadError ? (
                        <>
                          <Button variant="secondary" size="sm" disabled={busy} onPress={reopenActiveThread}>Reopen conversation</Button>
                          <Button variant="ghost" size="sm" disabled={busy} onPress={newChat}>New chat</Button>
                        </>
                      ) : (
                        <Button
                          variant="secondary"
                          size="sm"
                          className="gap-1"
                          disabled={busy || (savedThreadContext ? !savedThreadActionId : !lastPrompt)}
                          onPress={() => {
                            if (cleaningUpCreatedThreadRef.current) return;
                            if (savedThreadActionId) {
                              void chat.retry({
                                threadId: savedThreadActionId,
                                threadMode: chat.threadMode === "regenerate" ? "regenerate" : "retry",
                              });
                            } else if (saveConversation && historyEnabled && lastMessage?.role === "user") {
                              void send(lastMessage.text, { appendUser: false });
                            } else if (lastPrompt) {
                              retryLocalConversation();
                            }
                          }}
                        >
                          <RotateCcw size={13} aria-hidden="true" />Retry
                        </Button>
                      )}
                    </div>
                    {terminalThreadError && openError ? (
                      <p role="alert" className="mt-2 text-left text-2xs leading-relaxed text-danger">{openError}</p>
                    ) : null}
                  </div>
                </div>
              </div>
            ) : null}
          </ScrollShadow>

          {configured ? (
            <form
              className="shrink-0 space-y-1.5 border-t border-[var(--border-default)] bg-surface p-2.5"
              onSubmit={(event) => { event.preventDefault(); void send(draft); }}
            >
              {historyEnabled ? (
                <div>
                  <div className="flex min-w-0 flex-wrap items-center justify-between gap-2 px-1">
                    <Switch
                      aria-label="Save this conversation"
                      aria-describedby="ai-save-description"
                      size="sm"
                      className="shrink-0"
                      isSelected={activeThreadId !== null || saveConversation}
                      isDisabled={busy || activeThreadId !== null}
                      onChange={(selected) => { setSaveConversation(selected); setSaveError(""); }}
                    >
                      <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control><span className="text-xs">Save this conversation</span></Switch.Content>
                    </Switch>
                    <span
                      data-ai-save-state="true"
                      aria-live="polite"
                      className="w-full break-words text-2xs leading-relaxed text-text-secondary sm:w-auto sm:min-w-0 sm:truncate sm:text-right"
                    >
                      {saveStateText}
                    </span>
                  </div>
                  {chat.notice ? (
                    <div
                      data-ai-save-notice="true"
                      role="status"
                      aria-live="polite"
                      className="mt-1 px-1 text-2xs leading-relaxed text-text-secondary"
                    >
                      {chat.notice}
                    </div>
                  ) : null}
                  <span id="ai-save-description" className="sr-only">Encrypted, owner-only, and deleted after 30 days of inactivity. All conversations stay in this tab unless you opt in.</span>
                  {saveError ? <div role="alert" className="mt-1 text-2xs leading-relaxed text-danger">{saveError}</div> : null}
                </div>
              ) : null}
              {pointer ? (
                <div className="flex min-w-0">
                  <span data-ai-policy="composer" className="flex min-w-0 max-w-full">
                    <Chip size="sm" variant="secondary" color={displayedPolicy === "off" ? "default" : "accent"} className={`h-5 max-w-full border px-1.5 text-2xs ${displayedPolicy === "off" ? "border-[var(--border-default)]" : "border-[var(--border-accent)] bg-accent/5"}`}>
                      {displayedPolicy === "off" ? "Context off" : `Context on · ${contextLabel}`}
                    </Chip>
                  </span>
                </div>
              ) : null}
              <TextField name="ai-message" value={draft} onChange={setDraft} className="w-full">
                <Label htmlFor="ai-composer" className="sr-only">Message AI assistant</Label>
                <TextArea
                  id="ai-composer"
                  name="ai-message"
                  aria-label="Message AI assistant"
                  onKeyDown={(event) => {
                    if (event.key === "Enter" && !event.shiftKey && !busy) {
                      event.preventDefault();
                      void send(draft);
                    }
                  }}
                  maxLength={4000}
                  rows={2}
                  placeholder="Ask about the current page…"
                  className="max-h-32 min-h-16 w-full resize-none bg-[var(--bg-input)] text-sm"
                />
              </TextField>
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="shrink-0 text-2xs text-text-muted">{draft.length}/4000</span>
                  <span className="flex min-w-0 items-center gap-1 truncate text-2xs text-text-muted">
                    <Kbd variant="light" className="h-4 min-w-4 px-1 text-[9px]"><Kbd.Abbr keyValue="enter" /></Kbd>
                    sends <span className="opacity-60">·</span>
                    <Kbd variant="light" className="h-4 min-w-4 px-1 text-[9px]"><Kbd.Abbr keyValue="shift" /><Kbd.Abbr keyValue="enter" /></Kbd>
                    new line
                  </span>
                </div>
                {streaming ? (
                  <Button variant="secondary" size="sm" onPress={chat.stop}><Square size={13} aria-hidden="true" />Stop</Button>
                ) : creatingThread ? (
                  <Button variant="secondary" size="sm" disabled aria-label="Saving conversation">Saving…</Button>
                ) : (
                  <Button type="submit" variant="primary" size="sm" disabled={busy || !draft.trim()} aria-label="Send message"><Send size={14} aria-hidden="true" />Send</Button>
                )}
              </div>
            </form>
          ) : null}
            </>
          )}
          <div className="shrink-0 border-t border-[var(--border-default)] px-4 py-1.5 text-center text-2xs text-text-muted">AI can make mistakes — verify before acting</div>

          <AiSettingsModal
            open={settingsOpen}
            onClose={() => setSettingsOpen(false)}
          />
        </aside>
      ) : null}
    </>
  );
}
