"use client";

import { useCallback, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import { usePageContext } from "../components/page-context";
import { streamAiChat } from "./ai-stream";
import { useLatestRequest } from "./latest-request";
import {
  isAiTerminalThreadErrorCode,
  type AiChatRequest,
  type AiContextPreview,
  type AiMeta,
  type AiStreamEvent,
  type AiThreadMode,
} from "./ai-types";

export type AiChatMessage = {
  role: "user" | "assistant";
  text: string;
  meta?: AiMeta;
  /** Stored manifest for a historical answer, independent of provider provenance. */
  contextPreview?: AiContextPreview | null;
};
type ChatStatus = "idle" | "sending" | "streaming" | "done" | "error";
type ChatError = { code: string; message: string };
type ChatState = {
  messages: AiChatMessage[];
  status: ChatStatus;
  error: ChatError | null;
  meta: AiMeta | null;
  persisted: boolean | null;
  threadMode: AiThreadMode | null;
  notice: string | null;
};

const INITIAL_STATE: ChatState = {
  messages: [],
  status: "idle",
  error: null,
  meta: null,
  persisted: null,
  threadMode: null,
  notice: null,
};

export function useAiChat(): {
  messages: AiChatMessage[];
  status: ChatStatus;
  error: ChatError | null;
  meta: AiMeta | null;
  persisted: boolean | null;
  threadMode: AiThreadMode | null;
  notice: string | null;
  send: (message: string, options?: { threadId?: string; appendUser?: boolean }) => Promise<boolean>;
  retry: (options?: { threadId?: string; threadMode?: AiThreadMode }) => Promise<void>;
  hydrate: (messages: AiChatMessage[]) => void;
  stop: () => void;
  clear: () => void;
} {
  const [state, setState] = useState<ChatState>(INITIAL_STATE);
  // Event handlers can run more than once before React renders. Keep the
  // transcript synchronous so a second send sees the first prompt immediately.
  const messagesRef = useRef<AiChatMessage[]>([]);
  // The meta event precedes the first delta, but the assistant message may not
  // exist yet. Hold the stamp for this turn and attach it when the text lands.
  const turnMetaRef = useRef<AiMeta | null>(null);
  const turnThreadRef = useRef<string | null>(null);
  const turnActiveRef = useRef(false);
  const turnModeRef = useRef<AiThreadMode | null>(null);
  const turnOldAnswerRef = useRef<{ index: number; message: AiChatMessage } | null>(null);
  const turnPreviousPersistedRef = useRef<boolean | null>(null);
  const latest = useLatestRequest();
  const pointer = usePageContext();
  const pagePath = usePathname();

  const send = useCallback(async (message: string, options?: { threadId?: string; appendUser?: boolean }): Promise<boolean> => {
    const text = message.trim();
    if (!text) return false;

    const appendUser = options?.appendUser !== false;
    let prompt = text;
    let messages: AiChatMessage[];
    let history: Array<{ role: "user" | "assistant"; content: string }>;
    if (appendUser) {
      messages = [...messagesRef.current, { role: "user", text }];
      history = messagesRef.current.slice(-20).map(({ role, text: content }) => ({ role, content }));
    } else {
      // Reuse the current local user turn instead of appending a duplicate.
      // This is the empty-cleanup retry path: only this user/answer is stored
      // in the new thread; earlier local turns are sent as history and stay
      // local. The cleanup path is normally the first saved send.
      let lastUser = -1;
      for (let index = messagesRef.current.length - 1; index >= 0; index--) {
        if (messagesRef.current[index]?.role === "user") { lastUser = index; break; }
      }
      if (lastUser < 0) return false;
      messages = messagesRef.current.slice(0, lastUser + 1);
      prompt = messages[lastUser]!.text;
      history = messages.slice(0, lastUser).slice(-20).map(({ role, text: content }) => ({ role, content }));
    }
    const assistantIndex = messages.length;

    const request = latest.begin();
    turnMetaRef.current = null;
    turnThreadRef.current = options?.threadId ?? null;
    turnActiveRef.current = true;
    turnModeRef.current = null;
    turnOldAnswerRef.current = null;
    turnPreviousPersistedRef.current = null;
    const body: AiChatRequest = {
      message: prompt,
      history,
      pagePath,
      ...(pointer ? { context: { type: pointer.type, id: pointer.id }, includeContext: true } : {}),
      ...(options?.threadId ? { threadId: options.threadId } : {}),
    };

    messagesRef.current = messages;
    setState((previous) => ({
      ...previous,
      messages,
      status: "sending",
      error: null,
      meta: null,
      persisted: null,
      threadMode: null,
      notice: null,
    }));

    let terminal = false;
    let doneReceived = false;
    const onEvent = (event: AiStreamEvent) => {
      // Abort saves work; this version check prevents a late answer from a
      // transport that ignored abort from changing state.
      if (!latest.isCurrent(request.ticket)) return;
      if (event.type === "meta") {
        turnMetaRef.current = event.data;
        const messages = [...messagesRef.current];
        const existing = messages[assistantIndex];
        if (existing?.role === "assistant") {
          messages[assistantIndex] = { ...existing, meta: event.data };
          messagesRef.current = messages;
          setState((previous) => ({ ...previous, messages, meta: event.data }));
        } else {
          setState((previous) => ({ ...previous, meta: event.data }));
        }
        return;
      }

      if (event.type === "delta") {
        const messages = [...messagesRef.current];
        const existing = messages[assistantIndex];
        const meta = turnMetaRef.current ?? existing?.meta;
        if (existing?.role === "assistant") {
          messages[assistantIndex] = {
            role: "assistant",
            text: existing.text + event.data.text,
            ...(meta ? { meta } : {}),
          };
        } else {
          messages.splice(assistantIndex, 0, {
            role: "assistant",
            text: event.data.text,
            ...(meta ? { meta } : {}),
          });
        }
        messagesRef.current = messages;
        setState((previous) => ({ ...previous, messages, status: "streaming" }));
        return;
      }

      terminal = true;
      turnActiveRef.current = false;
      turnThreadRef.current = null;
      if (event.type === "done") {
        doneReceived = true;
        // A meta-only frame with no delta still has no assistant message; when
        // text did arrive, make sure the final message carries its own stamp.
        const messages = [...messagesRef.current];
        const existing = messages[assistantIndex];
        if (existing?.role === "assistant" && turnMetaRef.current) {
          messages[assistantIndex] = { ...existing, meta: turnMetaRef.current };
          messagesRef.current = messages;
        }
        setState((previous) => ({
          ...previous,
          messages,
          status: "done",
          error: null,
          persisted: event.data.persisted ?? null,
          threadMode: null,
          notice: null,
        }));
      } else if (event.type === "error") {
        setState((previous) => ({ ...previous, status: "error", error: event.data, threadMode: null, notice: null }));
      }
    };

    try {
      await streamAiChat(body, request.signal, onEvent);
      if (latest.isCurrent(request.ticket) && !terminal) {
        turnActiveRef.current = false;
        turnThreadRef.current = null;
        setState((previous) => ({
          ...previous,
          status: "error",
          error: { code: "AI_INCOMPLETE_STREAM", message: "The AI response ended before completion." },
          threadMode: null,
          notice: null,
        }));
      }
    } catch {
      if (!latest.isCurrent(request.ticket)) return false;
      // A terminal frame already decided the turn. A later transport rejection
      // (or abort) must not overwrite a done answer or a provider error, nor
      // make the promise disagree with the rendered state.
      if (!terminal && !request.signal.aborted) {
        turnActiveRef.current = false;
        turnThreadRef.current = null;
        setState((previous) => ({
          ...previous,
          status: "error",
          error: { code: "AI_TRANSPORT_FAILED", message: "The AI request failed." },
          threadMode: null,
          notice: null,
        }));
      }
    } finally {
      latest.settle(request.ticket);
    }
    return doneReceived;
  }, [latest, pointer, pagePath]);

  const runThreadMode = useCallback(async (threadId: string, mode: AiThreadMode): Promise<void> => {
    const snapshot = messagesRef.current;
    let base: AiChatMessage[];
    let assistantIndex: number;
    let previousAnswer: { index: number; message: AiChatMessage } | null = null;

    if (mode === "retry") {
      let lastUser = -1;
      for (let index = snapshot.length - 1; index >= 0; index--) {
        if (snapshot[index]?.role === "user") { lastUser = index; break; }
      }
      if (lastUser < 0) return;
      // A prior failed assistant draft is local-only; the stored thread ends at
      // the user row, so remove that draft before appending the retry answer.
      base = snapshot.slice(0, lastUser + 1);
      assistantIndex = base.length;
    } else {
      const last = snapshot.at(-1);
      if (!last || last.role !== "assistant") return;
      base = [...snapshot];
      assistantIndex = base.length - 1;
      previousAnswer = { index: assistantIndex, message: last };
    }

    const previousPersisted = mode === "regenerate"
      ? (state.persisted === false ? false : true)
      : state.persisted;
    const request = latest.begin();
    turnMetaRef.current = null;
    turnThreadRef.current = threadId;
    turnActiveRef.current = true;
    turnModeRef.current = mode;
    turnOldAnswerRef.current = previousAnswer;
    turnPreviousPersistedRef.current = previousPersisted;
    const body: AiChatRequest = {
      threadId,
      threadMode: mode,
      pagePath,
      ...(pointer ? { context: { type: pointer.type, id: pointer.id }, includeContext: true } : {}),
    };
    messagesRef.current = base;
    setState((previous) => ({
      ...previous,
      messages: base,
      status: "sending",
      error: null,
      meta: null,
      persisted: null,
      threadMode: mode,
      notice: null,
    }));

    let terminal = false;
    let accumulated = "";
    const restorePreviousAnswer = (): AiChatMessage[] => {
      const old = turnOldAnswerRef.current;
      if (!old) return [...messagesRef.current];
      const messages = [...messagesRef.current];
      messages[old.index] = old.message;
      messagesRef.current = messages;
      return messages;
    };
    const fail = (error: { code: string; message: string }): void => {
      if (!terminal) {
        terminal = true;
        turnActiveRef.current = false;
        turnThreadRef.current = null;
      }
      const messages = mode === "regenerate" ? restorePreviousAnswer() : [...messagesRef.current];
      const oldMeta = mode === "regenerate" ? previousAnswer?.message.meta ?? null : null;
      const terminalRefusal = mode === "retry" && isAiTerminalThreadErrorCode(error.code);
      turnModeRef.current = null;
      turnOldAnswerRef.current = null;
      turnPreviousPersistedRef.current = null;
      turnMetaRef.current = null;
      setState((previous) => ({
        ...previous,
        messages,
        status: "error",
        error,
        meta: oldMeta,
        persisted: mode === "regenerate" || terminalRefusal ? previousPersisted : false,
        threadMode: mode,
        notice: null,
      }));
    };

    const onEvent = (event: AiStreamEvent) => {
      if (!latest.isCurrent(request.ticket)) return;
      if (event.type === "meta") {
        turnMetaRef.current = event.data;
        setState((previous) => ({ ...previous, meta: event.data, threadMode: mode }));
        return;
      }

      if (event.type === "delta") {
        accumulated += event.data.text;
        const messages = [...messagesRef.current];
        const meta = turnMetaRef.current ?? messages[assistantIndex]?.meta;
        const answer: AiChatMessage = {
          role: "assistant",
          text: accumulated,
          ...(meta ? { meta } : {}),
        };
        if (messages[assistantIndex]?.role === "assistant") messages[assistantIndex] = answer;
        else messages.splice(assistantIndex, 0, answer);
        messagesRef.current = messages;
        setState((previous) => ({ ...previous, messages, status: "streaming", threadMode: mode }));
        return;
      }

      if (event.type === "error") {
        fail(event.data);
        return;
      }

      terminal = true;
      turnActiveRef.current = false;
      turnThreadRef.current = null;

      if (mode === "regenerate" && event.data.persisted === false) {
        const messages = restorePreviousAnswer();
        turnModeRef.current = null;
        turnOldAnswerRef.current = null;
        turnPreviousPersistedRef.current = null;
        turnMetaRef.current = null;
        setState((previous) => ({
          ...previous,
          messages,
          status: "done",
          error: null,
          meta: previousAnswer?.message.meta ?? null,
          persisted: previousPersisted,
          threadMode: "regenerate",
          notice: "New answer not saved; previous answer kept.",
        }));
        return;
      }

      turnModeRef.current = null;
      turnOldAnswerRef.current = null;
      turnPreviousPersistedRef.current = null;
      const messages = [...messagesRef.current];
      const existing = messages[assistantIndex];
      if (existing?.role === "assistant" && turnMetaRef.current) {
        messages[assistantIndex] = { ...existing, meta: turnMetaRef.current };
        messagesRef.current = messages;
      }
      setState((previous) => ({
        ...previous,
        messages,
        status: "done",
        error: null,
        persisted: event.data.persisted ?? null,
        threadMode: mode,
        notice: null,
      }));
    };

    try {
      await streamAiChat(body, request.signal, onEvent);
      if (latest.isCurrent(request.ticket) && !terminal) {
        fail({ code: "AI_INCOMPLETE_STREAM", message: "The AI response ended before completion." });
      }
    } catch {
      if (!latest.isCurrent(request.ticket)) return;
      if (!request.signal.aborted) {
        fail({ code: "AI_TRANSPORT_FAILED", message: "The AI request failed." });
      }
    } finally {
      latest.settle(request.ticket);
    }
  }, [latest, pagePath, pointer, state.persisted]);

  const retry = useCallback(async (options?: { threadId?: string; threadMode?: AiThreadMode }): Promise<void> => {
    if (options?.threadId && options.threadMode) {
      await runThreadMode(options.threadId, options.threadMode);
      return;
    }
    let lastUser = -1;
    for (let index = messagesRef.current.length - 1; index >= 0; index--) {
      if (messagesRef.current[index]?.role === "user") { lastUser = index; break; }
    }
    if (lastUser < 0) return;
    const prompt = messagesRef.current[lastUser]!.text;
    // Replace the failed exchange rather than appending a duplicate prompt.
    // History before that exchange is retained for the provider request.
    messagesRef.current = messagesRef.current.slice(0, lastUser);
    await send(prompt, options);
  }, [runThreadMode, send]);

  const stop = useCallback(() => {
    // A hide/reopen or visibility effect calls stop even after a terminal turn.
    // Only an actually active request may be stopped and change persistence.
    if (!turnActiveRef.current) return;
    // begin() both aborts the live controller and permanently retires its
    // ticket. Settling the fresh empty ticket avoids cancelling it on next send.
    const invalidator = latest.begin();
    latest.settle(invalidator.ticket);
    const saved = turnThreadRef.current !== null;
    const mode = turnModeRef.current;
    const previousAnswer = turnOldAnswerRef.current;
    const previousPersisted = turnPreviousPersistedRef.current;
    turnActiveRef.current = false;
    turnThreadRef.current = null;
    turnModeRef.current = null;
    turnOldAnswerRef.current = null;
    turnPreviousPersistedRef.current = null;
    turnMetaRef.current = null;

    if (mode === "regenerate" && previousAnswer) {
      const messages = [...messagesRef.current];
      messages[previousAnswer.index] = previousAnswer.message;
      messagesRef.current = messages;
      setState((previous) => ({
        ...previous,
        messages,
        status: "done",
        error: null,
        meta: previousAnswer.message.meta ?? null,
        persisted: previousPersisted,
        threadMode: "regenerate",
        notice: "New answer not saved; previous answer kept.",
      }));
      return;
    }

    setState((previous) => ({
      ...previous,
      status: "idle",
      error: null,
      meta: null,
      persisted: saved ? false : null,
      threadMode: mode,
      notice: null,
    }));
  }, [latest]);

  const hydrate = useCallback((messages: AiChatMessage[]) => {
    const invalidator = latest.begin();
    latest.settle(invalidator.ticket);
    turnActiveRef.current = false;
    turnThreadRef.current = null;
    turnModeRef.current = null;
    turnOldAnswerRef.current = null;
    turnPreviousPersistedRef.current = null;
    turnMetaRef.current = null;
    const next = messages.map((message) => ({ ...message }));
    messagesRef.current = next;
    setState({
      messages: next,
      status: next.length > 0 ? "done" : "idle",
      error: null,
      meta: next.findLast((message) => message.role === "assistant")?.meta ?? null,
      persisted: null,
      threadMode: null,
      notice: null,
    });
  }, [latest]);

  const clear = useCallback(() => {
    const invalidator = latest.begin();
    latest.settle(invalidator.ticket);
    turnActiveRef.current = false;
    turnThreadRef.current = null;
    turnModeRef.current = null;
    turnOldAnswerRef.current = null;
    turnPreviousPersistedRef.current = null;
    turnMetaRef.current = null;
    messagesRef.current = [];
    setState({ messages: [], status: "idle", error: null, meta: null, persisted: null, threadMode: null, notice: null });
  }, [latest]);

  return { ...state, send, retry, hydrate, stop, clear };
}
