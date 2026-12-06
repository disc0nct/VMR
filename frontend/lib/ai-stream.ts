import { fetchRaw } from "../components/api";
import { drainSseFrames, type SseEvent } from "./sse";
import type { AiChatRequest, AiDone, AiMeta, AiStreamEvent, AiTestRequest } from "./ai-types";
import { isAiContextPreview } from "./ai-types";

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function isText(value: unknown): value is string {
  return typeof value === "string";
}

function isTokenCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isMeta(value: unknown): value is AiMeta {
  if (!isRecord(value)) return false;
  const context = value.context;
  return isText(value.provider) && isText(value.model) &&
    (value.source === "user" || value.source === "tenant" || value.source === "env") &&
    (value.contextPolicy === "off" || value.contextPolicy === "metadata_only" || value.contextPolicy === "full") &&
    isText(value.requestId) &&
    (value.contextPreview === null || isAiContextPreview(value.contextPreview)) &&
    (context === null || (isRecord(context) &&
      (context.type === "finding" || context.type === "device" || context.type === "page") &&
      isText(context.id) && isText(context.label)));
}

function isDone(value: unknown): value is AiDone {
  return isRecord(value) && isRecord(value.usage) &&
    isTokenCount(value.usage.promptTokens) && isTokenCount(value.usage.completionTokens) &&
    typeof value.usage.estimated === "boolean" && isText(value.finishReason) &&
    (value.persisted === undefined || typeof value.persisted === "boolean");
}

function decodeEvent(frame: SseEvent): AiStreamEvent | null {
  if (frame.event !== "meta" && frame.event !== "delta" && frame.event !== "done" && frame.event !== "error") {
    return null;
  }

  let data: unknown;
  try {
    data = JSON.parse(frame.data);
  } catch {
    throw new Error("malformed SSE data");
  }

  if (frame.event === "meta" && isMeta(data)) return { type: "meta", data };
  if (frame.event === "delta" && isRecord(data) && isText(data.text)) return { type: "delta", data: { text: data.text } };
  if (frame.event === "done" && isDone(data)) return { type: "done", data };
  if (frame.event === "error" && isRecord(data) && isText(data.code) && isText(data.message)) {
    return { type: "error", data: { code: data.code, message: data.message } };
  }
  throw new Error("invalid SSE event shape");
}

function abortError(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("The operation was aborted", "AbortError");
}

async function httpErrorEvent(response: Response): Promise<AiStreamEvent> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    // A proxy or gateway can replace the API's flat JSON error with HTML.
  }
  const record = isRecord(body) ? body : null;
  return {
    type: "error",
    data: {
      code: isText(record?.code) && record.code.trim() ? record.code.trim() : `AI_HTTP_${response.status}`,
      message: isText(record?.error) && record.error.trim()
        ? record.error
        : `The AI request failed (${response.status}).`,
    },
  };
}

/** Authenticated normalized-SSE transport. EventSource cannot carry our bearer header. */
async function streamAiCompletion(
  path: "/ai/chat" | "/ai/test",
  body: AiChatRequest | { sessionId?: string },
  signal: AbortSignal,
  onEvent: (event: AiStreamEvent) => void,
): Promise<void> {
  if (signal.aborted) throw abortError(signal);

  let response: Response;
  try {
    response = await fetchRaw(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
      body: JSON.stringify(body),
      signal,
    });
  } catch (error) {
    if (signal.aborted) throw error;
    onEvent({ type: "error", data: { code: "AI_UNAVAILABLE", message: "The AI request could not reach the server." } });
    return;
  }

  if (signal.aborted) throw abortError(signal);
  if (!response.ok) {
    try {
      onEvent(await httpErrorEvent(response));
    } catch (error) {
      if (signal.aborted) throw error;
      onEvent({ type: "error", data: { code: `AI_HTTP_${response.status}`, message: `The AI request failed (${response.status}).` } });
    }
    return;
  }

  const contentType = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (contentType !== "text/event-stream") {
    onEvent({ type: "error", data: { code: "AI_INVALID_RESPONSE", message: "The AI endpoint did not return an event stream." } });
    return;
  }
  if (!response.body) {
    onEvent({ type: "error", data: { code: "AI_INVALID_RESPONSE", message: "The AI endpoint returned no event stream." } });
    return;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let finished = false;
  const cancel = () => {
    try {
      void reader.cancel(signal.reason).catch(() => undefined);
    } catch {
      // The abort/terminal event is authoritative even if cancel itself fails.
    }
  };
  const onAbort = () => cancel();
  signal.addEventListener("abort", onAbort, { once: true });

  const consume = (frames: SseEvent[]) => {
    for (const frame of frames) {
      if (signal.aborted) throw abortError(signal);
      if (frame.data.trim() === "[DONE]") {
        finished = true;
        cancel();
        return;
      }

      let event: AiStreamEvent | null;
      try {
        event = decodeEvent(frame);
      } catch {
        onEvent({
          type: "error",
          data: { code: "AI_INVALID_STREAM", message: "The AI provider returned malformed streaming data." },
        });
        finished = true;
        cancel();
        return;
      }
      if (!event) continue;
      onEvent(event);
      if (event.type === "done" || event.type === "error") {
        finished = true;
        cancel();
        return;
      }
    }
  };

  try {
    while (!finished) {
      if (signal.aborted) throw abortError(signal);
      const next = await reader.read();
      if (signal.aborted) throw abortError(signal);
      if (next.done) {
        buffer += decoder.decode();
        consume(drainSseFrames(buffer).events);
        break;
      }
      buffer += decoder.decode(next.value, { stream: true });
      const drained = drainSseFrames(buffer);
      buffer = drained.rest;
      consume(drained.events);
    }
  } catch (error) {
    if (signal.aborted) throw error;
    onEvent({ type: "error", data: { code: "AI_STREAM_FAILED", message: "The AI response stream failed." } });
  } finally {
    signal.removeEventListener("abort", onAbort);
    if (!finished) cancel();
    try { reader.releaseLock(); } catch { /* a cancelled reader may already be released */ }
  }
}

export function streamAiChat(
  body: AiChatRequest,
  signal: AbortSignal,
  onEvent: (event: AiStreamEvent) => void,
): Promise<void> {
  return streamAiCompletion("/ai/chat", body, signal, onEvent);
}

/** Minimal no-context completion used by the credential Modal's save-and-test. */
export function streamAiTest(
  body: AiTestRequest,
  signal: AbortSignal,
  onEvent: (event: AiStreamEvent) => void,
): Promise<void> {
  return streamAiCompletion("/ai/test", body, signal, onEvent);
}
