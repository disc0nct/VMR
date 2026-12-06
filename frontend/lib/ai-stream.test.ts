import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { installDomStub } from "./hook-host";
import type { AiChatRequest, AiStreamEvent } from "./ai-types";

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<typeof import("../components/api")>("../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../components/api";
import { streamAiChat, streamAiTest } from "./ai-stream";

const realFetch = globalThis.fetch;
const jsonApiMock = vi.mocked(fetchApi);
const encoder = new TextEncoder();

function sseResponse(text: string): Response {
  return new Response(text, { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8" } });
}

function metaFrame(meta: Record<string, unknown>): string {
  return `event: meta\ndata: ${JSON.stringify(meta)}\n\n`;
}

function baseMeta(): Record<string, unknown> {
  return {
    provider: "fixture",
    model: "model-1",
    source: "env",
    contextPolicy: "metadata_only",
    context: null,
    contextPreview: null,
    requestId: "req-meta",
  };
}

function validPreview(): Record<string, unknown> {
  return {
    pointer: { type: "finding", id: "f-1" },
    label: "CVE-1",
    policy: "metadata_only",
    truncated: false,
    fields: ["cveId"],
    grounding: [{ kind: "finding", id: "f-1", label: "CVE-1", href: "/findings?q=CVE-1" }],
  };
}

async function streamChatFrames(text: string): Promise<AiStreamEvent[]> {
  globalThis.fetch = vi.fn(async () => sseResponse(text)) as unknown as typeof fetch;
  const events: AiStreamEvent[] = [];
  await streamAiChat({ message: "hello" }, new AbortController().signal, (event) => events.push(event));
  return events;
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

beforeEach(() => {
  installDomStub();
  localStorage.setItem("vmr_token", "fixture-token");
  jsonApiMock.mockReset();
});

afterEach(() => {
  globalThis.fetch = realFetch;
  vi.restoreAllMocks();
});

describe("streamAiTest", () => {
  it("posts the explicit saved credential scope to /ai/test", async () => {
    const wire = vi.fn(async () => sseResponse('event: done\ndata: {"usage":{"promptTokens":1,"completionTokens":1,"estimated":false},"finishReason":"stop"}\n\n'));
    globalThis.fetch = wire as unknown as typeof fetch;
    await streamAiTest({ credentialScope: "tenant-default" }, new AbortController().signal, () => {});
    const [url, init] = wire.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain("/ai/test");
    expect(JSON.parse(String(init.body))).toEqual({ credentialScope: "tenant-default" });
  });
});

describe("streamAiChat", () => {
  it("posts JSON through fetchRaw with its auth/cookie contract and never fetchApi", async () => {
    const body: AiChatRequest = {
      message: "Summarize this finding",
      history: [{ role: "user", content: "Earlier question" }],
      context: { type: "finding", id: "f-1" },
      includeContext: true,
      pagePath: "/findings",
      sessionId: "session-1",
    };
    const wire = vi.fn(async () => sseResponse('event: done\ndata: {"usage":{"promptTokens":3,"completionTokens":1,"estimated":false},"finishReason":"stop"}\n\n'));
    globalThis.fetch = wire as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];

    await streamAiChat(body, new AbortController().signal, (event) => events.push(event));

    expect(wire).toHaveBeenCalledTimes(1);
    const [url, init] = wire.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain("/ai/chat");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    expect(init.headers).toMatchObject({
      Authorization: "Bearer fixture-token",
      "Content-Type": "application/json",
      Accept: "text/event-stream",
    });
    expect(JSON.parse(String(init.body))).toEqual(body);
    expect(jsonApiMock).not.toHaveBeenCalled();
    expect(events).toEqual([{
      type: "done",
      data: { usage: { promptTokens: 3, completionTokens: 1, estimated: false }, finishReason: "stop" },
    }]);
  });

  it.each([true, false])("accepts done.persisted=%s for a saved thread", async (persisted) => {
    globalThis.fetch = vi.fn(async () => sseResponse(
      `event: done\ndata: ${JSON.stringify({ usage: { promptTokens: 1, completionTokens: 1, estimated: false }, finishReason: "stop", persisted })}\n\n`,
    )) as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];
    await streamAiChat({ message: "hello", threadId: "thread-1" }, new AbortController().signal, (event) => events.push(event));
    expect(events).toEqual([{
      type: "done",
      data: { usage: { promptTokens: 1, completionTokens: 1, estimated: false }, finishReason: "stop", persisted },
    }]);
  });

  it("rejects a non-boolean done.persisted instead of claiming a save state", async () => {
    const events = await streamChatFrames(
      'event: done\ndata: {"usage":{"promptTokens":1,"completionTokens":1,"estimated":false},"finishReason":"stop","persisted":"yes"}\n\n',
    );
    expect(events).toEqual([{
      type: "error",
      data: { code: "AI_INVALID_STREAM", message: "The AI provider returned malformed streaming data." },
    }]);
  });

  it("preserves a UTF-8 character and an SSE frame split across byte chunks", async () => {
    const bytes = encoder.encode('event: delta\ndata: {"text":"café 😀"}\n\n');
    const emoji = bytes.indexOf(0xf0);
    expect(emoji).toBeGreaterThan(0);
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const response = new Response(new ReadableStream<Uint8Array>({
      start(value) { controller = value; },
    }), { status: 200, headers: { "Content-Type": "text/event-stream" } });
    globalThis.fetch = vi.fn(async () => response) as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];
    const pending = streamAiChat({ message: "hello" }, new AbortController().signal, (event) => events.push(event));

    controller.enqueue(bytes.slice(0, emoji + 2));
    await Promise.resolve();
    controller.enqueue(bytes.slice(emoji + 2, bytes.length - 1));
    await Promise.resolve();
    controller.enqueue(bytes.slice(-1));
    controller.close();

    await pending;
    expect(events).toEqual([{ type: "delta", data: { text: "café 😀" } }]);
  });

  it("normalizes meta/delta/done and ignores comments plus unknown events", async () => {
    globalThis.fetch = vi.fn(async () => sseResponse([
      ": heartbeat",
      'event: future-event\ndata: {"ignored":true}',
      'event: meta\ndata: {"provider":"fixture","model":"model-1","source":"env","contextPolicy":"metadata_only","context":{"type":"finding","id":"f-1","label":"CVE-1"},"contextPreview":null,"requestId":"req-1"}',
      'event: delta\ndata: {"text":"Answer"}',
      'event: done\ndata: {"usage":{"promptTokens":2,"completionTokens":3,"estimated":true},"finishReason":"stop"}',
      "",
    ].join("\n\n"))) as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];

    await streamAiChat({ message: "hello" }, new AbortController().signal, (event) => events.push(event));
    expect(events.map((event) => event.type)).toEqual(["meta", "delta", "done"]);
  });

  it("rejects a meta frame that omits contextPreview", async () => {
    const meta = baseMeta();
    delete meta.contextPreview;
    const events = await streamChatFrames(
      `${metaFrame(meta)}event: delta\ndata: {"text":"must not arrive"}\n\n`,
    );
    expect(events).toEqual([{
      type: "error",
      data: { code: "AI_INVALID_STREAM", message: "The AI provider returned malformed streaming data." },
    }]);
  });

  it.each([
    ["javascript", "javascript:alert(1)"],
    ["protocol-relative", "//evil.example/findings"],
  ])("rejects a meta context preview with a %s grounding href", async (_label, href) => {
    const meta = baseMeta();
    const preview = validPreview();
    preview.grounding = [{ kind: "finding", id: "f-1", label: "CVE-1", href }];
    meta.contextPreview = preview;
    const events = await streamChatFrames(
      `${metaFrame(meta)}event: delta\ndata: {"text":"must not arrive"}\n\n`,
    );
    expect(events).toEqual([{
      type: "error",
      data: { code: "AI_INVALID_STREAM", message: "The AI provider returned malformed streaming data." },
    }]);
  });

  it("accepts a server-shaped context preview manifest with exactly the mirrored keys", async () => {
    const meta = baseMeta();
    const preview = validPreview();
    meta.contextPreview = preview;
    const events = await streamChatFrames(
      `${metaFrame(meta)}event: delta\ndata: {"text":"Answer"}\n\n` +
      'event: done\ndata: {"usage":{"promptTokens":1,"completionTokens":2,"estimated":false},"finishReason":"stop"}\n\n',
    );
    expect(events.map((event) => event.type)).toEqual(["meta", "delta", "done"]);
    expect(events[0]).toEqual({ type: "meta", data: meta });
    // Mirror contract: the server manifest (backend/src/modules/ai/types.ts)
    // has exactly these keys, and the pointer has exactly type/id. A new
    // server field must be added here and in frontend/lib/ai-types.ts together.
    expect(Object.keys(preview).sort()).toEqual(["fields", "grounding", "label", "pointer", "policy", "truncated"]);
    expect(Object.keys(preview.pointer as Record<string, unknown>).sort()).toEqual(["id", "type"]);
  });

  it("turns malformed JSON in a known event into one error event", async () => {
    globalThis.fetch = vi.fn(async () => sseResponse('event: delta\ndata: {not-json}\n\n')) as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];
    await streamAiChat({ message: "hello" }, new AbortController().signal, (event) => events.push(event));
    expect(events).toEqual([{
      type: "error",
      data: { code: "AI_INVALID_STREAM", message: "The AI provider returned malformed streaming data." },
    }]);
  });

  it("stops at [DONE] without delivering later frames", async () => {
    globalThis.fetch = vi.fn(async () => sseResponse(
      'event: delta\ndata: {"text":"first"}\n\ndata: [DONE]\n\nevent: delta\ndata: {"text":"late"}\n\n',
    )) as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];
    await streamAiChat({ message: "hello" }, new AbortController().signal, (event) => events.push(event));
    expect(events).toEqual([{ type: "delta", data: { text: "first" } }]);
  });

  it("turns a non-2xx flat JSON refusal into an error event", async () => {
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({
      error: "No AI credential is configured.",
      code: "AI_NOT_CONFIGURED",
    }), { status: 409, headers: { "Content-Type": "application/json" } })) as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];
    await streamAiChat({ message: "hello" }, new AbortController().signal, (event) => events.push(event));
    expect(events).toEqual([{
      type: "error",
      data: { code: "AI_NOT_CONFIGURED", message: "No AI credential is configured." },
    }]);
  });

  it("refuses a successful non-SSE response without reading it as a stream", async () => {
    const response = new Response('{"unexpected":true}', { status: 200, headers: { "Content-Type": "application/json" } });
    const getReader = vi.spyOn(response.body!, "getReader");
    globalThis.fetch = vi.fn(async () => response) as unknown as typeof fetch;
    const events: AiStreamEvent[] = [];
    await streamAiChat({ message: "hello" }, new AbortController().signal, (event) => events.push(event));
    expect(getReader).not.toHaveBeenCalled();
    expect(events).toEqual([{
      type: "error",
      data: { code: "AI_INVALID_RESPONSE", message: "The AI endpoint did not return an event stream." },
    }]);
  });

  it("forwards abort to the real request and rejects without manufacturing an error event", async () => {
    let requestSignal!: AbortSignal;
    const aborted = vi.fn();
    globalThis.fetch = vi.fn((_input: unknown, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      requestSignal = init!.signal!;
      requestSignal.addEventListener("abort", () => {
        aborted();
        reject(new DOMException("The operation was aborted", "AbortError"));
      }, { once: true });
    })) as unknown as typeof fetch;
    const controller = new AbortController();
    const events: AiStreamEvent[] = [];
    const pending = streamAiChat({ message: "hello" }, controller.signal, (event) => events.push(event)).catch((error: Error) => error);

    expect(requestSignal.aborted).toBe(false);
    controller.abort();
    const error = await pending;
    expect(aborted).toHaveBeenCalledTimes(1);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).name).toBe("AbortError");
    expect(events).toEqual([]);
  });

  it("cancels an already-delivered response body when aborted", async () => {
    const cancelled = vi.fn();
    const readerAcquired = deferred<void>();
    const response = new Response(new ReadableStream<Uint8Array>({
      start() {},
      cancel() { cancelled(); },
    }), { status: 200, headers: { "Content-Type": "text/event-stream" } });
    const originalGetReader = response.body!.getReader.bind(response.body);
    vi.spyOn(response.body!, "getReader").mockImplementation((...args: Parameters<typeof originalGetReader>) => {
      const reader = originalGetReader(...args);
      readerAcquired.resolve();
      return reader;
    });
    globalThis.fetch = vi.fn(async () => response) as unknown as typeof fetch;
    const controller = new AbortController();
    const events: AiStreamEvent[] = [];
    const pending = streamAiChat({ message: "hello" }, controller.signal, (event) => events.push(event)).catch((error: Error) => error);

    await readerAcquired.promise;
    controller.abort();
    const error = await pending;
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).name).toBe("AbortError");
    expect(cancelled).toHaveBeenCalledTimes(1);
    expect(events).toEqual([]);
  });
});
