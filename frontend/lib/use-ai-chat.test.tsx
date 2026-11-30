import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useEffect } from "react";
import { accessibleName, tabOrder } from "./a11y-model";
import { createHookHost, findNode, nodeText, type HookHost } from "./hook-host";
import type { AiChatRequest, AiContextPreview, AiMeta, AiStreamEvent, AiThreadMode } from "./ai-types";

vi.mock("./ai-stream", () => ({ streamAiChat: vi.fn() }));
vi.mock("../components/page-context", () => ({ usePageContext: vi.fn() }));
vi.mock("next/navigation", () => ({ usePathname: () => "/findings" }));

import { streamAiChat } from "./ai-stream";
import { usePageContext } from "../components/page-context";
import { useAiChat } from "./use-ai-chat";

type Chat = ReturnType<typeof useAiChat>;
type PendingCall = {
  body: AiChatRequest;
  signal: AbortSignal;
  onEvent: (event: AiStreamEvent) => void;
  resolve: () => void;
  reject: (error: unknown) => void;
};

const streamMock = vi.mocked(streamAiChat);
const pointerMock = vi.mocked(usePageContext);
let calls: PendingCall[] = [];
let current: Chat;
let host: HookHost<Record<string, never>> | null = null;

function Probe() {
  const chat = useAiChat();
  useEffect(() => { current = chat; });
  const busy = chat.status === "sending" || chat.status === "streaming";
  return (
    <main>
      <button disabled={busy} onClick={() => { void chat.send("Explain this finding"); }}>Send</button>
      <button disabled={!busy} onClick={chat.stop}>Stop</button>
      <button onClick={chat.clear}>Clear</button>
      <div role="status">{chat.status}</div>
      <ul>
        {chat.messages.map((message, index) => <li key={index}>{message.role}: {message.text}</li>)}
      </ul>
      {chat.error && <p role="alert">{chat.error.code}: {chat.error.message}</p>}
    </main>
  );
}

function mount(): HookHost<Record<string, never>> {
  host = createHookHost(Probe, {});
  host.render();
  return host;
}

async function flush(target: HookHost<Record<string, never>>, rounds = 24): Promise<void> {
  target.render();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  target.render();
}

function send(
  target: HookHost<Record<string, never>>,
  message: string,
  options?: { threadId?: string; appendUser?: boolean },
): Promise<boolean> {
  let pending!: Promise<boolean>;
  target.act(() => { pending = current.send(message, options); });
  return pending;
}

function retry(
  target: HookHost<Record<string, never>>,
  options?: { threadId?: string; threadMode?: AiThreadMode },
): Promise<void> {
  let pending!: Promise<void>;
  target.act(() => { pending = current.retry(options); });
  return pending;
}

function storedTurn(answer: string) {
  const oldMeta: AiMeta = {
    provider: "old-provider",
    model: "old-model",
    source: "user",
    contextPolicy: "metadata_only",
    context: { type: "finding", id: "f-old", label: "CVE-OLD" },
    contextPreview: {
      pointer: { type: "finding", id: "f-old" },
      label: "CVE-OLD",
      policy: "metadata_only",
      truncated: false,
      fields: ["cveId"],
      grounding: [{ kind: "finding", id: "f-old", label: "CVE-OLD", href: "/findings?q=CVE-OLD" }],
    },
    requestId: "stored-answer",
  };
  return {
    messages: [
      { role: "user" as const, text: "Stored question" },
      { role: "assistant" as const, text: answer, meta: oldMeta },
    ],
    oldMeta,
  };
}

function button(target: HookHost<Record<string, never>>, label: string) {
  const found = findNode(target.tree(), (element) =>
    nodeText(element).trim() === label && typeof element.props.onClick === "function",
  );
  if (!found) throw new Error(`No ${label} button in the hook-host tree`);
  return found;
}

function press(target: HookHost<Record<string, never>>, label: string): void {
  target.act(() => { (button(target, label).props.onClick as () => void)(); });
}

function done(persisted?: boolean): AiStreamEvent {
  return {
    type: "done",
    data: {
      usage: { promptTokens: 4, completionTokens: 2, estimated: false },
      finishReason: "stop",
      ...(persisted === undefined ? {} : { persisted }),
    },
  };
}

function meta(overrides: Partial<AiMeta> = {}): AiStreamEvent {
  return {
    type: "meta",
    data: {
      provider: "fixture",
      model: "model-1",
      source: "env",
      contextPolicy: "off",
      context: null,
      contextPreview: null,
      requestId: "request-1",
      ...overrides,
    },
  };
}

beforeEach(() => {
  calls = [];
  pointerMock.mockReset();
  pointerMock.mockReturnValue(null);
  streamMock.mockReset();
  streamMock.mockImplementation((body, signal, onEvent) => new Promise<void>((resolve, reject) => {
    calls.push({ body, signal, onEvent, resolve, reject });
  }));
});

afterEach(() => {
  host?.unmount();
  host = null;
  vi.restoreAllMocks();
});

describe("useAiChat", () => {
  it("starts idle and appends streamed assistant text through completion", async () => {
    const target = mount();
    expect(current.messages).toEqual([]);
    expect(current.status).toBe("idle");
    expect(current.error).toBeNull();

    const pending = send(target, "Explain CVE-1");
    expect(calls).toHaveLength(1);
    expect(current.messages).toEqual([{ role: "user", text: "Explain CVE-1" }]);
    expect(current.status).toBe("sending");

    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Hello" } }));
    expect(current.status).toBe("streaming");
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: " world" } }));
    expect(current.messages).toEqual([
      { role: "user", text: "Explain CVE-1" },
      { role: "assistant", text: "Hello world" },
    ]);

    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.status).toBe("done");
    expect(current.error).toBeNull();
  });

  it("returns true only when the stream completes with done and false for every failed path", async () => {
    const target = mount();

    const completed = send(target, "Complete");
    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await expect(completed).resolves.toBe(true);

    const errored = send(target, "Error event");
    target.act(() => calls[1].onEvent({
      type: "error",
      data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider failed" },
    }));
    calls[1].resolve();
    await expect(errored).resolves.toBe(false);

    const incomplete = send(target, "Incomplete");
    calls[2].resolve();
    await expect(incomplete).resolves.toBe(false);

    const transport = send(target, "Transport");
    calls[3].reject(new Error("socket closed"));
    await expect(transport).resolves.toBe(false);

    await expect(send(target, "   ")).resolves.toBe(false);
  });

  it("reuses the last user prompt without appending a duplicate when appendUser is false", async () => {
    const target = mount();
    target.act(() => current.hydrate([
      { role: "user", text: "Earlier question" },
      { role: "assistant", text: "Earlier answer" },
      { role: "user", text: "Retry this saved turn" },
    ]));

    const pending = send(target, "Retry this saved turn", { threadId: "thread-1", appendUser: false });
    expect(calls[0].body.message).toBe("Retry this saved turn");
    expect(calls[0].body.history).toEqual([
      { role: "user", content: "Earlier question" },
      { role: "assistant", content: "Earlier answer" },
    ]);
    expect(calls[0].body.threadId).toBe("thread-1");
    expect(current.messages.filter((message) => message.role === "user")).toHaveLength(2);

    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Recovered answer" } }));
    target.act(() => calls[0].onEvent(done(true)));
    calls[0].resolve();
    await expect(pending).resolves.toBe(true);
    await flush(target);
    expect(current.messages).toEqual([
      { role: "user", text: "Earlier question" },
      { role: "assistant", text: "Earlier answer" },
      { role: "user", text: "Retry this saved turn" },
      expect.objectContaining({ role: "assistant", text: "Recovered answer" }),
    ]);
  });

  it("resolves false when Stop aborts the send", async () => {
    const target = mount();
    const pending = send(target, "Stop this turn");
    expect(current.status).toBe("sending");

    target.act(() => current.stop());
    calls[0].reject(new DOMException("Aborted", "AbortError"));
    await expect(pending).resolves.toBe(false);
    await flush(target);
    expect(current.status).toBe("idle");
    expect(current.error).toBeNull();
  });

  it("keeps a done terminal state authoritative when the transport rejects afterwards", async () => {
    const target = mount();
    const pending = send(target, "Finish then fail");
    target.act(() => calls[0].onEvent(meta()));
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Complete answer" } }));
    target.act(() => calls[0].onEvent(done(true)));

    calls[0].reject(new Error("socket closed after done"));
    await expect(pending).resolves.toBe(true);
    await flush(target);
    expect(current.status).toBe("done");
    expect(current.error).toBeNull();
    expect(current.messages.at(-1)).toMatchObject({ role: "assistant", text: "Complete answer" });
  });

  it("sends an owner thread id and exposes the server's persisted verdict", async () => {
    const target = mount();
    const pending = send(target, "Saved question", { threadId: "thread-1" });
    expect(calls[0].body.threadId).toBe("thread-1");
    expect(current.persisted).toBeNull();
    target.act(() => calls[0].onEvent(done(false)));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.persisted).toBe(false);
    expect(current.messages[0]).toEqual({ role: "user", text: "Saved question" });
  });

  it("hydrates stored messages with their exact per-turn manifests without dispatching chat", async () => {
    const target = mount();
    const preview: AiContextPreview = {
      pointer: { type: "finding", id: "f-1" },
      label: "CVE-1",
      policy: "metadata_only",
      truncated: false,
      fields: ["cveId"],
      grounding: [{ kind: "finding", id: "f-1", label: "CVE-1", href: "/findings?q=CVE-1" }],
    };
    const stamp: AiMeta = {
      provider: "fixture",
      model: "model-1",
      source: "user",
      contextPolicy: "metadata_only",
      context: { type: "finding", id: "f-1", label: "CVE-1" },
      contextPreview: preview,
      requestId: "stored-message-1",
    };
    target.act(() => current.hydrate([
      { role: "user", text: "Stored question" },
      { role: "assistant", text: "Stored answer", meta: stamp },
    ]));
    expect(calls).toHaveLength(0);
    expect(current.messages).toEqual([
      { role: "user", text: "Stored question" },
      { role: "assistant", text: "Stored answer", meta: stamp },
    ]);
    expect(current.status).toBe("done");
    expect(current.persisted).toBeNull();
  });

  it("sends saved retry mode without message/history and keeps one user plus one answer", async () => {
    const target = mount();
    target.act(() => current.hydrate([
      { role: "user", text: "Stored question" },
      { role: "assistant", text: "Old failed partial" },
    ]));
    const pending = retry(target, { threadId: "thread-1", threadMode: "retry" });
    expect(calls[0].body).toEqual({
      threadId: "thread-1",
      threadMode: "retry",
      pagePath: "/findings",
    });
    target.act(() => calls[0].onEvent(meta({ model: "retry-model" })));
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Retried answer" } }));
    target.act(() => calls[0].onEvent(done(true)));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages).toEqual([
      { role: "user", text: "Stored question" },
      { role: "assistant", text: "Retried answer", meta: meta({ model: "retry-model" }).data },
    ]);
    expect(current.messages.filter((message) => message.role === "user")).toHaveLength(1);
    expect(current.messages.filter((message) => message.role === "assistant")).toHaveLength(1);
    expect(current.persisted).toBe(true);
  });

  it("retries a resumed saved thread that ends on an unanswered user turn", async () => {
    const target = mount();
    target.act(() => current.hydrate([{ role: "user", text: "Stored unanswered question" }]));
    const pending = retry(target, { threadId: "thread-1", threadMode: "retry" });
    expect(calls[0].body).toEqual({
      threadId: "thread-1",
      threadMode: "retry",
      pagePath: "/findings",
    });
    expect(calls[0].body.message).toBeUndefined();
    expect(calls[0].body.history).toBeUndefined();
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Recovered after resume" } }));
    target.act(() => calls[0].onEvent(done(true)));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages).toEqual([
      { role: "user", text: "Stored unanswered question" },
      { role: "assistant", text: "Recovered after resume" },
    ]);
    expect(current.messages.filter((message) => message.role === "user")).toHaveLength(1);
  });

  it("saved retry refusal leaves one user, removes the stale partial, and preserves prior persistence", async () => {
    const target = mount();
    target.act(() => current.hydrate([
      { role: "user", text: "Stored question" },
      { role: "assistant", text: "Old failed partial" },
    ]));
    const pending = retry(target, { threadId: "thread-1", threadMode: "retry" });
    target.act(() => calls[0].onEvent({
      type: "error",
      data: { code: "AI_THREAD_TURN_STATE", message: "Retry requires an unanswered user turn." },
    }));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages).toEqual([{ role: "user", text: "Stored question" }]);
    expect(current.status).toBe("error");
    expect(current.error).toEqual({ code: "AI_THREAD_TURN_STATE", message: "Retry requires an unanswered user turn." });
    expect(current.persisted, "a refusal must not invent a not-saved verdict").toBeNull();
  });

  it("saved regenerate replaces exactly one answer and omits message/history", async () => {
    const target = mount();
    const stored = storedTurn("Old saved answer");
    target.act(() => current.hydrate(stored.messages));
    const pending = retry(target, { threadId: "thread-1", threadMode: "regenerate" });
    expect(calls[0].body).toEqual({
      threadId: "thread-1",
      threadMode: "regenerate",
      pagePath: "/findings",
    });
    target.act(() => calls[0].onEvent(meta({ model: "replacement-model" })));
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Replacement " } }));
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "answer" } }));
    target.act(() => calls[0].onEvent(done(true)));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages).toHaveLength(2);
    expect(current.messages[0]).toEqual({ role: "user", text: "Stored question" });
    expect(current.messages[1]).toMatchObject({ role: "assistant", text: "Replacement answer", meta: { model: "replacement-model" } });
  });

  it("saved regenerate failure restores the old answer and keeps it saved", async () => {
    const target = mount();
    const stored = storedTurn("Old saved answer");
    target.act(() => current.hydrate(stored.messages));
    const pending = retry(target, { threadId: "thread-1", threadMode: "regenerate" });
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Broken new answer" } }));
    target.act(() => calls[0].onEvent({
      type: "error",
      data: { code: "AI_THREAD_TURN_STATE", message: "Regenerate requires an assistant turn." },
    }));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages).toEqual(stored.messages);
    expect(current.status).toBe("error");
    expect(current.error?.code).toBe("AI_THREAD_TURN_STATE");
    expect(current.persisted).toBe(true);
    expect(current.threadMode).toBe("regenerate");
  });

  it("saved regenerate done.persisted=false restores the old answer, manifest and saved state", async () => {
    const target = mount();
    const stored = storedTurn("Old saved answer");
    target.act(() => current.hydrate(stored.messages));
    const pending = retry(target, { threadId: "thread-1", threadMode: "regenerate" });
    target.act(() => calls[0].onEvent({ type: "meta", data: meta({ model: "unsaved-replacement" }).data as AiMeta }));
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "New answer that did not persist" } }));
    target.act(() => calls[0].onEvent(done(false)));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages).toEqual(stored.messages);
    expect(current.status).toBe("done");
    expect(current.persisted).toBe(true);
    expect(current.notice).toBe("New answer not saved; previous answer kept.");
  });

  it("saved regenerate stop restores the old answer and returns to done", async () => {
    const target = mount();
    const stored = storedTurn("Old saved answer");
    target.act(() => current.hydrate(stored.messages));
    const pending = retry(target, { threadId: "thread-1", threadMode: "regenerate" });
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Unwanted draft" } }));
    target.act(() => current.stop());
    calls[0].reject(new DOMException("Aborted", "AbortError"));
    await pending.catch(() => undefined);
    await flush(target);
    expect(current.messages).toEqual(stored.messages);
    expect(current.status).toBe("done");
    expect(current.persisted).toBe(true);
    expect(current.notice).toBe("New answer not saved; previous answer kept.");
  });

  it("never promotes an unsaved previous answer when regenerate restores it", async () => {
    const target = mount();
    const first = send(target, "Unsaved question", { threadId: "thread-1" });
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Unsaved old answer" } }));
    target.act(() => calls[0].onEvent(done(false)));
    calls[0].resolve();
    await first;
    await flush(target);
    expect(current.persisted).toBe(false);

    const pending = retry(target, { threadId: "thread-1", threadMode: "regenerate" });
    target.act(() => calls[1].onEvent({ type: "delta", data: { text: "Replacement draft" } }));
    target.act(() => current.stop());
    calls[1].reject(new DOMException("Aborted", "AbortError"));
    await pending.catch(() => undefined);
    await flush(target);
    expect(current.messages).toEqual([
      { role: "user", text: "Unsaved question" },
      { role: "assistant", text: "Unsaved old answer" },
    ]);
    expect(current.status).toBe("done");
    expect(current.persisted).toBe(false);
  });

  it("keeps local retry's replace-and-resend behavior without threadMode", async () => {
    const target = mount();
    target.act(() => current.hydrate([
      { role: "user", text: "Local question" },
      { role: "assistant", text: "Local partial" },
    ]));
    const pending = retry(target);
    expect(calls[0].body.message).toBe("Local question");
    expect(calls[0].body.threadMode).toBeUndefined();
    expect(calls[0].body.threadId).toBeUndefined();
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Local recovered" } }));
    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages).toEqual([
      { role: "user", text: "Local question" },
      { role: "assistant", text: "Local recovered" },
    ]);
  });

  it("stamps each assistant turn with its own meta and keeps the stamps out of the request history", async () => {
    const target = mount();
    const firstMeta = meta().data as AiMeta;
    const first = send(target, "First question");
    target.act(() => calls[0].onEvent(meta()));
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "First answer" } }));
    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await first;
    await flush(target);

    const secondMeta: AiMeta = {
      provider: "anthropic",
      model: "model-2",
      source: "tenant",
      contextPolicy: "metadata_only",
      context: { type: "finding", id: "f-1", label: "CVE-2026-1234" },
      contextPreview: null,
      requestId: "request-2",
    };
    const second = send(target, "Second question");
    target.act(() => calls[1].onEvent({ type: "meta", data: secondMeta }));
    target.act(() => calls[1].onEvent({ type: "delta", data: { text: "Second answer" } }));
    target.act(() => calls[1].onEvent(done()));
    calls[1].resolve();
    await second;
    await flush(target);

    expect(current.messages).toEqual([
      { role: "user", text: "First question" },
      { role: "assistant", text: "First answer", meta: firstMeta },
      { role: "user", text: "Second question" },
      { role: "assistant", text: "Second answer", meta: secondMeta },
    ]);
    expect(calls[1].body.history).toEqual([
      { role: "user", content: "First question" },
      { role: "assistant", content: "First answer" },
    ]);
  });

  it("keeps each turn's context preview with that turn's answer and out of the request history", async () => {
    const target = mount();
    const findingPreview: AiContextPreview = {
      pointer: { type: "finding", id: "f-1" },
      label: "CVE-2026-1234",
      policy: "metadata_only",
      truncated: false,
      fields: ["cveId", "packageName"],
      grounding: [{ kind: "finding", id: "f-1", label: "CVE-2026-1234", href: "/findings?q=CVE-2026-1234" }],
    };
    const devicePreview: AiContextPreview = {
      pointer: { type: "device", id: "d-1" },
      label: "web-01",
      policy: "full",
      truncated: true,
      fields: ["hostname", "findings.cveId"],
      grounding: [{ kind: "device", id: "d-1", label: "web-01", href: "/devices/d-1" }],
    };

    const first = send(target, "First question");
    target.act(() => calls[0].onEvent(meta({ contextPreview: findingPreview })));
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "First answer" } }));
    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await first;
    await flush(target);

    const second = send(target, "Second question");
    target.act(() => calls[1].onEvent(meta({ contextPreview: devicePreview })));
    target.act(() => calls[1].onEvent({ type: "delta", data: { text: "Second answer" } }));
    target.act(() => calls[1].onEvent(done()));
    calls[1].resolve();
    await second;
    await flush(target);

    expect(current.messages[1]).toMatchObject({ role: "assistant", meta: { contextPreview: findingPreview } });
    expect(current.messages[3]).toMatchObject({ role: "assistant", meta: { contextPreview: devicePreview } });
    expect(calls[1].body.history).toEqual([
      { role: "user", content: "First question" },
      { role: "assistant", content: "First answer" },
    ]);
    expect(JSON.stringify(calls[1].body)).not.toContain("/findings?q=");
  });

  it("attaches a late meta frame to the assistant answer that already started streaming", async () => {
    const target = mount();
    const pending = send(target, "Late metadata");
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Partial answer" } }));
    const late = meta({ model: "late-model", requestId: "request-late" });
    target.act(() => calls[0].onEvent(late));
    expect(current.messages).toEqual([
      { role: "user", text: "Late metadata" },
      { role: "assistant", text: "Partial answer", meta: late.data },
    ]);
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: " continues" } }));
    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.messages[1]).toMatchObject({ role: "assistant", text: "Partial answer continues", meta: late.data });
  });

  it("sends bounded conversation history and only the context pointer, never owner/label/record data", async () => {
    pointerMock.mockReturnValue({
      owner: "owner-secret",
      type: "finding",
      id: "f-1",
      label: "CVE-2026-1234",
      secret: "raw-finding-json",
    } as ReturnType<typeof usePageContext>);
    const target = mount();

    const first = send(target, "First question");
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "First answer" } }));
    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await first;
    await flush(target);

    const second = send(target, "Follow-up");
    expect(calls[1].body).toEqual({
      message: "Follow-up",
      history: [
        { role: "user", content: "First question" },
        { role: "assistant", content: "First answer" },
      ],
      context: { type: "finding", id: "f-1" },
      includeContext: true,
      pagePath: "/findings",
    });
    const wire = JSON.stringify(calls[1].body);
    expect(wire).not.toContain("owner-secret");
    expect(wire).not.toContain("CVE-2026-1234");
    expect(wire).not.toContain("raw-finding-json");

    target.act(() => calls[1].onEvent(done()));
    calls[1].resolve();
    await second;
    await flush(target);
  });

  it("Stop aborts, invalidates late chunks, and moves keyboard focusability back to Send", async () => {
    const target = mount();
    const pending = send(target, "Long answer");
    expect(calls[0].signal.aborted).toBe(false);
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Before stop" } }));

    const busyStops = tabOrder(target.tree(), new Set(["button"]));
    expect(busyStops.map((stop) => accessibleName(stop.el))).toEqual(["Stop", "Clear"]);
    press(target, "Stop");
    expect(calls[0].signal.aborted).toBe(true);
    expect(current.status).toBe("idle");

    // A transport that ignores abort still cannot paint: LatestRequest's
    // version, not the signal alone, is the correctness boundary.
    target.act(() => {
      calls[0].onEvent({ type: "delta", data: { text: " late" } });
      calls[0].onEvent(done());
      calls[0].reject(new DOMException("The operation was aborted", "AbortError"));
    });
    await pending;
    await flush(target);
    expect(current.messages).toEqual([
      { role: "user", text: "Long answer" },
      { role: "assistant", text: "Before stop" },
    ]);
    expect(current.status).toBe("idle");

    const idleStops = tabOrder(target.tree(), new Set(["button"]));
    expect(idleStops.map((stop) => accessibleName(stop.el))).toEqual(["Send", "Clear"]);
  });

  it("an error event preserves the prompt and any partial answer", async () => {
    const target = mount();
    const pending = send(target, "Keep my prompt");
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Partial" } }));
    target.act(() => calls[0].onEvent({
      type: "error",
      data: { code: "AI_PROVIDER_UNAVAILABLE", message: "The provider is unavailable." },
    }));
    calls[0].resolve();
    await pending;
    await flush(target);

    expect(current.status).toBe("error");
    expect(current.error).toEqual({ code: "AI_PROVIDER_UNAVAILABLE", message: "The provider is unavailable." });
    expect(current.messages).toEqual([
      { role: "user", text: "Keep my prompt" },
      { role: "assistant", text: "Partial" },
    ]);
    expect(nodeText(target.tree())).toContain("Keep my prompt");
  });

  it("clear aborts in-flight work and resets messages, status, and error", async () => {
    const target = mount();
    const pending = send(target, "Discard me");
    expect(calls[0].signal.aborted).toBe(false);
    press(target, "Clear");
    expect(calls[0].signal.aborted).toBe(true);
    expect(current.messages).toEqual([]);
    expect(current.status).toBe("idle");
    expect(current.error).toBeNull();

    target.act(() => {
      calls[0].onEvent({ type: "delta", data: { text: "late" } });
      calls[0].reject(new DOMException("The operation was aborted", "AbortError"));
    });
    await pending;
    await flush(target);
    expect(current.messages).toEqual([]);
    expect(current.status).toBe("idle");
  });

  it("a newer send aborts the older request and only the newer version can append", async () => {
    const target = mount();
    const first = send(target, "First");
    const second = send(target, "Second");
    expect(calls).toHaveLength(2);
    expect(calls[0].signal.aborted).toBe(true);
    expect(calls[1].signal.aborted).toBe(false);
    expect(calls[1].body.history).toEqual([{ role: "user", content: "First" }]);

    target.act(() => {
      calls[0].onEvent({ type: "delta", data: { text: "stale" } });
      calls[0].reject(new DOMException("The operation was aborted", "AbortError"));
      calls[1].onEvent({ type: "delta", data: { text: "fresh" } });
    });
    await first;
    expect(current.messages).toEqual([
      { role: "user", text: "First" },
      { role: "user", text: "Second" },
      { role: "assistant", text: "fresh" },
    ]);

    target.act(() => calls[1].onEvent(done()));
    calls[1].resolve();
    await second;
    await flush(target);
  });

  it("preserves transcript order and prior history for two sends in one act", async () => {
    const target = mount();
    let first!: Promise<boolean>;
    let second!: Promise<boolean>;
    target.act(() => {
      first = current.send("First");
      second = current.send("Second");
    });

    expect(calls).toHaveLength(2);
    expect(calls[0].signal.aborted).toBe(true);
    expect(calls[1].body.history).toEqual([{ role: "user", content: "First" }]);

    target.act(() => calls[1].onEvent({ type: "delta", data: { text: "Second answer" } }));
    expect(current.messages).toEqual([
      { role: "user", text: "First" },
      { role: "user", text: "Second" },
      { role: "assistant", text: "Second answer" },
    ]);

    target.act(() => {
      calls[0].onEvent({ type: "delta", data: { text: "stale" } });
      calls[0].reject(new DOMException("The operation was aborted", "AbortError"));
    });
    await first;
    target.act(() => calls[1].onEvent(done()));
    calls[1].resolve();
    await second;
    await flush(target);
    expect(current.status).toBe("done");
  });

  it("unmount aborts the live request", async () => {
    const target = mount();
    const pending = send(target, "Unmount me");
    expect(calls[0].signal.aborted).toBe(false);
    target.unmount();
    host = null;
    expect(calls[0].signal.aborted).toBe(true);
    calls[0].reject(new DOMException("The operation was aborted", "AbortError"));
    await pending;
  });

  it("turns a rejected transport into an error without losing the prompt", async () => {
    const target = mount();
    const pending = send(target, "Network failed");
    calls[0].reject(new Error("socket closed"));
    await pending;
    await flush(target);
    expect(current.status).toBe("error");
    expect(current.error).toEqual({ code: "AI_TRANSPORT_FAILED", message: "The AI request failed." });
    expect(current.messages).toEqual([{ role: "user", text: "Network failed" }]);
  });

  it("does not dispatch an empty prompt", async () => {
    const target = mount();
    await send(target, "   ");
    expect(calls).toHaveLength(0);
    expect(current.messages).toEqual([]);
    expect(current.status).toBe("idle");
  });

  it("reports clean EOF after meta instead of treating metadata as completion", async () => {
    const target = mount();
    const pending = send(target, "Meta only");
    target.act(() => calls[0].onEvent(meta()));
    expect(current.status).toBe("sending");
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.status).toBe("error");
    expect(current.error).toEqual({
      code: "AI_INCOMPLETE_STREAM",
      message: "The AI response ended before completion.",
    });
  });

  it("reports premature EOF after deltas and meta while preserving the partial answer", async () => {
    const target = mount();
    const pending = send(target, "Complete properly");
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: "Partial" } }));
    target.act(() => calls[0].onEvent(meta()));
    expect(current.status).toBe("streaming");
    calls[0].resolve();
    await pending;
    await flush(target);
    expect(current.status).toBe("error");
    expect(current.error).toEqual({
      code: "AI_INCOMPLETE_STREAM",
      message: "The AI response ended before completion.",
    });
    expect(current.messages).toEqual([
      { role: "user", text: "Complete properly" },
      { role: "assistant", text: "Partial", meta: meta().data },
    ]);
  });

  it("keeps prompts and responses in memory only", async () => {
    const target = mount();
    const storageWrite = vi.spyOn(localStorage, "setItem");
    const logSpies = ["log", "info", "warn", "error", "debug"].map((method) =>
      vi.spyOn(console, method as "log").mockImplementation(() => undefined),
    );
    const prompt = "sensitive-prompt-7f3a";
    const response = "sensitive-response-9c2b";
    const pending = send(target, prompt);
    target.act(() => calls[0].onEvent({ type: "delta", data: { text: response } }));
    target.act(() => calls[0].onEvent(done()));
    calls[0].resolve();
    await pending;
    await flush(target);

    expect(current.messages).toEqual([
      { role: "user", text: prompt },
      { role: "assistant", text: response },
    ]);
    expect(storageWrite).not.toHaveBeenCalled();
    for (const spy of logSpies) expect(spy).not.toHaveBeenCalled();
  });
});
