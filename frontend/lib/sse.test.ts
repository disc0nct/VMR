import { describe, expect, it } from "vitest";
import { drainSseFrames } from "./sse";

describe("drainSseFrames", () => {
  it("drains complete LF-delimited frames and retains a partial frame verbatim", () => {
    const result = drainSseFrames(
      'event: delta\ndata: {"text":"one"}\n\nevent: done\ndata: {"finishReason":"stop"}\n\nevent: meta\ndata: {"provider":"fixture"}',
    );
    expect(result.events).toEqual([
      { event: "delta", data: '{"text":"one"}' },
      { event: "done", data: '{"finishReason":"stop"}' },
    ]);
    expect(result.rest).toBe('event: meta\ndata: {"provider":"fixture"}');
  });

  it("accepts CRLF delimiters without leaking carriage returns into fields", () => {
    const result = drainSseFrames('event: delta\r\ndata: {"text":"two"}\r\n\r\n');
    expect(result).toEqual({
      events: [{ event: "delta", data: '{"text":"two"}' }],
      rest: "",
    });
  });

  it("ignores comments and unknown fields, joins multiline data, and preserves ids", () => {
    const result = drainSseFrames(
      ': heartbeat\nid: 42\nretry: 1000\nevent: meta\ndata: {"provider":\ndata: "fixture"}\n\n',
    );
    expect(result.events).toEqual([
      { event: "meta", data: '{"provider":\n"fixture"}', id: "42" },
    ]);
  });

  it("defaults to message, removes only one leading space, and resets the event per frame", () => {
    const result = drainSseFrames(
      'data:  leading-space\n\nevent: delta\ndata:next\n\ndata\n\n',
    );
    expect(result.events).toEqual([
      { event: "message", data: " leading-space" },
      { event: "delta", data: "next" },
      { event: "message", data: "" },
    ]);
  });

  it("keeps [DONE] as data for the transport to interpret", () => {
    expect(drainSseFrames("data: [DONE]\n\n").events).toEqual([
      { event: "message", data: "[DONE]" },
    ]);
  });

  it("does not dispatch comment-only or field-only frames", () => {
    expect(drainSseFrames(": heartbeat\n\nevent: delta\nid: 7\n\n").events).toEqual([]);
  });

  it("retains a frame when its CRLF delimiter is split across chunks", () => {
    const first = drainSseFrames('event: delta\r\ndata: {"text":"split"}\r\n\r');
    expect(first.events).toEqual([]);
    expect(first.rest).toBe('event: delta\r\ndata: {"text":"split"}\r\n\r');

    const second = drainSseFrames(first.rest + "\n");
    expect(second).toEqual({
      events: [{ event: "delta", data: '{"text":"split"}' }],
      rest: "",
    });
  });
});
