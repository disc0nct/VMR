import { describe, it, expect, vi } from "vitest";

/**
 * The POSITIVE control for the default-route probe.
 *
 * `net-probe.test.ts` proves the failure path (a socket that cannot be created
 * resolves null). `net.test.ts` proves "null or a dotted IPv4", which is
 * conditional — so on a runner where the probe can never answer, nothing proved
 * it ever CAN. Break the implementation itself (wrong `connect` arguments, a
 * `udp6` socket, the callback never wired) and both of those stay green.
 *
 * So this file substitutes a socket that behaves like the real one and asserts
 * the probe's answer AND the call it makes to get it. A returned value, not a
 * failure injected into a caught call, so the `vi.mock` caveat in AGENTS.md
 * does not apply.
 */
const fake = vi.hoisted(() => ({
  answer: "10.7.7.7" as string | null,
  calls: [] as Array<{ port?: number; host?: string }>,
}));

vi.mock("node:dgram", () => {
  const sock: any = {
    on() { return sock; },
    connect(port: number, host: string, cb: () => void) {
      fake.calls.push({ port, host });
      cb();
      return sock;
    },
    address() {
      return fake.answer ? { address: fake.answer, family: "IPv4", port: 51423 } : {};
    },
    close() {},
    unref() { return sock; },
    send() {},
  };
  return { default: { createSocket: () => sock } };
});

describe("probeDefaultRouteAddress (positive control)", () => {
  it("asks the route table for the default route and returns its source address", async () => {
    const { probeDefaultRouteAddress } = await import("./net.js");
    // Unique timeout so this file's probe cannot be served from the module-level
    // cache another test in this worker may have filled (same file, fresh
    // module instance — but the cache is keyed by time, not arguments).
    await expect(probeDefaultRouteAddress(1234)).resolves.toBe("10.7.7.7");
    // POSITIVE CONTROL on the call itself: a probe that resolved the right value
    // without doing a UDP `connect` would not answer "which adapter is the
    // machine using". It targets the DNS port on a public resolver and sends
    // nothing.
    expect(fake.calls).toEqual([{ port: 53, host: "1.1.1.1" }]);
  });
});
