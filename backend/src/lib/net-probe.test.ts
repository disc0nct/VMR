import { describe, it, expect, vi } from "vitest";

// The probe's published contract is "answers null when it cannot know", NEVER a
// rejection: every caller feeds its answer straight into list ordering. On a
// host with no IPv4 stack, or an fd-starved process, `dgram.createSocket()`
// throws SYNCHRONOUSLY — it used to be constructed outside the guarded region,
// so the promise rejected and the doc comment was a lie. The next caller that
// did not wrap it would have taken down the request.
//
// Mocking the module (not the probe) is deliberate: it is the only way to reach
// the synchronous-throw path, and it is a returned VALUE rather than a failure
// injected into a caught call, so the vitest `vi.mock` caveat does not apply.
vi.mock("node:dgram", () => ({
  default: {
    createSocket: () => {
      throw new Error("EAFNOSUPPORT: address family not supported");
    },
  },
}));

describe("probeDefaultRouteAddress when the socket cannot be created", () => {
  it("resolves null instead of rejecting", async () => {
    const { probeDefaultRouteAddress } = await import("./net.js");
    await expect(probeDefaultRouteAddress(10)).resolves.toBeNull();
  });
});
