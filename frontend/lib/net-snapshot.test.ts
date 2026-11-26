import { describe, expect, it } from "vitest";
import { portLabel, portProcessLabel } from "./net-snapshot.js";

describe("portProcessLabel", () => {
  it("turns an ss users:((...)) column into a process name and pid", () => {
    expect(portProcessLabel('users:(("avahi-daemon",pid=929,fd=12))')).toBe("avahi-daemon (pid 929)");
  });

  it("keeps a bare process name", () => {
    expect(portProcessLabel("sshd")).toBe("sshd");
    expect(portProcessLabel("")).toBe("");
    expect(portProcessLabel(null)).toBe("");
  });
});

describe("portLabel", () => {
  it("never prints a port without its protocol", () => {
    expect(portLabel({ port: "5353", proto: "udp" })).toBe("5353/udp");
    expect(portLabel({ local_port: 443, protocol: "tcp" })).toBe("443/tcp");
  });

  it("falls back honestly when the port is absent", () => {
    expect(portLabel({ proto: "udp" })).toBe("udp");
    expect(portLabel({})).toBe("—");
    expect(portLabel(null)).toBe("—");
  });
});
