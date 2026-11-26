import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TextField } from "@heroui/react";
import { createHookHost, findNode, nodeText, provesTextAbsent, treeHasText } from "../lib/hook-host";

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "./api";
import { AccountModal } from "./account-modal";

/**
 * Account security is the console half of MFA. The API and the login form
 * already supported it, but nothing exposed enrollment - the Users table's MFA
 * column could only ever read "—". These tests drive the REAL modal through the
 * hook host, so the state machine (off -> setup -> secret -> enable -> on ->
 * disable) is exercised, not just the source.
 */
async function pump(host: any, rounds = 24): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

type OpenFlag = { current: boolean };

/**
 * The hook host executes one root component. Calling the real modal here keeps
 * its hooks and returned element tree in that root instance, while the mutable
 * flag lets the test close and reopen without mutating host props directly.
 */
function MutableAccountModal({ flag }: { flag: OpenFlag }) {
  return AccountModal({
    open: flag.current,
    onClose: () => { flag.current = false; },
  });
}

const hosts: any[] = [];
const host = (flag: OpenFlag = { current: true }) => {
  const h = createHookHost(MutableAccountModal, { flag });
  hosts.push(h);
  return h;
};

const press = (h: any, label: string) => {
  const el = findNode(h.tree(), (e: any) => typeof e.props?.onPress === "function" && nodeText(e).includes(label));
  if (!el) throw new Error(`no pressable labelled ${label}`);
  h.act(() => (el.props as any).onPress());
};

const field = (h: any) => {
  const el = findNode(h.tree(), (e: any) => e.type === TextField);
  if (!el) throw new Error("no TextField in the account modal");
  return el as any;
};

const type = (h: any, value: string) => h.act(() => field(h).props.onChange(value));

describe("Account security — MFA enrollment", () => {
  beforeEach(() => {
    (fetchApi as any).mockReset();
    (fetchApi as any).mockImplementation(async (path: string, init: any) => {
      if (path === "/auth/me") return { email: "admin@vmr.local", role: "SuperAdmin", mfaEnabled: false };
      if (path === "/auth/mfa/setup") return { secret: "JBSWY3DPEHPK3PXP", otpauthUrl: "otpauth://totp/VMR:admin?secret=JBSWY3DPEHPK3PXP" };
      if (path === "/auth/mfa/enable") {
        expect(init.json).toEqual({ code: "123456" });
        return { ok: true, mfaEnabled: true };
      }
      if (path === "/auth/mfa/disable") {
        expect(init.json).toEqual({ password: "Admin123!" });
        return { ok: true, mfaEnabled: false };
      }
      return {};
    });
  });

  afterEach(() => {
    for (const h of hosts.splice(0)) h.unmount();
  });

  it("shows the account and MFA OFF, then enrolls with a valid code and can disable again", async () => {
    const h = host();
    await pump(h);

    expect(treeHasText(h.tree(), "admin@vmr.local")).toBe(true);
    expect(treeHasText(h.tree(), "MFA OFF")).toBe(true);
    expect(treeHasText(h.tree(), "Set up authenticator")).toBe(true);

    press(h, "Set up authenticator");
    await pump(h);
    // The secret is shown for manual entry and the code field appears.
    expect(treeHasText(h.tree(), "JBSWY3DPEHPK3PXP")).toBe(true);
    expect(treeHasText(h.tree(), "otpauth://totp/VMR:admin")).toBe(true);

    type(h, "123456");
    await pump(h);
    press(h, "Enable MFA");
    await pump(h);

    expect(treeHasText(h.tree(), "MFA ON")).toBe(true);
    expect(treeHasText(h.tree(), "MFA is on. You will be asked for a code at every sign-in.")).toBe(true);
    expect(treeHasText(h.tree(), "JBSWY3DPEHPK3PXP")).toBe(false);

    // Disabling requires the password field the API expects.
    type(h, "Admin123!");
    await pump(h);
    press(h, "Disable MFA");
    await pump(h);
    expect(treeHasText(h.tree(), "MFA OFF")).toBe(true);
    expect(treeHasText(h.tree(), "MFA is off. Your password is the only factor again.")).toBe(true);
  });

  it("discards a setup response that arrives after close and starts reopened enrollment empty", async () => {
    const staleSecret = "STALESECRET123456";
    const staleUri = "otpauth://totp/VMR:admin?secret=STALESECRET123456";
    const freshSecret = "FRESHSECRET123456";
    let resolveStale!: (value: any) => void;
    let setupCalls = 0;

    (fetchApi as any).mockImplementation(async (path: string) => {
      if (path === "/auth/me") return { email: "admin@vmr.local", role: "SuperAdmin", mfaEnabled: false };
      if (path === "/auth/mfa/setup") {
        setupCalls += 1;
        if (setupCalls === 1) {
          return new Promise((resolve) => { resolveStale = resolve; });
        }
        return { secret: freshSecret, otpauthUrl: "otpauth://totp/VMR:admin?secret=FRESHSECRET123456" };
      }
      return {};
    });

    const flag = { current: true };
    const h = host(flag);
    await pump(h);
    press(h, "Set up authenticator");
    await pump(h);
    expect(setupCalls).toBe(1);
    expect(resolveStale).toBeTypeOf("function");

    press(h, "Close");
    await pump(h);
    expect(flag.current).toBe(false);

    resolveStale({ secret: staleSecret, otpauthUrl: staleUri });
    await pump(h);

    flag.current = true;
    await pump(h);
    expect(treeHasText(h.tree(), "MFA OFF")).toBe(true);
    expect(provesTextAbsent(h.tree(), staleSecret)).toBe(true);
    expect(provesTextAbsent(h.tree(), staleUri)).toBe(true);

    // Positive control: the same real setup path still renders a current seed.
    press(h, "Set up authenticator");
    await pump(h);
    expect(setupCalls).toBe(2);
    expect(treeHasText(h.tree(), freshSecret)).toBe(true);
    expect(provesTextAbsent(h.tree(), staleSecret)).toBe(true);
  });

  it("ignores a superseded setup response while the modal remains open", async () => {
    const staleSecret = "OLDERSECRET123456";
    const currentSecret = "NEWERSECRET123456";
    let resolveStale!: (value: any) => void;
    let setupCalls = 0;

    (fetchApi as any).mockImplementation(async (path: string) => {
      if (path === "/auth/me") return { email: "admin@vmr.local", role: "SuperAdmin", mfaEnabled: false };
      if (path === "/auth/mfa/setup") {
        setupCalls += 1;
        if (setupCalls === 1) return new Promise((resolve) => { resolveStale = resolve; });
        return { secret: currentSecret, otpauthUrl: "otpauth://totp/VMR:admin?secret=NEWERSECRET123456" };
      }
      return {};
    });

    const h = host();
    await pump(h);
    press(h, "Set up authenticator");
    await pump(h);
    press(h, "Set up authenticator");
    await pump(h);
    expect(setupCalls).toBe(2);
    expect(treeHasText(h.tree(), currentSecret)).toBe(true);

    resolveStale({ secret: staleSecret, otpauthUrl: "otpauth://totp/VMR:admin?secret=OLDERSECRET123456" });
    await pump(h);

    expect(treeHasText(h.tree(), currentSecret)).toBe(true);
    expect(provesTextAbsent(h.tree(), staleSecret)).toBe(true);
  });
});
