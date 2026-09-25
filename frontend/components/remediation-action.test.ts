import { describe, it, expect, vi, afterEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { pickRemediationAction, isKernelPinnedName } from "./format";
import { submitRemediationTask } from "./remediation-actions";
import { dispatchOutcome } from "../lib/remediation-contract";

// Round-6: version-named kernel packages (linux-headers-5.15.0-46-generic)
// cannot be apt-upgraded - the only honest remediation is REMOVING the
// superseded package (purge). pickRemediationAction must route them there so
// the UI's Remediate button creates the right action instead of a doomed
// pkg_update.

describe("isKernelPinnedName", () => {
  it("matches version-named kernel families only", () => {
    expect(isKernelPinnedName("linux-headers-5.15.0-46-generic")).toBe(true);
    expect(isKernelPinnedName("linux-image-6.2.0-39-generic")).toBe(true);
    expect(isKernelPinnedName("linux-modules-extra-5.15.0-46-generic")).toBe(true);
    expect(isKernelPinnedName("linux-hwe-5.15-headers-5.15.0-46")).toBe(true); // QA F7.2 split shape
    expect(isKernelPinnedName("linux-headers-5.15.0-46-generic-hwe-20.04")).toBe(true);
    expect(isKernelPinnedName("linux-hwe-tools-5.15")).toBe(false);
    expect(isKernelPinnedName("linux-headers-generic")).toBe(false);
    expect(isKernelPinnedName("linux-lts-xenial-headers-generic")).toBe(false);
    expect(isKernelPinnedName("openssl")).toBe(false);
  });
});

describe("pickRemediationAction kernel purge routing", () => {
  it("routes pinned kernel packages to software_remove with purge", () => {
    const f = {
      evidenceJson: { software: { name: "linux-headers-5.15.0-46-generic", version: "5.15.0-46.49", vendor: "debian" } },
      vulnerability: { fixedVersion: "5.15.0-138.148~20.04.1" },
    };
    const r = pickRemediationAction(f);
    expect(r?.action).toBe("software_remove");
    expect(r?.pkg).toBe("linux-headers-5.15.0-46-generic");
    expect((r as any)?.purge).toBe(true);
  });
  it("non-kernel debian packages still pkg_update", () => {
    const f = { evidenceJson: { software: { name: "libssl1.1", version: "1.1.1f", vendor: "debian" } }, vulnerability: { fixedVersion: "1.1.1f-1ubuntu2.8" } };
    expect(pickRemediationAction(f)?.action).toBe("pkg_update");
  });
  it("refuses (null) when no real package exists: OS labels and lockfile targets never become action pkgs", () => {
    const osLabel = { evidenceJson: { os: { product: "windows", release: "7" }, pkg: "Windows 7 (7601)", target: "/" }, vulnerability: { fixedVersion: "none" } };
    expect(pickRemediationAction(osLabel)).toBeNull();
    const lock = { evidenceJson: { scanner: "trivy", pkg: "poetry.lock", target: "poetry.lock" }, vulnerability: {} };
    expect(pickRemediationAction(lock)).toBeNull();
  });
  it("pins the FIRST fixed version for every action (multi-fix lists are not installable)", () => {
    const f = { evidenceJson: { software: { name: "openssl", version: "1.0" } }, vulnerability: { fixedVersion: "2.0.6, 1.26.17" } };
    expect(pickRemediationAction(f)?.targetVersion).toBe("2.0.6");
    const none = { evidenceJson: { software: { name: "openssl", version: "1.0" } }, vulnerability: { fixedVersion: "None" } };
    expect(pickRemediationAction(none)?.targetVersion).toBe("latest");
  });
});

describe("pickRemediationAction vendor routing", () => {
  it("routes correlation pip findings (vendor pip, no trivy target) to pip_update", () => {
    const f = {
      evidenceJson: { software: { name: "tornado", version: "6.1", vendor: "pip", arch: "x86_64" }, matchedAlias: true },
      vulnerability: { fixedVersion: "6.5.6" },
    };
    const r = pickRemediationAction(f);
    expect(r?.action).toBe("pip_update");
    expect(r?.pkg).toBe("tornado");
    expect(r?.targetVersion).toBe("6.5.6");
  });
  it("routes correlation npm findings (vendor npm, no target) to npm_update", () => {
    const f = {
      evidenceJson: { software: { name: "lodash", version: "4.17.20", vendor: "npm" } },
      vulnerability: { fixedVersion: "4.17.21" },
    };
    const r = pickRemediationAction(f);
    expect(r?.action).toBe("npm_update");
    expect(r?.pkg).toBe("lodash");
  });
  it("trivy pip target rows still pip_update; debian vendor still pkg_update", () => {
    const pip = { evidenceJson: { software: { name: "requests", version: "2.28.0" }, target: "usr/local/lib/python3.8/dist-packages" }, vulnerability: { fixedVersion: "2.32.0" } };
    expect(pickRemediationAction(pip)?.action).toBe("pip_update");
    const deb = { evidenceJson: { software: { name: "curl", version: "7.68.0", vendor: "debian" }, target: "curl_7.68.0_amd64.deb" }, vulnerability: { fixedVersion: "7.68.0-1ubuntu2.25" } };
    expect(pickRemediationAction(deb)?.action).toBe("pkg_update");
  });
});

// Fix #5: HeroUI v3 buttons fire onPress (RAC press semantics: pointer +
// keyboard). Raw onClick on a HeroUI Button misses Space-key activation.
// No jsdom in this harness — assert the source contract: the listed HeroUI
// Button call sites wire onPress, and the shared wrapper documents onClick
// as deprecated passthrough.
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const readSrc = (rel: string) => fs.readFileSync(path.join(repoRoot, rel), "utf-8");

describe("HeroUI onPress standardization (fix #5)", () => {
  it("KB-modal toggles use onPress, not onClick (shared modal)", () => {
    // The modal moved from app/findings/page.tsx to the shared
    // components/remediate-kb-modal.tsx (dashboard opens the same one) —
    // assert the contract at its current home.
    const src = readSrc("components/remediate-kb-modal.tsx");
    expect(src).toContain("onPress={() => setKbShowAll");
    expect(src).toContain("onPress={() => setKbSelected(new Set())}");
    expect(src).not.toContain("onClick={() => setKbShowAll");
    expect(src).not.toContain("onClick={() => setKbSelected(new Set())}");
  });

  it("error boundary retry uses onPress", () => {
    const src = readSrc("app/error.tsx");
    expect(src).toContain("onPress={reset}");
    expect(src).not.toContain("onClick={reset}");
  });

  it("scans page actions use onPress", () => {
    const src = readSrc("app/scans/page.tsx");
    expect(src).toContain("onPress={() => loadScans(page, pageSize, true)}");
    // Retry rides the shared ErrorState (components/ui) whose internal retry
    // Button is onPress — the page passes it as onRetry.
    expect(src).toContain("onRetry={() => loadScans(page, pageSize)}");
    expect(src).not.toMatch(/<(RefreshButton|Button)[^>]*onClick/);
  });

  it("shared RefreshButton keeps onClick only as deprecated passthrough", () => {
    const src = readSrc("components/ui.tsx");
    expect(src).toMatch(/@deprecated/i);
    expect(src).toContain("onClick");
  });
});

// Unverified-disk honesty: dispatches riding the legacy disk default must say
// so in the operator flash (server sends precheck.unverified).
// BEHAVIOURAL: the page delegates to dispatchOutcome(), so assert what the
// console SAYS. The previous version asserted two substrings inside
// app/remediations/page.tsx — it passed for the wrong reason (ANY file
// containing those strings satisfied it) and went red the moment the logic was
// extracted to the shared contract module.
describe("dispatch unverified-disk notice", () => {
  it("a live dispatch on the legacy disk default says nothing extra", () => {
    const out = dispatchOutcome({ task: { id: "t1" }, dispatched: true, simulated: false }, 200);
    expect(out.kind).toBe("live");
    expect(out.message).toMatch(/Dispatch started/);
    expect(out.message).not.toMatch(/disk space is unverified/);
  });

  it("a live dispatch flagged precheck.unverified carries the warning", () => {
    const out = dispatchOutcome(
      { task: { id: "t1" }, dispatched: true, simulated: false, precheck: { diskFreeGb: 1, unverified: true } },
      200,
    );
    expect(out.kind).toBe("live");
    expect(out.message).toMatch(/disk space is unverified/);
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  delete (globalThis as any).window;
});

// Shared submit routing (dashboard + findings consistency): the dashboard bug
// posted OS findings as pkg_update with the CVE id as `pkg` (server 400
// INVALID_PKG). These pin the contract at the helper both pages delegate to.
describe("submitRemediationTask routing", () => {
  const posted: any[] = [];
  const stubFetch = () =>
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_u: string, init: any) => {
        posted.push(JSON.parse(String(init?.body || "{}")));
        return { ok: true, status: 200, json: async () => ({ task: { id: "t1" } }) } as any;
      })
    );

  it("OS finding without a KB pick throws client-side (no doomed POST)", async () => {
    stubFetch();
    const f = {
      id: "f-os",
      deviceId: "d1",
      vulnerability: { cveId: "CVE-2015-1635" },
      evidenceJson: { os: { fullBuild: "7601", fixedBuild: "*" } },
    };
    await expect(submitRemediationTask(f)).rejects.toThrow(/Remediate KB/);
    expect(posted.length).toBe(0);
  });

  it("OS finding with KB override posts patch_install", async () => {
    posted.length = 0;
    stubFetch();
    const f = {
      id: "f-os",
      deviceId: "d1",
      vulnerability: { cveId: "CVE-2015-1635" },
      evidenceJson: { os: { fullBuild: "7601", fixedBuild: "26100" } },
    };
    await submitRemediationTask(f, "5034441");
    expect(posted.length).toBe(1);
    expect(posted[0].action).toBe("patch_install");
    expect(posted[0].params.kb).toBe("5034441");
  });

  it("package finding posts pkg_update with the derived package", async () => {
    posted.length = 0;
    stubFetch();
    const f = {
      id: "f-pkg",
      deviceId: "d1",
      vulnerability: { cveId: "CVE-2024-3094", fixedVersion: "3.0.14" },
      evidenceJson: { software: { name: "openssl", version: "3.0.2" } },
    };
    await submitRemediationTask(f);
    expect(posted.length).toBe(1);
    expect(posted[0].action).toBe("pkg_update");
    expect(posted[0].params.pkg).toBe("openssl");
  });
});
