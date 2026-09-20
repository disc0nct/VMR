import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { pickRemediationAction, isKernelPinnedName } from "./format";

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
  it("findings KB-modal toggles use onPress, not onClick", () => {
    const src = readSrc("app/findings/page.tsx");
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
describe("dispatch unverified-disk notice", () => {
  it("schedule success surfaces the precheck.unverified flag", () => {
    const src = readSrc("app/remediations/page.tsx");
    expect(src).toContain("precheck?.unverified");
    expect(src).toMatch(/disk space is unverified/);
  });
});
