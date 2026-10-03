import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  isKbQuery,
  kbHintMessage,
  kbCacheInstructions,
  formatDeviceLifecycle,
  shouldShowVerifiedOpenNote,
  shouldShowAuditWindowNote,
  normalizeTierParam,
  parseDevicesParams,
} from "./format";

describe("devices deep-link params (item 1)", () => {
  it("parses ?q=&status=&os=&tier=", () => {
    const p = parseDevicesParams(new URLSearchParams("q=wks-01&status=online&os=Linux&tier=4"));
    expect(p).toEqual({ q: "wks-01", status: "online", os: "Linux", tier: "T4" });
  });

  it("rejects unknown status values (never filters on garbage)", () => {
    expect(parseDevicesParams(new URLSearchParams("status=bogus")).status).toBe("");
    expect(parseDevicesParams(new URLSearchParams("status=OFFLINE")).status).toBe("offline");
    expect(parseDevicesParams(new URLSearchParams("")).status).toBe("");
  });

  it("normalizeTierParam mirrors the devices page vocabulary", () => {
    expect(normalizeTierParam("4")).toBe("T4");
    expect(normalizeTierParam("t2")).toBe("T2");
    expect(normalizeTierParam("T3")).toBe("T3");
    expect(normalizeTierParam("")).toBe("");
  });
});

describe("KB empty-state hint (item 2)", () => {
  it("isKbQuery mirrors the backend KB route vocabulary", () => {
    expect(isKbQuery("KB5066587")).toBe(true);
    expect(isKbQuery("5066587")).toBe(true);
    expect(isKbQuery("kb4577586")).toBe(true);
    expect(isKbQuery("CVE-2024-3094")).toBe(false);
    expect(isKbQuery("openssl")).toBe(false);
    expect(isKbQuery("12345")).toBe(false); // too short — backend needs 6-8 digits
    expect(isKbQuery("")).toBe(false);
  });

  it("unlinked KB renders the isn't-linked copy", () => {
    const msg = kbHintMessage("KB9999999", []);
    expect(msg).toContain("KB9999999");
    expect(msg).toContain("isn't linked to any known CVE in local data");
  });

  it("linked KB lists the CVEs", () => {
    const msg = kbHintMessage("KB5066587", ["CVE-2024-38193", "CVE-2024-38202"]);
    expect(msg).toContain("CVE-2024-38193");
    expect(msg).toContain("CVE-2024-38202");
    expect(msg).toContain("2 known CVE");
  });
});

describe("OS drawer lifecycle row (item 3)", () => {
  it("formats device-relation fields (lifecycleState/daysSinceEol)", () => {
    expect(formatDeviceLifecycle({ lifecycleState: "end_of_life", daysSinceEol: 412 })).toBe(
      "end_of_life · 412d past EOL",
    );
  });

  it("formats detector evidence shape (state/eolDate)", () => {
    expect(formatDeviceLifecycle({ state: "supported" })).toBe("supported");
    expect(
      formatDeviceLifecycle({ state: "end_of_life", daysSinceEol: 10, eolDate: "2024-10-08" }),
    ).toBe("end_of_life · 10d past EOL · 2024-10-08");
  });

  it("never blanks on missing data", () => {
    expect(formatDeviceLifecycle(null)).toBe("unknown");
    expect(formatDeviceLifecycle({})).toBe("unknown");
    expect(formatDeviceLifecycle({ state: "end_of_life", daysSinceEol: 0 })).toBe("end_of_life");
  });
});

describe("KB modal copy-cache instructions (item 4)", () => {
  it("builds filename pattern + catalog snippet for digits", () => {
    const text = kbCacheInstructions("5066587");
    expect(text).toContain("KB5066587");
    expect(text).toContain("windows10.0-kb5066587-x64.msu");
    expect(text).toContain("msu-catalog.json");
    expect(text).toContain('"5066587"');
    expect(text).toContain("sha256");
  });

  it("accepts KB-prefixed input identically", () => {
    expect(kbCacheInstructions("KB5066587")).toBe(kbCacheInstructions("5066587"));
  });
});

describe("verified-vs-open note (item 5)", () => {
  const verified = [{ id: "t1", status: "verified" }];
  const open = [{ id: "t1", status: "success" }];

  it("shows only when a linked task is verified and the finding is still open", () => {
    expect(shouldShowVerifiedOpenNote("open", verified)).toBe(true);
    expect(shouldShowVerifiedOpenNote("triaged", verified)).toBe(true);
    expect(shouldShowVerifiedOpenNote("open", open)).toBe(false);
    expect(shouldShowVerifiedOpenNote("verified", verified)).toBe(false);
    expect(shouldShowVerifiedOpenNote("dismissed", verified)).toBe(false);
    expect(shouldShowVerifiedOpenNote("open", null)).toBe(false);
    expect(shouldShowVerifiedOpenNote("open", [])).toBe(false);
  });

  it("treats verified_fixed as verified", () => {
    expect(shouldShowVerifiedOpenNote("open", [{ id: "t1", status: "verified_fixed" }])).toBe(true);
  });
});

describe("audit window note (item 6)", () => {
  it("shows for a page-scoped verdict, filtered or not", () => {
    // The second argument is the scope the endpoint reports (`chainValidOf`),
    // not "is a filter active". It used to be the latter, which made the note
    // disappear on an UNFILTERED page - the one case where an operator reads a
    // bare CHAIN VALID badge as a verdict on the whole ledger.
    expect(shouldShowAuditWindowNote("window", "page", true)).toBe(true);
    expect(shouldShowAuditWindowNote("window", "page", false)).toBe(true);
    expect(shouldShowAuditWindowNote("window", "none", true)).toBe(false); // no page verdict
    expect(shouldShowAuditWindowNote("full", "page", true)).toBe(false); // full-chain verdict
    expect(shouldShowAuditWindowNote(null, "page", true)).toBe(false); // unknown scope
    expect(shouldShowAuditWindowNote("window", "page", null)).toBe(false); // unknown verdict — never claim
    expect(shouldShowAuditWindowNote("window", null, true)).toBe(false); // unstated scope — never claim
  });
});

describe("checkbox hit-path static regression (item 8)", () => {
  // No jsdom/browser in this harness — assert the structural contract that
  // keeps pointer AND keyboard interaction working:
  // every decorative layer over the native input must be hit-transparent so
  // the RAC <label> (Checkbox.Content) is the uniform hit target, while the
  // native input stays focusable (no display:none / tabIndex=-1 anywhere).
  const cssPath = fileURLToPath(new URL("../app/globals.css", import.meta.url));
  const css = readFileSync(cssPath, "utf8");

  it("globals.css keeps the full decorative checkbox stack hit-transparent (unlayered, beats @heroui/styles)", () => {
    for (const sel of [
      ".checkbox__control",
      ".checkbox__indicator",
      ".checkbox__control::before",
      '[data-slot="checkbox-default-indicator--checkmark"]',
      '[data-slot="checkbox-default-indicator--indeterminate"]',
    ]) {
      expect(css, `missing hit-path selector ${sel}`).toContain(sel);
    }
    // The rule block carrying those selectors must neutralize hit-testing.
    const block = css.slice(css.indexOf("Table selection checkboxes"));
    expect(block).toContain("pointer-events: none !important");
  });

  it("never hides the native input (keyboard path stays intact)", () => {
    // A display:none / visibility:hidden / tabindex=-1 on checkbox internals
    // would remove the input from the tab order — grep the override zone.
    const zone = css.slice(css.indexOf("Table selection checkboxes"));
    expect(zone).not.toMatch(/\.checkbox[^{]*\{[^}]*display:\s*none/);
    expect(zone).not.toMatch(/\.checkbox[^{]*\{[^}]*visibility:\s*hidden/);
  });
});
