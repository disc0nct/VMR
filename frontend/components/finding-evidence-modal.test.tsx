import { describe, it, expect } from "vitest";
import { renderToString } from "react-dom/server";
import React from "react";
import { EvidenceDiff } from "./evidence-diff.js";
import { shortHash } from "./format.js";
import { FindingEvidenceBody } from "./finding-evidence-modal.js";
import { evidenceDiffProps, hasEvidenceRecord } from "../lib/evidence-view.js";

/**
 * FE-001 - the Findings-queue evidence modal reported NOT FIXED
 * unconditionally.
 *
 * These specs drive the REAL components (`FindingEvidenceBody` is what
 * `FindingEvidenceModal` - the component `app/findings/page.tsx` renders -
 * puts inside its body; `EvidenceDiff` is what `app/devices/[id]/page.tsx`
 * renders) with a record shaped exactly like the one the server writes in
 * `backend/src/modules/report/evidence.ts` (`storeEvidence`). Nothing here
 * re-implements the verdict logic or asserts on source text: the previous
 * two attempts at covering this surface did one or the other and stayed
 * green while the bug was live.
 *
 * The body rather than the whole modal: a HeroUI `Modal.Backdrop` is a
 * React-Aria portal and renders nothing under `renderToString`, so a spec
 * driving the overlay asserts against an empty string.
 */

// --- the server's record shape ---------------------------------------------
// Field-for-field what storeEvidence() persists to <device>/<finding>/diff.json.
const verifiedRecord = {
  deviceId: "dev_1",
  findingId: "f_1",
  taskId: "task_abcdef0123456789",
  action: "pkg_update",
  preHash: "sha256:3b1f0c9d2e7a4488b6c05d19f2a3e4d5c6b7a8901fedcba23456789abcdef012",
  postHash: "sha256:9d8c7b6a5f4e3d2c1b0a99887766554433221100ffeeddccbbaa998877665544",
  changed: true,
  verified: true,
  verifiedReason: "verified: the device signed this result with its enrolled result key",
  resultKeyFingerprint: "aa:bb:cc:dd",
  attestationSig: "ed25519:c2lnQm9xJx0m1kG6dQp1Rk8sT3vZ0bY7uW2aF4hJ8nL5cE0rN1oP6sI3dG7wQ9xK2mV6yB0",
  createdAt: "2026-09-24T10:11:12.000Z",
  preJson: { software: { name: "openssl", version: "3.0.2" }, cve: "CVE-2024-3094" },
  postJson: { software: { name: "openssl", version: "3.0.14" }, verified: true },
};

// Same record, device signed nothing: the honest negative.
const unverifiedRecord = {
  ...verifiedRecord,
  verified: false,
  attestationSig: "ed25519:0",
  verifiedReason: "unverified: this evidence row names no device proof",
};

// A legacy/partial record: real content, but nothing says whether it verified.
const noVerdictRecord = {
  preHash: verifiedRecord.preHash,
  postHash: verifiedRecord.postHash,
  preJson: { software: { name: "openssl", version: "3.0.2" } },
  postJson: { software: { name: "openssl", version: "3.0.14" } },
};

const finding = {
  id: "f_1",
  deviceId: "dev_1",
  hostname: "web-07",
  status: "verified_fixed",
  vulnerability: { cveId: "CVE-2024-3094" },
  evidenceJson: { software: { name: "openssl", version: "3.0.2", vendor: "debian" } },
};

const modal = (props: any) => renderToString(React.createElement(FindingEvidenceBody, props));

/** Strip tags so assertions read against text an operator actually sees. */
const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

describe("FE-001 - findings evidence modal: the verdict comes from the record", () => {
  it("a verified:true record renders FIXED, never NOT FIXED", () => {
    const html = modal({ target: finding, data: verifiedRecord, hostname: "web-07" });
    const seen = text(html);
    expect(seen).toContain("FIXED");
    expect(seen).not.toContain("NOT FIXED");
    expect(seen).toContain("Fix verified");
    // The bug also blanked the hash tiles (they rendered a dash); the
    // record's hashes must show. They render shortened with the full value
    // behind a hover, so assert the visible prefix.
    expect(seen).toContain(shortHash(verifiedRecord.preHash));
    expect(seen).toContain(shortHash(verifiedRecord.postHash));
    // ...and the provenance the old three-prop call threw away.
    expect(seen).toContain("openssl");
    expect(seen).toMatch(/3\.0\.2\s*(?:→|&rarr;)\s*3\.0\.14/);
    expect(seen).toContain("task 23456789");
  });

  it("a verified:false record says NOT FIXED and claims nothing better", () => {
    const seen = text(modal({ target: finding, data: unverifiedRecord, hostname: "web-07" }));
    expect(seen).toContain("NOT FIXED");
    expect(seen).toContain("Not fixed yet");
    expect(seen).toContain("web-07");
    expect(seen).not.toContain("Fix verified");
  });

  it("a record with NO verdict says so: it claims neither fixed nor vulnerable", () => {
    const seen = text(modal({ target: finding, data: noVerdictRecord, hostname: "web-07" }));
    expect(seen).not.toContain("FIXED");
    expect(seen).not.toContain("NOT FIXED");
    expect(seen).toContain("No verification result recorded");
    // The version moved, and the console says that much while refusing to
    // call it a fix.
    expect(seen).toContain("version moved, unverified");
  });

  it("a stored record that carries only a verdict is still a record", () => {
    // The old page's content-only `hasContent` test dropped `verified`,
    // `changed`, `method`, `taskId` and `verifiedAt`, so this row was
    // reported as "No evidence recorded yet": telling the operator to
    // re-run a remediation that had already run and already verified.
    const verdictOnly = {
      findingId: "f_1",
      verified: true,
      changed: true,
      taskId: "task_1",
      verifiedAt: "2026-09-24T10:11:12.000Z",
    };
    expect(hasEvidenceRecord(verdictOnly)).toBe(true);
    const seen = text(modal({ target: finding, data: verdictOnly, hostname: "web-07" }));
    expect(seen).toContain("FIXED");
    expect(seen).not.toContain("No evidence recorded yet");
  });

  it("reconciles an operator status of Verified fixed with a proof that did not verify", () => {
    // Live: a finding showed "Verified fixed" in the modal header and
    // "NOT FIXED" in the diff an inch below, with Remediate disabled. Both
    // statements were true (the status can be set by hand), but nothing joined
    // them, so the operator was left with a contradiction.
    const seen = text(modal({ target: finding, data: unverifiedRecord, hostname: "web-07" }));
    expect(seen).toContain("Status and proof disagree");
    expect(seen).toContain("Verified fixed");
    expect(seen).toContain("NOT FIXED");
    expect(seen).toMatch(/re-verify|reopen/i);
  });

  it("reconciles a legacy hashValid:false record too", () => {
    // `evidenceVerdict` reads `verified ?? hashValid`; keying the warning on
    // `verified === false` alone would leave every legacy row contradictory.
    const legacy = { ...unverifiedRecord, verified: undefined, hashValid: false };
    const seen = text(modal({ target: finding, data: legacy, hostname: "web-07" }));
    expect(seen).toContain("Status and proof disagree");
  });

  it("stays silent when the finding is not in a settled status", () => {
    const seen = text(modal({ target: { ...finding, status: "open" }, data: unverifiedRecord, hostname: "web-07" }));
    expect(seen).not.toContain("Status and proof disagree");
  });

  it("does not claim a disagreement when the proof verified", () => {
    const seen = text(modal({ target: finding, data: verifiedRecord, hostname: "web-07" }));
    expect(seen).not.toContain("Status and proof disagree");
  });

  it("does not claim a disagreement from a record with no verdict at all", () => {
    // "We have no verdict" is not "the proof failed" (FE-001's own rule).
    const seen = text(modal({ target: finding, data: noVerdictRecord, hostname: "web-07" }));
    expect(seen).not.toContain("Status and proof disagree");
  });

  it("no record at all is reported as absent, not as a failed fix", () => {
    expect(hasEvidenceRecord(null)).toBe(false);
    const seen = text(
      modal({
        target: finding,
        data: null,
        message:
          "No evidence recorded yet for this finding - run a remediation and verify to generate a before/after attestation.",
      })
    );
    expect(seen).toContain("No evidence recorded yet");
    expect(seen).not.toContain("NOT FIXED");
  });
});

describe("FE-001 - the two surfaces derive the same verdict from the same record", () => {
  // The defect was a disagreement, not a missing prop: the device page read
  // the record and said FIXED while the queue said NOT FIXED. Both now call
  // one derivation, so this is a property of the code, not a convention.
  const viaDevicePage = (record: any) =>
    renderToString(
      React.createElement(EvidenceDiff, { ...evidenceDiffProps(record, { hostname: "web-07" }) } as any)
    );
  const viaFindingsPage = (record: any) => modal({ target: finding, data: record, hostname: "web-07" });

  const badge = (html: string) =>
    html.includes(">FIXED<") ? "fixed" : html.includes(">NOT FIXED<") ? "not-fixed" : "unknown";

  for (const [label, record] of [
    ["verified", verifiedRecord],
    ["unverified", unverifiedRecord],
    ["no verdict", noVerdictRecord],
  ] as const) {
    it(`agrees on a ${label} record`, () => {
      expect(badge(viaDevicePage(record))).toBe(badge(viaFindingsPage(record)));
    });
  }

  it("does not read a caller's unverified attestation claim as a proof", () => {
    // The server stores the caller's own string in `claimedAttestationSig`
    // precisely so it is never mistaken for one. Asserting the derivation
    // ignores it keeps that promise from being undone by a future `||`.
    const p = evidenceDiffProps({
      ...verifiedRecord,
      attestationSig: undefined,
      claimedAttestationSig: "totally-made-up",
    });
    expect(p.attestationSig).toBeUndefined();
  });
});
