/**
 * P1 Task 28 (FE-001) — the findings-queue evidence modal regression.
 *
 * Scope is the `/findings` modal ONLY, as the audit's regression strategy
 * asks: drive the component `app/findings/page.tsx` actually renders with a
 * record shaped exactly like the one the server writes, and assert the
 * verdict, both hashes and the attestation the operator reads.
 *
 * The wiring under test, from the page (app/findings/page.tsx):
 *
 *   openEvidence()  -> hasEvidenceRecord(ev) ? setEvData(ev) : setEvMsg(...)
 *   <FindingEvidenceModal data={evData} deviceLabel={deviceNameById[...]} .../>
 *     -> <FindingEvidenceBody ... /> -> <EvidenceDiff {...evidenceDiffProps(data, {hostname})} />
 *
 * so the fixtures here go in as `data` and are read back out of the real
 * modal body. Nothing here re-implements the verdict rule: the record is fed
 * in whole and the component's own output is asserted.
 *
 * Why `FindingEvidenceBody` and not the overlay: a HeroUI `Modal.Backdrop`
 * is a React-Aria portal and renders nothing under `renderToString`, so a
 * spec driving the overlay asserts against an empty string and passes.
 * `FindingEvidenceBody` is what the modal puts inside its body.
 */
import { describe, it, expect } from "vitest";
import { renderToString } from "react-dom/server";
import React from "react";
import { FindingEvidenceBody } from "../../components/finding-evidence-modal.js";
import { shortHash } from "../../components/format.js";
import { hasEvidenceRecord } from "../../lib/evidence-view.js";

/** Strip tags so assertions read against text an operator actually sees. */
const seen = (node: React.ReactElement) =>
  renderToString(node)
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

/** What the page renders for a stored record. */
const modal = (data: any, extra: Record<string, unknown> = {}) =>
  seen(React.createElement(FindingEvidenceBody, { target: finding, data, hostname: "web-07", ...extra } as any));

const finding = {
  id: "f_1",
  deviceId: "dev_1",
  hostname: "web-07",
  status: "verified_fixed",
  vulnerability: { cveId: "CVE-2024-3094" },
  evidenceJson: { software: { name: "openssl", version: "3.0.2", vendor: "debian" } },
};

// ── The server's record shape ────────────────────────────────────────────────
// Field-for-field what `storeEvidence` (backend/src/modules/report/evidence.ts)
// writes to <device>/<finding>/diff.json, in the two states it can write.
const DEVICE_SIG = "ed25519:" + "c2lnQm9xJx0m1kG6dQp1Rk8sT3vZ0bY7uW2aF4hJ8nL5cE0rN1oP6sI3dG7wQ9xK2mV6yB0";
const SERVER_MARKER = "server-attestation:v1:" + "9d8c7b6a5f4e3d2c1b0a99887766554433221100ffeeddccbbaa998877665544";

/** A row the DEVICE signed: `verified: true` and the device's own signature. */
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
  attestationSig: DEVICE_SIG,
  claimedAttestationSig: null,
  createdAt: "2026-09-24T10:11:12.000Z",
  preJson: { software: { name: "openssl", version: "3.0.2" }, cve: "CVE-2024-3094" },
  postJson: { software: { name: "openssl", version: "3.0.14" }, verified: true },
};

/** The common case: nothing device-signed, so the server's marker, not a sig. */
const unverifiedRecord = {
  ...verifiedRecord,
  verified: false,
  resultKeyFingerprint: null,
  verifiedReason: "unverified: the device proof names a command nonce the store never issued",
  attestationSig: SERVER_MARKER,
};

/** Real content, but the record says nothing about verification. */
const noVerdictRecord = {
  preHash: verifiedRecord.preHash,
  postHash: verifiedRecord.postHash,
  preJson: { software: { name: "openssl", version: "3.0.2" } },
  postJson: { software: { name: "openssl", version: "3.0.14" } },
};

describe("Task 28 — the findings evidence modal is driven by the whole record", () => {
  it("renders FIXED and BOTH hashes for a record the device signed", () => {
    // The bug: the page passed three of fifteen props, so `hashValid` fell to
    // a `?? false` default and this rendered a vermilion NOT FIXED over a row
    // the server had stored as verified — while the device page, reading the
    // same record, said FIXED.
    const text = modal(verifiedRecord);
    expect(text).toContain("FIXED");
    expect(text).not.toContain("NOT FIXED");
    // The hash tiles rendered a dash when the hashes were dropped, so the
    // operator saw no before/after proof at all. They are shortened on screen
    // with the full value on hover; assert the visible part.
    expect(text).toContain(shortHash(verifiedRecord.preHash));
    expect(text).toContain(shortHash(verifiedRecord.postHash));
    // ...and the attestation stayed visible.
    expect(text).toContain(shortHash(DEVICE_SIG, 24));
    // The provenance the three-prop call threw away is what makes the proof
    // attributable to a piece of work.
    expect(text).toContain("task 23456789");
    expect(text).toContain("openssl");
    expect(text).toMatch(/3\.0\.2\s*(?:→|&rarr;)\s*3\.0\.14/);
  });

  // The plan's rollback list: "Verify valid, hash-invalid, missing, and
  // no-evidence fixtures on /findings". Each is a distinct answer, and the
  // middle two are the ones the old `?? false` collapsed into one.
  const fixtures: Array<[string, any, string]> = [
    ["valid", verifiedRecord, "FIXED"],
    ["hash-invalid", unverifiedRecord, "NOT FIXED"],
    ["missing verdict", noVerdictRecord, "NO VERDICT RECORDED"],
  ];

  for (const [label, record, badge] of fixtures) {
    it(`answers ${label} with ${badge} and nothing else`, () => {
      const text = modal(record);
      expect(text).toContain(badge);
      for (const [other, otherBadge] of fixtures.filter(([l]) => l !== label)) {
        expect(text).not.toContain(otherBadge);
      }
    });
  }

  it("no evidence at all is reported as absent, not as a failed fix", () => {
    // The page decides this with `hasEvidenceRecord`, so drive the same
    // predicate it uses rather than restating "is there content".
    expect(hasEvidenceRecord(null)).toBe(false);
    const text = modal(null, {
      message: "No evidence recorded yet for this finding — run a remediation and verify to generate a before/after attestation.",
    });
    expect(text).toContain("No evidence recorded yet");
    expect(text).not.toContain("NOT FIXED");
    expect(text).not.toContain("NO VERDICT RECORDED");
  });

  it("reports the server's own reason instead of claiming what the host is running", () => {
    // A `verified: false` row is not proof that the host still runs the
    // vulnerable version — it is proof that no device signature was accepted.
    // This row's recorded reason is that the proof named a nonce the command
    // store never issued, i.e. the platform never got as far as looking at
    // the host. The modal must not state a host-level conclusion the record
    // does not carry, and it must not swallow the reason it does carry.
    const text = modal(unverifiedRecord);
    expect(text).toContain("Not fixed yet");
    expect(text).toContain("web-07");
    expect(text).toContain("unverified: the device proof names a command nonce the store never issued");
    expect(text).not.toContain("still runs the vulnerable version");
  });
});
