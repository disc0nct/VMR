import { describe, it, expect } from "vitest";
import { renderToString } from "react-dom/server";
import React from "react";
import { EvidenceDiff } from "./evidence-diff.js";
import { evidenceDiffProps } from "../lib/evidence-view.js";

/** Strip tags so assertions read against text an operator actually sees. */
const seen = (node: React.ReactElement) =>
  renderToString(node)
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

/** The dashboard and the device page both hand the component the raw record. */
const viaRecord = (record: any) => seen(React.createElement(EvidenceDiff, { evidence: record } as any));

describe("EvidenceDiff — SHA evidence diff + verification", () => {
  it("renders pre/post hashes and attestation", () => {
    const html = renderToString(
      React.createElement(EvidenceDiff, {
        prePath: "sha256:aaa111",
        postPath: "sha256:bbb222",
        preJson: { software: { name: "openssl", version: "3.0.2" } },
        postJson: { software: { name: "openssl", version: "3.0.14" }, verification: "ok" },
        attestationSig: "ed25519:sig123",
        hashValid: true,
      } as any)
    );
    expect(html).toContain("sha256:aaa111");
    expect(html).toContain("sha256:bbb222");
    expect(html).toContain("ed25519:sig123");
  });

  it("shows FIXED when hashValid true and NOT FIXED when false", () => {
    const htmlValid = renderToString(
      React.createElement(EvidenceDiff, {
        prePath: "sha256:pre",
        postPath: "sha256:post",
        preJson: { a: 1 },
        postJson: { a: 2 },
        attestationSig: "sig",
        hashValid: true,
      } as any)
    );
    // Component renders human-readable verdicts (FIXED / NOT FIXED), not
    // the old VALID/INVALID badges.
    expect(htmlValid).toContain("FIXED");
    expect(htmlValid).toContain("bg-accent");
    expect(htmlValid).toContain("Fix verified");
    const htmlInvalid = renderToString(
      React.createElement(EvidenceDiff, {
        prePath: "sha256:pre",
        postPath: "sha256:post",
        preJson: { a: 1 },
        postJson: { a: 1 },
        attestationSig: "sig",
        hashValid: false,
      } as any)
    );
    expect(htmlInvalid).toContain("NOT FIXED");
    expect(htmlInvalid).toContain("bg-vermilion");
    expect(htmlInvalid).toContain("Not fixed yet");
    // FIXE is a prefix of NOT FIXED — assert the exact badge, not a substring.
    expect(htmlInvalid).not.toContain(">FIXED<");
  });

  it("diff highlights changed vs unchanged", () => {
    const html = renderToString(
      React.createElement(EvidenceDiff, {
        prePath: "sha256:pre",
        postPath: "sha256:post",
        preJson: { v: "1.0" },
        postJson: { v: "2.0" },
        attestationSig: "sig",
        hashValid: true,
      } as any)
    );
    expect(html.toLowerCase()).toContain("changed");
  });

  it("handles missing sig gracefully", () => {
    const html = renderToString(
      React.createElement(EvidenceDiff, {
        prePath: "sha256:pre",
        postPath: "sha256:post",
        preJson: {},
        postJson: {},
        hashValid: true,
      } as any)
    );
    expect(html).toBeDefined();
    expect(html.length).toBeGreaterThan(0);
  });
});

/**
 * The attestation slot, read against the vocabulary the server ACTUALLY
 * writes.
 *
 * `storeEvidence` (backend/src/modules/report/evidence.ts) puts exactly one
 * of two things in `attestationSig`, plus two legacy forms:
 *
 *   ed25519:<86 base64url>          the DEVICE's result signature, checked
 *                                   against the device's enrolled result key
 *   server-attestation:v1:<hex>     a server tamper marker over the hash
 *                                   pair — explicitly NOT a signature, and
 *                                   the value on every unproven row
 *   stub_sig_*  /  "unsigned"       historical forms
 *
 * The component built a whole English label for each of these and then
 * rendered none of them: the line was `sigStr ? shortHash(sigStr, 24) :
 * sigLabel`, so the label only ever appeared for a MISSING signature. Every
 * row therefore read "Attestation: <some hash>" and the operator could not
 * tell a device-signed row from a merely-hashed one without hovering. Worse,
 * the label the table would have shown for `ed25519:` named the wrong signer
 * ("Signed by the server … verifiable with the platform key"): the server
 * signs nothing on a caller's behalf any more — see
 * `SERVER_EVIDENCE_ATTESTATION_PREFIX`.
 */
describe("EvidenceDiff — the attestation line speaks the server's vocabulary", () => {
  const base = {
    preHash: "sha256:aaa",
    postHash: "sha256:bbb",
    preJson: { v: "1.0" },
    postJson: { v: "2.0" },
  };

  const withSig = (attestationSig: string, over: Record<string, unknown> = {}) => ({
    ...base,
    verified: false,
    attestationSig,
    ...over,
  });

  it("names the DEVICE as the signer of an ed25519 result signature", () => {
    const text = viaRecord(withSig("ed25519:" + "A".repeat(86), { verified: true }));
    expect(text).toContain("Signed by the device (Ed25519)");
    // The pre-AG-003 wording. The server signs nothing on a caller's behalf,
    // so this claim names a signer that does not exist.
    expect(text).not.toContain("Signed by the server");
  });

  it("says the server's own marker is not a device signature", () => {
    // This is the COMMON row: any remediation with no accepted device proof.
    const text = viaRecord(withSig("server-attestation:v1:" + "b".repeat(64)));
    expect(text).toContain("not a device signature");
    expect(text).not.toContain("Signed by the device");
  });

  it("labels a legacy stub placeholder as the non-cryptographic thing it is", () => {
    // backend/src/modules/scan/validation.ts still mints these.
    const text = viaRecord(withSig("stub_sig_dead"));
    expect(text).toContain("not cryptographic");
  });

  it("says plainly that a row with no signature has none", () => {
    const text = viaRecord({ ...base, verified: false });
    expect(text).toContain("No attestation signature");
  });
});

/**
 * The record carries WHY it is or is not verified, in `verifiedReason`
 * (`storeEvidence` writes it precisely so a reader does not have to infer
 * provenance from the shape of a signature string). The console dropped it
 * and wrote its own conclusion instead — "Not fixed yet — <host> still runs
 * the vulnerable version" — which is a host-level fact the platform never
 * established: `verified: false` records that no device signature was
 * ACCEPTED, and the recorded reason is frequently about the platform's own
 * bookkeeping ("the device proof names a command nonce the store never
 * issued"), not about the host.
 */
describe("EvidenceDiff — the server's recorded reason, not an invented one", () => {
  const record = {
    preHash: "sha256:aaa",
    postHash: "sha256:bbb",
    preJson: { v: "1.0" },
    postJson: { v: "2.0" },
    verified: false,
    verifiedReason: "unverified: the device proof names a command nonce the store never issued",
  };

  it("shows the reason and drops the host claim it cannot support", () => {
    const text = viaRecord(record);
    expect(text).toContain(record.verifiedReason);
    expect(text).not.toContain("still runs the vulnerable version");
  });

  it("carries the reason through the derived props too, not only the raw record", () => {
    // The findings modal and the device page hand the component DERIVED
    // props, never `evidence` — so a reason read only off the record would
    // reach the dashboard and not the triage surface, which is the surface
    // the audit is about.
    const props = evidenceDiffProps(record, { hostname: "web-07" });
    const text = seen(React.createElement(EvidenceDiff, props as any));
    expect(text).toContain(record.verifiedReason);
  });

  it("still states the reason on a verified row", () => {
    const text = viaRecord({
      ...record,
      verified: true,
      verifiedReason: "verified: the device signed this result with its enrolled result key",
    });
    expect(text).toContain("verified: the device signed this result with its enrolled result key");
  });

  it("leaves a legacy record with no reason saying the plain thing", () => {
    // Records written before the server recorded a reason must keep working,
    // and must not gain an empty "Recorded reason" row.
    const text = viaRecord({ ...record, verifiedReason: undefined, hostname: "web-07" });
    expect(text).toContain("still runs the vulnerable version");
    expect(text).not.toContain("Recorded reason");
  });
});
