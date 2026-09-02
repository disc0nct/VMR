import { describe, it, expect } from "vitest";
import { renderToString } from "react-dom/server";
import React from "react";
import { EvidenceDiff } from "./evidence-diff.js";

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

  it("shows VALID when hashValid true and INVALID when false", () => {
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
    expect(htmlValid).toContain("VALID");
    expect(htmlValid).not.toContain("INVALID");
    expect(htmlValid).toContain("bg-accent");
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
    expect(htmlInvalid).toContain("INVALID");
    expect(htmlInvalid).toContain("bg-vermilion");
    expect(htmlInvalid).not.toContain("bg-accent text-white\">VALID");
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
