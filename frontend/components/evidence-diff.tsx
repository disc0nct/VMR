"use client";
import React from "react";

export interface EvidenceDiffProps {
  prePath?: string;
  postPath?: string;
  preJson?: any;
  postJson?: any;
  attestationSig?: string;
  hashValid?: boolean;
  evidence?: any;
  preHash?: string;
  postHash?: string;
  verified?: boolean;
}

export function EvidenceDiff(props: EvidenceDiffProps) {
  let prePath = props.prePath;
  let postPath = props.postPath;
  let preJson = props.preJson;
  let postJson = props.postJson;
  let attestationSig = props.attestationSig;
  let hashValid = props.hashValid;
  const evidence = props.evidence;
  const preHash = props.preHash;
  const postHash = props.postHash;
  const verified = props.verified;

  if (evidence) {
    prePath = evidence.preHash || evidence.prePath || prePath;
    postPath = evidence.postHash || evidence.postPath || postPath;
    preJson = evidence.preJson || preJson;
    postJson = evidence.postJson || postJson;
    attestationSig = evidence.attestationSig || attestationSig;
    hashValid = evidence.verified ?? evidence.hashValid ?? hashValid ?? verified;
  }
  if (preHash && !prePath) prePath = preHash;
  if (postHash && !postPath) postPath = postHash;
  if (verified !== undefined && hashValid === undefined) hashValid = verified;

  const hasEvidence = !!(prePath || postPath || preJson || postJson);
  const changed = preJson && postJson ? JSON.stringify(preJson) !== JSON.stringify(postJson) : prePath !== postPath;
  const valid = hashValid ?? false;

  if (!hasEvidence) {
    return React.createElement(
      "div",
      { className: "border border-[var(--border-default)] rounded-lg bg-surface p-4" },
      React.createElement("div", { className: "text-sm font-semibold" }, "EVIDENCE DIFF \u2014 SHA VERIFICATION"),
      React.createElement("div", { className: "mono text-xs text-text-muted mt-1" }, "No evidence yet \u2014 run a remediation (approve \u2192 execute \u2192 verify) to generate before/after hash attestation"),
      React.createElement("div", { className: "mt-3 mono text-xs text-text-muted bg-bg-app border border-dashed border-[var(--border-default)] rounded p-3 text-center" }, "Real evidence from DB will appear here")
    );
  }

  return React.createElement(
    "div",
    { className: `border rounded-lg p-4 ${valid ? "border-accent/30 bg-accent/5" : "border-vermilion/30 bg-vermilion/5"}` },
    React.createElement(
      "div",
      { className: "flex items-center justify-between gap-2" },
      React.createElement("div", { className: "text-sm font-semibold" }, "EVIDENCE DIFF \u2014 SHA VERIFICATION"),
      React.createElement("span", { className: `mono text-xs px-2 py-0.5 rounded font-bold ${valid ? "bg-accent text-white" : "bg-vermilion text-white"}` }, valid ? "VALID" : "INVALID")
    ),
    React.createElement("div", { className: "mono text-xs text-text-muted mt-1" }, `Before/after with hash attestation ${changed ? "\u2022 changed" : "\u2022 unchanged"}`),
    React.createElement(
      "div",
      { className: "mt-3 grid grid-cols-1 md:grid-cols-2 gap-3 mono text-xs" },
      React.createElement(
        "div",
        { className: "rounded bg-bg-app border border-[var(--border-default)] p-3" },
        React.createElement("div", { className: "text-text-muted font-semibold tracking-wide text-2xs" }, "BEFORE"),
        React.createElement("div", { className: "mt-1 break-all text-text-primary" }, prePath || "\u2014"),
        React.createElement("div", { className: "mt-2 text-text-muted text-2xs" }, "preHash"),
        React.createElement("pre", { className: "mt-1 text-2xs bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 overflow-auto max-h-[120px]" }, preJson ? JSON.stringify(preJson, null, 2) : "\u2014")
      ),
      React.createElement(
        "div",
        { className: `rounded bg-bg-app border p-3 ${valid ? "border-accent/30" : "border-vermilion/30"}` },
        React.createElement("div", { className: `font-semibold tracking-wide text-2xs ${valid ? "text-accent" : "text-vermilion"}` }, "AFTER"),
        React.createElement("div", { className: "mt-1 break-all text-text-primary" }, postPath || "\u2014"),
        React.createElement("div", { className: "mt-2 text-text-muted text-2xs" }, valid ? "postHash \u2713 sig" : "postHash"),
        React.createElement("pre", { className: "mt-1 text-2xs bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 overflow-auto max-h-[120px]" }, postJson ? JSON.stringify(postJson, null, 2) : "\u2014")
      )
    ),
    React.createElement(
      "div",
      { className: "mono text-[11px] text-text-muted mt-3 flex flex-wrap gap-2" },
      React.createElement("span", null, `attestation: ${attestationSig ? String(attestationSig).slice(0, 32) + "\u2026" : "\u2014"}`),
      React.createElement("span", null, "\u2022"),
      React.createElement("span", null, `changed: ${String(changed)}`),
      React.createElement("span", null, "\u2022"),
      React.createElement("span", null, `verified: ${String(valid)}`)
    )
  );
}

export default EvidenceDiff;
