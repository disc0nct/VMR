"use client";
import { Accordion, ScrollShadow, Tooltip } from "@heroui/react";
import { humanAction, timeAgo, shortHash, fmtDateTime } from "./format";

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
  taskId?: string;
  hostname?: string;
}

function pick(...vals: any[]): any {
  for (const v of vals) {
    if (v !== undefined && v !== null && v !== "") return v;
  }
  return undefined;
}

// Honest verify-method labels: the raw "software-removed" method only means
// removal for software_remove tasks — install/update absence probes are
// package-absence checks (remediation verify route), and scanner-driven
// resolutions are scanner-absent. The raw value stays in the tooltip.
const METHOD_LABELS: Record<string, string> = {
  "software-removed": "Software removed",
  "package-absence": "Package absent",
  "scanner-absent": "Scanner absent",
  "version-compare": "Version compare",
  "version-gone": "Version gone",
  "agent-attestation": "Agent attestation",
};

function humanMethod(m: unknown): string {
  const raw = String(m ?? "");
  if (Object.prototype.hasOwnProperty.call(METHOD_LABELS, raw)) return METHOD_LABELS[raw];
  return humanAction(raw);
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
    return (
      <div className="border border-[var(--border-default)] rounded-lg bg-surface p-4">
        <div className="text-sm font-semibold">Evidence diff — verification</div>
        <div className="mono text-xs text-text-muted mt-1">No evidence yet — run a remediation (approve → execute → verify) to generate before/after hash attestation</div>
        <div className="mt-3 mono text-xs text-text-muted bg-bg-app border border-dashed border-[var(--border-default)] rounded p-3 text-center">Real evidence from DB will appear here</div>
      </div>
    );
  }

  const pre: any = preJson ?? null;
  const post: any = postJson ?? null;
  const ev: any = evidence ?? {};

  const pkgName = pick(pre?.software?.name, pre?.package?.name, post?.software?.name, post?.package?.name, pre?.name, post?.name, pre?.snapshot?.pkg, pre?.snapshot?.name, ev.packageName, ev.software, ev.pkg);
  const verBefore = pick(pre?.software?.version, pre?.package?.version, pre?.installedVersion, pre?.version, post?.verification?.installedVersion, ev.versionBefore, ev.beforeVersion);
  const verAfter = pick(post?.software?.version, post?.package?.version, post?.installedVersion, post?.version, post?.verification?.targetVersion, pre?.snapshot?.targetVersion, ev.versionAfter, ev.afterVersion);
  const cve = pick(pre?.cve, pre?.cveId, pre?.vulnerability?.cveId, post?.cve, post?.cveId, post?.vulnerability?.cveId, post?.verification?.cve, pre?.finding?.cve, ev.cve, ev.cveId);
  const host = pick(props.hostname, ev.hostname, ev.deviceHostname, pre?.hostname, post?.hostname, ev.deviceId, pre?.deviceId, post?.deviceId);
  const checkedAt = pick(ev.checkedAt, ev.verifiedAt, ev.createdAt, post?.checkedAt, post?.verifiedAt, post?.createdAt);
  const method = pick(ev.method, ev.action, pre?.method, post?.method, post?.verification?.method);

  const verificationRaw = pick(post?.verification, ev.verification, ev.status, post?.status);
  const vNorm = String(verificationRaw ?? "").toLowerCase();
  // The authoritative signal is the boolean `verified` flag the verify route
  // stores (post.verified / evidence.verified). Version differences alone do
  // NOT mean fixed — before 5.15.0-46 -> after 5.15.0-53 can equally mean
  // "target was required but never installed".
  const verifiedFlag = pick(post?.verified, ev.verified);
  const explicitFixed = verifiedFlag === true || verificationRaw === true || ["ok", "verified", "fixed", "success", "passed", "true"].includes(vNorm);
  const explicitOpen = verifiedFlag === false || verificationRaw === false || ["failed", "open", "vulnerable", "unfixed", "false"].includes(vNorm);
  const versionChanged = verBefore != null && verAfter != null && String(verBefore) !== String(verAfter);
  const isFixed = explicitFixed || (!explicitOpen && valid !== false && (valid || versionChanged));

  // Humanize the attestation signature (agents don't hold signing keys — the
  // server signs evidence pairs with its Ed25519 command key).
  const sigStr = attestationSig ? String(attestationSig) : "";
  const sigLabel = sigStr.startsWith("ed25519:")
    ? "Signed by the server (Ed25519) — verifiable with the platform key"
    : sigStr === "unsigned"
      ? "No signature — hashes recorded only"
      : sigStr.startsWith("stub_sig_")
        ? "Legacy placeholder from an older build — hashes recorded, signature not cryptographic"
        : sigStr
          ? `Attestation: ${shortHash(sigStr, 24)}`
          : "No attestation signature";

  return (
    <div className={`border rounded-lg p-4 ${valid ? "border-accent/30 bg-accent/5" : "border-vermilion/30 bg-vermilion/5"}`}>
      <div className="flex items-center justify-between gap-2">
        <div className="text-sm font-semibold">Evidence diff — verification{props.taskId ? <span className="mono text-2xs font-normal text-text-muted"> · task {String(props.taskId).slice(-8)}</span> : null}</div>
        {valid ? (
          <span className="mono text-xs px-2 py-0.5 rounded font-bold bg-accent text-white">FIXED</span>
        ) : (
          <span className="mono text-xs px-2 py-0.5 rounded font-bold bg-vermilion text-white">NOT FIXED</span>
        )}
      </div>

      {/* Plain-words verdict banner */}
      <div className={`mt-3 text-xs rounded px-3 py-2 border ${isFixed ? "bg-accent/10 border-accent/30 text-text-primary" : "bg-vermilion/10 border-vermilion/30 text-text-primary"}`}>
        {isFixed ? (
          <span><span className="font-semibold">Fix verified</span> — the vulnerability is gone.</span>
        ) : (
          <span><span className="font-semibold">Not fixed yet</span> — {host ? <span className="mono">{String(host)}</span> : "this host"} still runs the vulnerable version.</span>
        )}
      </div>

      {/* What changed — human-readable facts */}
      <div className="mt-3">
        <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-1.5">What changed</div>
        <dl className="text-xs space-y-1.5">
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">Package</dt><dd className="mono text-text-primary">{pkgName ? String(pkgName) : "—"}</dd></div>
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">Version</dt><dd className="mono text-text-primary">{verBefore != null || verAfter != null ? `${verBefore ?? "—"} → ${verAfter ?? "—"}` : "—"}</dd></div>
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">CVE</dt><dd className="mono text-text-primary">{cve ? String(cve) : "—"}</dd></div>
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">Checked</dt>
            <dd className="text-text-secondary">
              <Tooltip>
                <Tooltip.Trigger><span>{checkedAt ? timeAgo(checkedAt) : "—"}</span></Tooltip.Trigger>
                <Tooltip.Content>{checkedAt ? fmtDateTime(checkedAt) : "—"}</Tooltip.Content>
              </Tooltip>
            </dd>
          </div>
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">Method</dt>
            <dd className="text-text-secondary">
              <Tooltip>
                <Tooltip.Trigger><span>{method ? humanMethod(method) : "—"}</span></Tooltip.Trigger>
                <Tooltip.Content>{method ? String(method) : "—"}</Tooltip.Content>
              </Tooltip>
            </dd>
          </div>
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">State</dt><dd className="mono text-text-secondary">{changed ? "changed" : "unchanged"}</dd></div>
        </dl>
      </div>

      {/* Short hashes with full values on hover */}
      <div className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-2 mono text-xs">
        <div className="rounded bg-bg-app border border-[var(--border-default)] p-2">
          <div className="text-text-muted text-2xs">BEFORE</div>
          <Tooltip>
            <Tooltip.Trigger><span className="mt-1 break-all text-text-primary block">{prePath ? shortHash(String(prePath)) : "—"}</span></Tooltip.Trigger>
            <Tooltip.Content>{prePath ? String(prePath) : "—"}</Tooltip.Content>
          </Tooltip>
        </div>
        <div className={`rounded bg-bg-app border p-2 ${valid ? "border-accent/30" : "border-vermilion/30"}`}>
          <div className={`text-2xs ${valid ? "text-accent" : "text-vermilion"}`}>AFTER</div>
          <Tooltip>
            <Tooltip.Trigger><span className="mt-1 break-all text-text-primary block">{postPath ? shortHash(String(postPath)) : "—"}</span></Tooltip.Trigger>
            <Tooltip.Content>{postPath ? String(postPath) : "—"}</Tooltip.Content>
          </Tooltip>
        </div>
      </div>
      <Tooltip>
        <Tooltip.Trigger><span className="mono text-[11px] text-text-muted mt-2 break-all block">Attestation: {sigStr ? shortHash(sigStr, 24) : sigLabel}</span></Tooltip.Trigger>
        <Tooltip.Content>{attestationSig ? String(attestationSig) : "—"}</Tooltip.Content>
      </Tooltip>

      {/* Raw JSON, collapsed by default */}
      <Accordion className="mt-3" hideSeparator>
        <Accordion.Item id="technical-details">
          <Accordion.Heading>
            <Accordion.Trigger className="cursor-pointer text-xs font-medium text-text-secondary">
              Technical details
              <Accordion.Indicator />
            </Accordion.Trigger>
          </Accordion.Heading>
          <Accordion.Panel>
            <Accordion.Body>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-2">
                <ScrollShadow className="rounded border border-[var(--border-default)] bg-[var(--bg-code)] max-h-[160px]">
                  <pre className="mono text-2xs p-2">{preJson ? JSON.stringify(preJson, null, 2) : "—"}</pre>
                </ScrollShadow>
                <ScrollShadow className="rounded border border-[var(--border-default)] bg-[var(--bg-code)] max-h-[160px]">
                  <pre className="mono text-2xs p-2">{postJson ? JSON.stringify(postJson, null, 2) : "—"}</pre>
                </ScrollShadow>
              </div>
            </Accordion.Body>
          </Accordion.Panel>
        </Accordion.Item>
      </Accordion>
    </div>
  );
}

export default EvidenceDiff;
