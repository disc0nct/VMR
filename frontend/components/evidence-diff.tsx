"use client";
import { Accordion, ScrollShadow, Tooltip } from "@heroui/react";
import { humanAction, timeAgo, shortHash, fmtDateTime } from "./format";
import { verdictForFlag, type EvidenceVerdict } from "../lib/evidence-view";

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
  // FE-001: `hashValid` has THREE states, not two. `undefined` means the
  // record carries no verification result at all, and the old
  // `hashValid ?? false` collapsed that into `false` — so every caller that
  // did not pass the prop (the whole Findings queue evidence modal did)
  // rendered a hardcoded vermilion "NOT FIXED" over records the server had
  // marked verified. "We have no verdict" is not "the host is vulnerable".
  // The mapping is `verdictForFlag`, derived once in lib/evidence-view.ts
  // and shared with the record→props mapping: two places each holding their
  // own copy of a rule is how the attestation vocabulary drifted.
  const recorded = verdictForFlag(hashValid);
  // Provisional until the payload is inspected below.
  let verdict: EvidenceVerdict = recorded;

  if (!hasEvidence) {
    // FE-001, second half. A record that carries a VERDICT but no
    // comparable payload is not "no evidence yet". The old early return
    // said "No evidence yet — run a remediation" for it, which on a
    // `verified_fixed` row tells the operator to re-run a remediation
    // that has already run and already verified. Say what is actually
    // known, and say what is missing.
    if (recorded !== "unknown") {
      const known = recorded === "fixed";
      return (
        <div className={`border rounded-lg p-4 ${known ? "border-accent/30 bg-accent/5" : "border-vermilion/30 bg-vermilion/5"}`}>
          <div className="flex items-center justify-between gap-2">
            <div className="text-sm font-semibold">Evidence diff — verification{props.taskId ? <span className="mono text-2xs font-normal text-text-muted"> · task {String(props.taskId).slice(-8)}</span> : null}</div>
            {known ? (
              <span className="mono text-xs px-2 py-0.5 rounded font-bold bg-accent text-white">FIXED</span>
            ) : (
              <span className="mono text-xs px-2 py-0.5 rounded font-bold bg-vermilion text-white">NOT FIXED</span>
            )}
          </div>
          <div className={`mt-3 text-xs rounded px-3 py-2 border ${known ? "bg-accent/10 border-accent/30 text-text-primary" : "bg-vermilion/10 border-vermilion/30 text-text-primary"}`}>
            {known ? (
              <span><span className="font-semibold">Fix verified</span> — the verify route recorded this finding as fixed{props.hostname ? <> on <span className="mono">{String(props.hostname)}</span></> : null}.</span>
            ) : (
              <span><span className="font-semibold">Not fixed yet</span> — the verify route recorded this finding as NOT fixed{props.hostname ? <> on <span className="mono">{String(props.hostname)}</span></> : null}.</span>
            )}
          </div>
          <div className="mt-3 mono text-xs text-text-muted border border-dashed border-[var(--border-default)] rounded p-3 text-center">
            This record carries no before/after hash pair, so there is nothing to compare here. The verdict above is what the server stored.
          </div>
        </div>
      );
    }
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
  // Resolve the verdict ONCE. A recorded boolean always wins — `false` is
  // the verify route saying the host still runs the vulnerable version, and
  // an `ok`-shaped `post.verification` must not talk it back into "fixed".
  // Only a record that carries NO boolean may be classified by its own
  // payload, and a version difference alone never is: before 5.15.0-46 ->
  // after 5.15.0-53 can equally mean "the target was required but never
  // installed". What is left is `unknown` — and unknown renders as unknown.
  if (recorded === "unknown") {
    if (explicitFixed) verdict = "fixed";
    else if (explicitOpen) verdict = "not-fixed";
  }
  // A recorded version difference is NOT a verdict (see above), but it is
  // worth saying out loud on an unverified row: the machine changed and
  // nobody has proved what it changed to.
  const unverifiedButMoved = verdict === "unknown" && versionChanged;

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

  // One skin for all three states so the badge, the banner and the hash
  // tiles can never drift apart. "unknown" is deliberately NEUTRAL: it is
  // not an accent (nothing verified) and not vermilion (nothing failed).
  const skin =
    verdict === "fixed" ? "border-accent/30 bg-accent/5"
      : verdict === "not-fixed" ? "border-vermilion/30 bg-vermilion/5"
        : "border-[var(--border-default)] bg-bg-app";

  return (
    <div className={`border rounded-lg p-4 ${skin}`}>
      <div className="flex items-center justify-between gap-2">
        <div className="text-sm font-semibold">Evidence diff — verification{props.taskId ? <span className="mono text-2xs font-normal text-text-muted"> · task {String(props.taskId).slice(-8)}</span> : null}</div>
        {verdict === "fixed" ? (
          <span className="mono text-xs px-2 py-0.5 rounded font-bold bg-accent text-white">FIXED</span>
        ) : verdict === "unknown" ? (
          <span className="mono text-xs px-2 py-0.5 rounded font-bold border border-[var(--border-default)] text-text-secondary">NO VERDICT RECORDED</span>
        ) : (
          <span className="mono text-xs px-2 py-0.5 rounded font-bold bg-vermilion text-white">NOT FIXED</span>
        )}
      </div>

      {/* Plain-words verdict banner */}
      <div className={`mt-3 text-xs rounded px-3 py-2 border ${verdict === "fixed" ? "bg-accent/10 border-accent/30 text-text-primary" : verdict === "unknown" ? "bg-bg-app border-[var(--border-default)] text-text-secondary" : "bg-vermilion/10 border-vermilion/30 text-text-primary"}`}>
        {verdict === "fixed" ? (
          <span><span className="font-semibold">Fix verified</span> — the vulnerability is gone.</span>
        ) : verdict === "unknown" ? (
          <span><span className="font-semibold">No verification result recorded</span> — this diff shows what changed on {host ? <span className="mono">{String(host)}</span> : "the host"}, not that the fix was checked. Run the verify step before treating this finding as fixed.</span>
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
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">State</dt><dd className="mono text-text-secondary">{changed ? "changed" : "unchanged"}{unverifiedButMoved ? " (version moved, unverified)" : ""}</dd></div>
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
        <div className={`rounded bg-bg-app border p-2 ${verdict === "fixed" ? "border-accent/30" : verdict === "not-fixed" ? "border-vermilion/30" : "border-[var(--border-default)]"}`}>
          <div className={`text-2xs ${verdict === "fixed" ? "text-accent" : verdict === "not-fixed" ? "text-vermilion" : "text-text-muted"}`}>AFTER</div>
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
