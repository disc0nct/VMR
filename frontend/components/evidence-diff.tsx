"use client";
import { Accordion, ScrollShadow, Tooltip } from "@heroui/react";
import { humanAction, timeAgo, shortHash, fmtDateTime } from "./format";
import { verdictForFlag, type EvidenceVerdict } from "../lib/evidence-view";

/**
 * What a stored record says about verification. THREE states, and the third
 * is not optional sugar.
 *
 * `true` is the server recording a positive result, `false` is it recording
 * a negative one, and `undefined` is it recording NOTHING at all. FE-001 was
 * `undefined` being collapsed into `false` — "we have no verdict" rendered as
 * "the host is vulnerable", which an operator reads as a result. Nothing on
 * this path may write `?? false` or `|| false` over a recorded verdict.
 *
 * There is exactly ONE slot for it (`hashValid`, named for the field the
 * record used to carry). A second, parallel "verified" prop is what let the
 * findings caller and the device page disagree about the same record, so the
 * two-slot shape is gone rather than documented.
 */
export type RecordedVerdict = boolean | undefined;

/**
 * The prop contract. The verdict-bearing fields are NOT all-optional-and-
 * therefore-forgotten: `hashValid` is the single recorded verdict (three
 * states, above) and `verifiedReason` is the server's own account of WHY the
 * row is or is not verified, which a reader must not have to infer from the
 * shape of a signature string.
 *
 * Build these with `evidenceDiffProps` (lib/evidence-view.ts), the one
 * derivation from a stored record — a hand-written partial shape here is the
 * defect that started all of this.
 */
export interface EvidenceDiffProps {
  prePath?: string;
  postPath?: string;
  preJson?: any;
  postJson?: any;
  attestationSig?: string;
  /** The recorded verdict. `undefined` = the record says nothing. */
  hashValid?: RecordedVerdict;
  /** The stored record itself, for callers that hold it whole. */
  evidence?: Record<string, any>;
  preHash?: string;
  postHash?: string;
  /** The server's own words for the verdict. Never overwritten. */
  verifiedReason?: string;
  taskId?: string;
  hostname?: string;
}

/**
 * The server's own tamper marker over a hash pair.
 *
 * `SERVER_EVIDENCE_ATTESTATION_PREFIX` in
 * `backend/src/modules/report/evidence.ts` — a value, not a signature, which
 * no verified predicate accepts. It is what lands in `attestationSig` on
 * every row that carries no accepted device proof, so the majority of rows
 * the console shows. Named here in ONE place because the console has to tell
 * it apart from a real signature; if the backend prefix ever changes, this is
 * the single line to change with it.
 */
export const SERVER_EVIDENCE_MARKER_PREFIX = "server-attestation:v1:";

/**
 * The attestation line, in the vocabulary the server actually writes.
 *
 * `storeEvidence` puts exactly one of these in `attestationSig`:
 *
 *   ed25519:<86 base64url>       the DEVICE's result signature, checked
 *                                against that device's enrolled result key
 *   server-attestation:v1:<hex>  a server marker over the hash pair — NOT a
 *                                signature, and not evidence of anything
 *                                about the host
 *   stub_sig_*, "unsigned"      historical forms from older builds
 *
 * The old table had an `ed25519:` row reading "Signed by the server
 * (Ed25519) — verifiable with the platform key". That is the pre-AG-003
 * world: the server used to sign a caller's success, and stopped. Naming the
 * server as the signer of a device signature is the same class of error as
 * the one FE-001 was — a conclusion the platform did not reach, stated as
 * fact to the operator deciding whether a host is fixed.
 *
 * Deliberately NOT a mirror of the backend's
 * `/^ed25519:[A-Za-z0-9_-]{86}$/` shape gate: this says what the value IS
 * shaped like, and the record's own `verifiedReason` says whether it
 * counted. Re-deriving the gate here would be a second copy of a server
 * rule, which is how the vocabulary drifted the first time.
 */
function attestationLabel(sig: string): string {
  if (!sig) return "No attestation signature";
  if (sig.startsWith("ed25519:")) return "Signed by the device (Ed25519) — the device's own result signature";
  if (sig.startsWith(SERVER_EVIDENCE_MARKER_PREFIX)) {
    return "Server tamper marker over the hash pair — not a device signature";
  }
  if (sig === "unsigned") return "No signature — hashes recorded only";
  if (sig.startsWith("stub_sig_")) {
    return "Legacy placeholder from an older build — hashes recorded, signature not cryptographic";
  }
  return "Unrecognised attestation value — the platform did not classify it as a signature";
}

/** The server's recorded reason, when the record carries one. */
function RecordedReason({ reason }: { reason?: string }) {
  if (!reason) return null;
  return (
    <div className="mt-2 mono text-2xs text-text-muted border border-dashed border-[var(--border-default)] rounded px-3 py-2">
      <span className="font-semibold uppercase tracking-[0.08em]">Recorded reason</span> — {reason}
    </div>
  );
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
  const evidence = props.evidence;
  const preHash = props.preHash;
  const postHash = props.postHash;

  if (evidence) {
    prePath = evidence.preHash || evidence.prePath || prePath;
    postPath = evidence.postHash || evidence.postPath || postPath;
    preJson = evidence.preJson || preJson;
    postJson = evidence.postJson || postJson;
    attestationSig = evidence.attestationSig || attestationSig;
  }
  if (preHash && !prePath) prePath = preHash;
  if (postHash && !postPath) postPath = postHash;

  // The recorded verdict, resolved ONCE. The order is the contract, and it
  // is a single expression because the findings modal and the device page
  // used to each hold their own copy of it and come out with opposite
  // answers for the same record (FE-001). A flag on the stored record is
  // authoritative — that is what the server actually decided — then the
  // caller's explicit prop. `undefined` survives to the renderer as a REAL
  // third state, never as `false`.
  const hashValid: RecordedVerdict = evidence
    ? evidence.verified ?? evidence.hashValid ?? props.hashValid
    : props.hashValid;

  // The server writes `verifiedReason` precisely so a reader does not have to
  // infer provenance from the shape of a signature string. Read it off the
  // raw record when a caller passed one (the dashboard widget hands the
  // record, not the derived props) and off the props otherwise.
  const recordedReason: string | undefined = pick(evidence?.verifiedReason, props.verifiedReason);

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
            <div className="text-sm font-semibold">Evidence diff — verification{props.taskId ? <span className="mono text-2xs font-normal text-text-muted" title={String(props.taskId)}><span aria-hidden> · task {String(props.taskId).slice(-8)}</span><span className="sr-only"> · task {String(props.taskId)}</span></span> : null}</div>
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
          <RecordedReason reason={recordedReason} />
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

  // The attestation line. The whole label table used to live here and be
  // thrown away: the rendered line was `sigStr ? shortHash(sigStr, 24) :
  // sigLabel`, so the English only ever appeared when there was NO signature
  // and every real row read "Attestation: <some hash>". See
  // `attestationLabel` for the vocabulary and why the `ed25519:` row used to
  // name the wrong signer.
  const sigStr = attestationSig ? String(attestationSig) : "";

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
        <div className="text-sm font-semibold">Evidence diff — verification{props.taskId ? <span className="mono text-2xs font-normal text-text-muted" title={String(props.taskId)}><span aria-hidden> · task {String(props.taskId).slice(-8)}</span><span className="sr-only"> · task {String(props.taskId)}</span></span> : null}</div>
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
          // "Not fixed" records that no device-signed proof was ACCEPTED. That
          // is not a statement about what the host is running, and when the
          // record carries the server's reason it is usually a statement about
          // the platform's own bookkeeping. So the host claim is made only
          // when the record supports it; otherwise the reason is shown in its
          // place (below) rather than a conclusion nobody reached.
          <span><span className="font-semibold">Not fixed yet</span> — {recordedReason
            ? <>no device-signed proof of this result was accepted{host ? <> for <span className="mono">{String(host)}</span></> : null}.</>
            : <>{host ? <span className="mono">{String(host)}</span> : "this host"} still runs the vulnerable version.</>}</span>
        )}
      </div>

      <RecordedReason reason={recordedReason} />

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
                <Tooltip.Trigger aria-label={`Checked ${checkedAt ? fmtDateTime(checkedAt) : "never"} — the relative time is in the tooltip`}><span>{checkedAt ? timeAgo(checkedAt) : "—"}</span></Tooltip.Trigger>
                <Tooltip.Content>{checkedAt ? fmtDateTime(checkedAt) : "—"}</Tooltip.Content>
              </Tooltip>
            </dd>
          </div>
          <div className="flex gap-2"><dt className="text-text-muted w-20 shrink-0">Method</dt>
            <dd className="text-text-secondary">
              <Tooltip>
                <Tooltip.Trigger aria-label={`Detection method ${method ? String(method) : "unknown"} — the raw value is in the tooltip`}><span>{method ? humanMethod(method) : "—"}</span></Tooltip.Trigger>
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
            <Tooltip.Trigger aria-label={`Previous package path ${prePath ? String(prePath) : "none"} — the full value is in the tooltip`}><span className="mt-1 break-all text-text-primary block">{prePath ? shortHash(String(prePath)) : "—"}</span></Tooltip.Trigger>
            <Tooltip.Content>{prePath ? String(prePath) : "—"}</Tooltip.Content>
          </Tooltip>
        </div>
        <div className={`rounded bg-bg-app border p-2 ${verdict === "fixed" ? "border-accent/30" : verdict === "not-fixed" ? "border-vermilion/30" : "border-[var(--border-default)]"}`}>
          <div className={`text-2xs ${verdict === "fixed" ? "text-accent" : verdict === "not-fixed" ? "text-vermilion" : "text-text-muted"}`}>AFTER</div>
          <Tooltip>
            <Tooltip.Trigger aria-label={`Post-remediation package path ${postPath ? String(postPath) : "none"} — the full value is in the tooltip`}><span className="mt-1 break-all text-text-primary block">{postPath ? shortHash(String(postPath)) : "—"}</span></Tooltip.Trigger>
            <Tooltip.Content>{postPath ? String(postPath) : "—"}</Tooltip.Content>
          </Tooltip>
        </div>
      </div>
      <Tooltip>
        <Tooltip.Trigger aria-label={`Attestation ${attestationLabel(sigStr)} — the full signature is in the tooltip`}><span className="mono text-[11px] text-text-muted mt-2 break-all block">Attestation: {attestationLabel(sigStr)}{sigStr ? <span className="text-text-muted"> {shortHash(sigStr, 24)}</span> : null}</span></Tooltip.Trigger>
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
