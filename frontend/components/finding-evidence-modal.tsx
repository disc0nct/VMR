"use client";
import { Button, Modal, Skeleton } from "@heroui/react";
import { EvidenceDiff } from "./evidence-diff";
import { formatDeviceLifecycle, humanStatus } from "./format";
import { evidenceDiffProps, evidenceVerdict } from "../lib/evidence-view";

/**
 * The Findings-queue evidence modal (FE-001).
 *
 * This used to be ~90 lines of inline JSX inside `app/findings/page.tsx`,
 * which is why nothing could test it: the evidence fetch is an event
 * handler, so the markup was unreachable from a test and the one thing an
 * operator actually reads about a finding's proof could only be checked by
 * reading the source. It is its own component now — the page still owns
 * the fetch and the state, this owns the rendering — so a test can drive
 * the real markup with a real server record.
 *
 * The critical property, and the bug: this modal used to pass THREE props
 * to `<EvidenceDiff>` (preJson, postJson, attestationSig) out of fifteen.
 * `hashValid` therefore fell to the component's `?? false` default and the
 * modal rendered a hardcoded vermilion "NOT FIXED" badge over records the
 * server had stored as `verified: true`, while the device page — same
 * record, full mapping — rendered "FIXED". Two surfaces, identical data,
 * opposite conclusions, on the primary triage surface.
 *
 * Both surfaces now derive their props from `lib/evidence-view.ts`. A new
 * mapping added here instead of there is a regression, not a style choice.
 */
export interface FindingEvidenceModalProps {
  /** Which finding the modal is showing (null = closed). */
  target: any | null;
  /** The record from `GET /reports/evidence/:deviceId/:findingId/diff`. */
  data?: any | null;
  loading?: boolean;
  /** Operator-facing fetch/absence message, shown instead of the diff. */
  message?: string;
  /** The queue's own name for the host, when it knows one. */
  deviceLabel?: string;
  onClose: () => void;
}

/**
 * Detection evidence: WHY this finding exists (build vs fix, EOL, KEV due,
 * aliases) — proves the finding is real even when no remediation
 * attestation has been recorded yet. Pure function of the finding row and
 * its `evidenceJson`, so it renders identically whatever the verdict is.
 */
function DetectionEvidence({ target }: { target: any }) {
  const v = target?.vulnerability || {};
  const ev = (() => {
    try {
      return typeof target?.evidenceJson === "string" ? JSON.parse(target.evidenceJson) : target?.evidenceJson || {};
    } catch {
      return {};
    }
  })();
  const swName = ev?.software?.name || ev?.priorEvidence?.pkg || ev?.priorEvidence?.name || ev?.pkg || ev?.package || null;
  // Installed/fixed span the trivy shape ({pkg,installed,fixed}),
  // the alias-correlation shape ({software:{name,version,installed,
  // fixed},fixedVersion}) and the generic {version,fixedVersion} rows.
  const swInstalled = ev?.software?.installed || ev?.software?.version || ev?.installed || ev?.version || null;
  const swFixed = ev?.software?.fixed || ev?.software?.fixedVersion || ev?.fixed || ev?.fixedVersion || v?.fixedVersion || null;
  const osCpe = ev?.os?.cpe || null;
  const fullBuild = ev?.os?.fullBuild || null;
  const fixedBuild = ev?.os?.fixedBuild || null;
  // EOL lifecycle notes from the detector ({lifecycle:{state,
  // eolDate,daysSinceEol}} — lifecycle-sync.ts detectEol).
  // Parity with the drawer OS-evidence lifecycle row: device
  // relation first (lifecycleState/daysSinceEol ride the
  // findings payload), detector evidenceJson.lifecycle fallback.
  const lc = ev?.lifecycle && typeof ev.lifecycle === "object" ? ev.lifecycle : null;
  const lifecycleText = formatDeviceLifecycle({
    state: target?.device?.lifecycleState ?? lc?.state,
    daysSinceEol: target?.device?.daysSinceEol ?? lc?.daysSinceEol,
    eolDate: lc?.eolDate,
  });
  const kevDue = v?.kevDueDate || null;
  const matchedAlias = ev?.matchedAlias === true;
  const scannerSev = ev?.trivy?.severity || ev?.severity || null;
  // Scanner method: open trivy rows carry {scanner:'trivy',...};
  // scanner-resolved rows carry {method:'scanner-absent',
  // priorEvidence} (inventory routes scanner-absence resolver).
  const scanner = typeof ev?.scanner === "string" ? ev.scanner : null;
  const scanMethod = typeof ev?.method === "string" ? ev.method : null;
  const prior = ev?.priorEvidence && typeof ev.priorEvidence === "object" ? ev.priorEvidence : null;
  const priorPkg = prior ? prior?.software?.name || prior?.pkg || prior?.package || null : null;
  const priorVer = prior ? prior?.software?.version || prior?.installed || prior?.version || null : null;
  const rows: Array<[string, React.ReactNode]> = [];
  if (osCpe) rows.push(["OS", <span key="os" className="mono text-xs font-medium text-text-primary">{osCpe}</span>]);
  if (fullBuild) rows.push(["Installed build", <span key="fb" className="mono text-xs">{fullBuild}</span>]);
  if (fixedBuild) rows.push(["Fixed in", <span key="fx" className="mono text-xs">{fixedBuild && fixedBuild !== "*" ? fixedBuild : "no patch published (end of life)"}</span>]);
  if (swName) rows.push(["Package", <span key="pkg" className="mono text-xs">{swName}</span>]);
  if (swInstalled) rows.push(["Installed", <span key="ins" className="mono text-xs">{String(swInstalled)}</span>]);
  if (swFixed) rows.push(["Fixed", <span key="fix" className="mono text-xs">{String(swFixed)}</span>]);
  if (lifecycleText && lifecycleText !== "unknown") rows.push(["Lifecycle", <span key="eol" className="mono text-xs text-text-primary">{lifecycleText}</span>]);
  if (kevDue) rows.push(["KEV due", <span key="kev" className="mono text-xs text-danger">{new Date(kevDue).toLocaleDateString()}</span>]);
  if (scanner || scanMethod) rows.push(["Scanner", <span key="scan" className="mono text-xs">{[scanner, scanMethod].filter(Boolean).join(" · ")}{priorPkg ? ` (prior: ${priorPkg}${priorVer ? ` ${priorVer}` : ""})` : ""}</span>]);
  if (scannerSev) rows.push(["Scanner severity", <span key="ssev" className="mono text-xs">{String(scannerSev)} (scanner scale — platform risk above may differ)</span>]);
  if (matchedAlias) rows.push(["Match", <span key="wm" className="mono text-xs text-warning">weak match — confirm before remediating</span>]);
  if (!rows.length) return null;
  return (
    <div className="mb-3 border border-border-default rounded p-2.5 space-y-1">
      <div className="text-2xs font-mono uppercase tracking-wide text-text-muted">Detection evidence</div>
      {rows.map(([k, val]) => (
        <div key={k} className="flex items-center justify-between gap-3 text-xs">
          <span className="text-text-muted">{k}</span>
          {val}
        </div>
      ))}
    </div>
  );
}

/**
 * Everything the modal shows below its header.
 *
 * Split out from the overlay shell for one concrete reason: a HeroUI
 * `Modal.Backdrop` is a React-Aria portal and renders NOTHING under
 * `renderToString`, so a spec driving the whole modal asserts against an
 * empty string and passes. This is the component the modal actually
 * renders, so it is the honest thing to test.
 */
export function FindingEvidenceBody({
  target,
  data,
  loading = false,
  message = "",
  hostname = "",
}: Omit<FindingEvidenceModalProps, "onClose" | "deviceLabel"> & { hostname?: string }) {
  return (
    <>
      {loading && <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>}
      {!loading && message && <div className="mono text-xs text-text-muted">{message}</div>}
      {!loading && <DetectionEvidence target={target || {}} />}
      {!loading && (() => {
        // The finding's operator status and the recorded DEVICE PROOF are two
        // different facts, and the modal used to show them side by side with
        // no reconciliation: "Verified fixed" in the header, "NOT FIXED" an
        // inch below. Neither is wrong — a verify can be recorded by hand —
        // but the reader deserves the sentence that joins them.
        const settled = target?.status === "verified_fixed" || target?.status === "verified";
        // ONE verdict derivation (lib/evidence-view), not `verified === false`:
        // legacy rows carry `hashValid` instead, and EvidenceDiff already
        // renders those as NOT FIXED. Reading only one half of the record
        // would leave the same contradiction on the other half.
        if (!settled || evidenceVerdict(data) !== "not-fixed") return null;
        return (
          <div className="mb-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-text-secondary">
            <span className="font-semibold text-text-primary">Status and proof disagree.</span>{" "}
            This finding&apos;s status is {humanStatus(target.status)}, but the stored proof did not verify
            {typeof data?.verifiedReason === "string" && data.verifiedReason.length > 0 ? ` (${data.verifiedReason.replace(/^unverified:\s*/, "")})` : ""}.
            The status is the triage decision; the proof is the device&apos;s signed result. Re-verify the finding, or reopen it if it is not fixed.
          </div>
        );
      })()}
      {!loading && data && (
        <EvidenceDiff {...evidenceDiffProps(data, { hostname })} />
      )}
    </>
  );
}

export function FindingEvidenceModal({
  target,
  data,
  loading = false,
  message = "",
  deviceLabel = "",
  onClose,
}: FindingEvidenceModalProps) {
  const hostname = deviceLabel || target?.hostname || "";
  return (
    <Modal.Backdrop isOpen={!!target} onOpenChange={(open) => { if (!open) onClose(); }}>
      <Modal.Container>
        <Modal.Dialog aria-label="Finding evidence" className="sm:max-w-2xl">
          <Modal.CloseTrigger />
          <Modal.Header>
            <div>
              <div className="font-semibold">Evidence — {target?.vulnerability?.cveId ?? ""}</div>
              <div className="text-xs text-text-muted">{hostname} · Operator status: {humanStatus(target?.status)}</div>
            </div>
          </Modal.Header>
          <Modal.Body>
            <FindingEvidenceBody target={target} data={data} loading={loading} message={message} hostname={hostname} />
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" size="sm" onPress={onClose}>Close</Button>
          </Modal.Footer>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}

export default FindingEvidenceModal;
