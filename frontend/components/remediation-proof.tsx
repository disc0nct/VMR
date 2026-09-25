"use client";
import { Chip, Tooltip } from "@heroui/react";
import { resultProofView, type ResultChip } from "../lib/remediation-contract";

/**
 * The provenance surfaces for a remediation row.
 *
 * Two separate questions, two separate widgets — collapsing them is what let
 * a device-signed, proof-verified success render as a grey "Unverified" chip
 * with the tooltip "the result was never verified":
 *
 *   ResultAttestationChip  WHAT KIND of provenance the server recorded
 *   ResultProofSummary     WHICH PROOF ARTIFACT backs it (receipt id + the
 *                          instant the server verified the signature), or
 *                          plainly that there is none
 */

/** The status chip with its provenance tooltip. */
export function ResultAttestationChip({ chip }: { chip: ResultChip }) {
  if (!chip.tip) {
    return (
      <Chip color={chip.color} variant="soft" size="sm" className="font-mono text-2xs">
        {chip.label}
      </Chip>
    );
  }
  return (
    <Tooltip>
      <Tooltip.Trigger>
        <span className="inline-flex">
          <Chip color={chip.color} variant="soft" size="sm" className="font-mono text-2xs">
            {chip.label}
          </Chip>
        </span>
      </Tooltip.Trigger>
      <Tooltip.Content>{chip.tip}</Tooltip.Content>
    </Tooltip>
  );
}

/** The proof evidence line for an expanded result row. */
export function ResultProofSummary({ resultJson }: { resultJson: any }) {
  const proof = resultProofView(resultJson);
  return (
    <div className="mono text-2xs text-text-secondary border-t border-[var(--border-default)] pt-2" data-proof-state={proof.deviceSigned ? "device-signed" : proof.attestation || "none"}>
      <span className="text-text-muted">Provenance: </span>
      <span>{proof.summary}</span>
      {proof.receiptId ? (
        <span className="block">
          <span className="text-text-muted">Result receipt: </span>
          <span className="break-all">{proof.receiptId}</span>
        </span>
      ) : null}
      {proof.verifiedAt ? (
        <span className="block">
          <span className="text-text-muted">Signature verified at: </span>
          <span>{proof.verifiedAt}</span>
        </span>
      ) : null}
    </div>
  );
}

export default ResultAttestationChip;
