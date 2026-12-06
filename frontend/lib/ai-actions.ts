import { capabilityFor } from "../components/rbac";
import type { AiActionDescriptor } from "../components/page-context";

export interface AiActionPointer {
  type: "finding" | "device";
  id: string;
  label?: string;
}

export interface AiActionAvailability {
  triage?: boolean;
  remediation?: "package" | "kb" | null;
  evidence?: boolean;
  device?: boolean;
  findings?: boolean;
}

export interface AiActionInput {
  pointer: AiActionPointer | null;
  role: string | null | undefined;
  available?: AiActionAvailability;
}

type Candidate = AiActionDescriptor & { capability: string };

function permitted(role: string | null | undefined, capability: string): boolean {
  // Every chip is an assistant surface first, including read/navigation chips.
  // Viewer/Auditor therefore receive no chips even where the underlying read
  // route would allow them.
  return capabilityFor(role, "use_ai_assistant").allowed && capabilityFor(role, capability).allowed;
}

/**
 * Deterministic, pointer-owned action descriptors. Model output is deliberately
 * not an input: the provider can explain a workflow, but only this table can
 * declare an action. Handlers and raw finding/device records stay page-local.
 */
export function buildAiActions({ pointer, role, available = {} }: AiActionInput): AiActionDescriptor[] {
  if (!pointer || !pointer.id) return [];

  const candidates: Candidate[] = pointer.type === "finding"
    ? [
        { id: "finding-triage", label: "Triage", capability: "triage" },
        {
          id: "finding-remediate",
          label: available.remediation === "kb" ? "Remediate KB" : "Remediate",
          capability: "dispatch",
        },
        { id: "finding-evidence", label: "View evidence", capability: "use_ai_assistant" },
        { id: "finding-device", label: "Open device", capability: "use_ai_assistant" },
      ]
    : [
        {
          id: "device-remediate",
          label: available.remediation === "kb" ? "Remediate KB" : "Remediate",
          capability: "dispatch",
        },
        { id: "device-findings", label: "View findings", capability: "use_ai_assistant" },
      ];

  const isAvailable = (candidate: Candidate): boolean => {
    if (candidate.id === "finding-triage") return available.triage === true;
    if (candidate.id === "finding-remediate" || candidate.id === "device-remediate") {
      return available.remediation === "package" || available.remediation === "kb";
    }
    if (candidate.id === "finding-evidence") return available.evidence === true;
    if (candidate.id === "finding-device") return available.device === true;
    if (candidate.id === "device-findings") return available.findings === true;
    return false;
  };

  return candidates
    .filter((candidate) => isAvailable(candidate) && permitted(role, candidate.capability))
    .map(({ id, label }) => ({ id, label }));
}
