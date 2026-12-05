import type { ReactNode } from "react";
import { Alert, Chip, ScrollShadow, Table, Tooltip } from "@heroui/react";
import { Button } from "../ui";
import { fallbackSignalOf } from "../remediation-fallback";
import { ResultProofSummary } from "../remediation-proof";
import { humanVerification } from "../../lib/remediation-presentation";
import { outputScopeNote, proofSummary, safeAgentOutput } from "../../lib/remediation-output";
import type { RemediationsActionsModel } from "../../lib/remediations-actions";
import { unavailableReason } from "../../lib/unavailable-action";

export function renderFallbackBundleRow(options: {
  task: any;
  target: string;
  bundle: any;
  actions: RemediationsActionsModel;
}): ReactNode {
  const { task, target, bundle, actions } = options;
  const pinnedVersion = typeof bundle.targetVersion === "string" ? bundle.targetVersion.trim() : "";
  const versionPinned = Boolean(pinnedVersion) && pinnedVersion !== "latest";
  return (
    <Table.Row key={`${task.id}-fallback`} id={`${task.id}-fallback`}>
      <Table.Cell colSpan={8} className="bg-[var(--bg-app)]">
        <div className="p-2">
          <Alert status="warning"><Alert.Indicator /><Alert.Content>
            <Alert.Title className="text-xs font-semibold">Fallback bundle ready - review before installing</Alert.Title>
            <Alert.Description className="text-xs">
              <span className="block mono text-2xs">Origin: {String(bundle.origin || "unknown")}</span>
              <span className="block mono text-2xs break-all">URL: {String(bundle.url || "-")}</span>
              <span className="block mono text-2xs break-all">SHA256: {String(bundle.sha256 || "-")}</span>
              <span className="block mt-1">Package {String(bundle.pkg || target)} ({String(bundle.kind || "package")}) target {String(bundle.targetVersion || "latest")}{fallbackSignalOf(task) ? ` - failure signal: ${fallbackSignalOf(task)}` : ""}. Third-party bytes: dispatch needs tenant opt-in (allowThirdPartyFallback).</span>
              {!versionPinned && <span className="block mt-1 font-medium">Pinned version required - offline bundles need an exact upstream version, not &apos;latest&apos;. Resolve again from a task with a pinned targetVersion.</span>}
            </Alert.Description>
          </Alert.Content></Alert>
          <div className="flex gap-2 mt-2 flex-wrap items-center">
            <Chip color="warning" variant="soft" size="sm" className="font-mono text-2xs">{String(bundle.kind || "offline package")}</Chip>
            {!versionPinned && <Chip color="danger" variant="soft" size="sm" className="font-mono text-2xs">needs pinned version</Chip>}
            {versionPinned ? (
              <Tooltip><Button variant="primary" size="sm" loading={actions.fallbackBusyId === task.id + "create"} onPress={() => actions.createOfflineTask(task)}>Create offline install task</Button><Tooltip.Content>Create the offline install task (goes to pending approval)</Tooltip.Content></Tooltip>
            ) : (
              // Disabled sibling pattern (no trigger wrapping the button): the
              // button keeps its handler - createOfflineTask refuses locally
              // with a toast - and the reason is its own named focus stop.
              <span className="inline-flex items-center gap-1.5">
                <Button variant="primary" size="sm" loading={actions.fallbackBusyId === task.id + "create"} disabled onPress={() => actions.createOfflineTask(task)}>Create offline install task</Button>
                {unavailableReason("Create offline install task", "Disabled - the bundle has no pinned version; offline bundles require an exact upstream version, not 'latest'")}
              </span>
            )}
            <Button variant="ghost" size="sm" onPress={() => actions.dismissFallbackBundle(task.id)}>Dismiss</Button>
          </div>
        </div>
      </Table.Cell>
    </Table.Row>
  );
}

export function renderTaskResultRow(options: { task: any; result: any }): ReactNode {
  const { task, result } = options;
  const verification = humanVerification(result.verification, task.action);
  const commandOk = result.exitCode === 0;
  const summary = verification?.ok === false
    ? "The command ran on the host, but verification found the vulnerability is still there — the finding stays open."
    : verification?.ok === true ? "Command ran and verification confirmed the fix."
      : commandOk ? "Command ran successfully on the host." : "The command failed on the host.";
  const safeOutput = safeAgentOutput(result);
  const proofs = proofSummary(result);
  return (
    <Table.Row key={`${task.id}-detail`} id={`${task.id}-detail`}>
      <Table.Cell colSpan={8} className="bg-[var(--bg-app)]">
        <div className="text-xs space-y-2 p-2">
          {result.rejected && <div className="font-medium text-vermilion">Rejected by {result.rejectedBy || "an operator"} on {result.rejectedAt ? new Date(result.rejectedAt).toLocaleString() : "unknown date"} — no command was sent to the host.{result.rejectedReason ? ` Reason: ${result.rejectedReason}` : ""}</div>}
          <div className={`font-medium ${verification?.ok === false || !commandOk ? "text-vermilion" : "text-teal-600 dark:text-teal-400"}`}>{summary}</div>
          {task.diagnosis && (
            <Alert status={task.diagnosis.retryable ? "warning" : "danger"}><Alert.Indicator /><Alert.Content>
              <Alert.Title className="text-xs font-semibold">Why it failed: {task.diagnosis.cause}</Alert.Title>
              <Alert.Description className="text-xs">{task.diagnosis.detail && <span className="block">{String(task.diagnosis.detail)}</span>}<span className="block mt-1"><span className="font-medium">What to do: </span>{String(task.diagnosis.action)}</span>{!task.diagnosis.retryable && <span className="block mt-1">Retrying the same task will fail the same way — resolve the cause first.</span>}</Alert.Description>
            </Alert.Content></Alert>
          )}
          <div className="mono text-2xs"><span className="text-text-muted">Agent report: </span><span className={commandOk ? "text-teal-600 dark:text-teal-400" : "text-vermilion"}>{commandOk ? "command completed successfully" : `command failed (exit ${result.exitCode})`}</span>{result.receivedAt && <span className="text-text-muted"> • reported {new Date(result.receivedAt).toLocaleString()}</span>}</div>
          {result.stdout && <div><div className="mono text-2xs text-text-muted mb-1">Output from the agent on the host:</div><ScrollShadow className="max-h-32 border border-[var(--border-default)] rounded p-2 bg-[var(--bg-surface)]"><pre className="whitespace-pre-wrap break-all text-2xs mono text-text-secondary">{safeOutput.text}</pre></ScrollShadow><div className="mono text-2xs text-text-muted mt-1">{outputScopeNote(safeOutput)}</div></div>}
          {verification && <div className={`mono text-2xs ${verification.ok === true ? "text-teal-600 dark:text-teal-400" : verification.ok === false ? "text-vermilion" : "text-text-secondary"}`}>Verification: {verification.text}</div>}
          <div className="mono text-2xs text-text-muted">Before/after state fingerprints (tamper-evident): {proofs.pre} → {proofs.post}</div>
          <ResultProofSummary resultJson={result} />
        </div>
      </Table.Cell>
    </Table.Row>
  );
}
