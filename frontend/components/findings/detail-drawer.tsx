import type { ReactNode } from "react";
import Link from "next/link";
import { Button, Chip, Drawer } from "@heroui/react";
import { Sparkles, Tag } from "lucide-react";
import { capabilityFor } from "../rbac";
import { findingChipColor, formatDeviceLifecycle, humanAction, humanStatus, shouldShowVerifiedOpenNote } from "../format";
import { unavailableAction } from "../../lib/unavailable-action";
import { deriveFindingPackage } from "../../lib/finding-package";
import { ASSIGNEE_DIRECTORY_LIMIT, assigneeLabel, type FindingsActionsModel } from "../../lib/findings-actions";
import type { FindingsQueryModel } from "../../lib/findings-query";
import { findingActionSubject, isWeakMatch, renderFindingRemediationAction, renderWeakMatchChip } from "./finding-actions";

export function renderFindingDetailDrawer(options: {
  query: FindingsQueryModel;
  actions: FindingsActionsModel;
  role: string | null | undefined;
  canTriage: boolean;
  registeredAiActions?: Array<{ id: string; label: string }>;
  onRunAiAction?: (id: string) => void;
}): ReactNode {
  const { query, actions, role, canTriage, registeredAiActions = [], onRunAiAction } = options;
  const selected = actions.selected;
  const slaDue = selected?.slaDue ? new Date(selected.slaDue) : null;
  const kevDue = selected?.vulnerability?.kev && selected?.vulnerability?.kevDueDate ? new Date(selected.vulnerability.kevDueDate) : null;
  const kevOverdue = selected?.overdue === true && (selected?.overdueSource === "kev" || selected?.overdueSource === "both");
  const shownDue = kevOverdue ? kevDue : slaDue;
  const overdue = typeof selected?.overdue === "boolean" ? selected.overdue : slaDue ? slaDue.getTime() < Date.now() : false;
  const description = selected ? selected.description || selected.vulnerability?.description || "—" : "";
  const hostname = selected
    ? selected.hostname || selected.device?.hostname || query.deviceNameById[String(selected.deviceId)] || (selected.deviceId ? String(selected.deviceId).slice(-8) : "—")
    : "—";
  const directoryComplete = actions.assigneesLoaded && actions.assignees.length < ASSIGNEE_DIRECTORY_LIMIT;
  const assignee = assigneeLabel(selected?.assigneeId, actions.assignees, directoryComplete);
  const assigneeMissing = !!selected?.assigneeId && !actions.assignees.some((user: any) => String(user.id) === String(selected.assigneeId));
  const software = selected?.evidenceJson?.software || null;
  const softwareName = deriveFindingPackage(selected?.evidenceJson, selected?.device ? { os: selected.device.os, osBuild: selected.device.osBuild } : undefined) || "—";
  const softwareVersion = software?.version || selected?.evidenceJson?.version || "—";
  const softwareInstalled = software?.installed || softwareVersion;
  const softwareFixed = software?.fixed || software?.fixedVersion || selected?.vulnerability?.fixedVersion || "—";
  const os = selected?.evidenceJson?.os || null;
  let evidence: any = {};
  try { evidence = typeof selected?.evidenceJson === "string" ? JSON.parse(selected.evidenceJson) : selected?.evidenceJson || {}; } catch { evidence = {}; }
  const lifecycle = evidence?.lifecycle && typeof evidence.lifecycle === "object" ? evidence.lifecycle : null;
  const lifecycleText = formatDeviceLifecycle({
    state: selected?.device?.lifecycleState ?? lifecycle?.state,
    daysSinceEol: selected?.device?.daysSinceEol ?? lifecycle?.daysSinceEol,
    eolDate: lifecycle?.eolDate,
  });
  const riskColor = selected
    ? selected.riskScore >= 90 ? "text-vermilion" : selected.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400"
    : "";
  const triageRefusal = (subject: string) => capabilityFor(role, "triage", `records your triage decision on ${subject}, which is what starts its remediation clock and its SLA`);

  const softwareEvidence = () => (
    <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
      <div className="text-2xs text-text-muted uppercase">Software evidence</div>
      <div><span className="text-text-muted">name: </span><span className="text-text-primary">{softwareName}</span></div>
      <div><span className="text-text-muted">version: </span><span className="text-text-primary">{softwareVersion}</span></div>
      <div><span className="text-text-muted">installed: </span><span className="text-text-primary">{softwareInstalled}</span></div>
      <div><span className="text-text-muted">fixed: </span><span className="text-text-primary">{softwareFixed}</span></div>
    </div>
  );

  const detectionItems: Array<[string, ReactNode]> = [];
  if (lifecycle && (lifecycle.state || lifecycle.eolDate)) {
    detectionItems.push(["Lifecycle", <span key="lifecycle" className="text-text-primary">{[lifecycle.state, typeof lifecycle.daysSinceEol === "number" && lifecycle.daysSinceEol ? `${lifecycle.daysSinceEol}d past EOL` : null, lifecycle.eolDate].filter(Boolean).join(" · ")}</span>]);
  }
  if (selected?.vulnerability?.kevDueDate) detectionItems.push(["KEV due", <span key="kev" className="text-danger">{new Date(selected.vulnerability.kevDueDate).toLocaleDateString()}</span>]);
  const scanner = typeof evidence?.scanner === "string" ? evidence.scanner : null;
  const scanMethod = typeof evidence?.method === "string" ? evidence.method : null;
  if (scanner || scanMethod) detectionItems.push(["Scanner", <span key="scanner" className="text-text-secondary">{[scanner, scanMethod].filter(Boolean).join(" · ")}</span>]);

  return (
    <Drawer.Backdrop isOpen={!!selected} onOpenChange={(open) => { if (!open) { actions.setSelected(null); actions.setDescExpanded(false); } }}>
      <Drawer.Content placement="right">
        <Drawer.Dialog aria-label="Finding details" className="sm:max-w-md">
          <Drawer.CloseTrigger />
          <Drawer.Header>
            <div className="flex items-center gap-2 flex-wrap">
              <Drawer.Heading className="mono">{selected?.vulnerability?.cveId ?? "—"}</Drawer.Heading>
              {selected?.vulnerability?.kev && <Chip color="danger" variant="soft" size="sm">KEV</Chip>}
              {selected && isWeakMatch(selected) && renderWeakMatchChip()}
            </div>
            <div className="mono text-2xs text-text-muted mt-1">Finding {selected?.id}</div>
          </Drawer.Header>
          <Drawer.Body>
            <div className="space-y-3">
              {description.length <= 280 ? (
                <div className="text-xs text-text-secondary leading-relaxed">{description}</div>
              ) : (
                <div className="space-y-1">
                  <div className={`text-xs text-text-secondary leading-relaxed transition-all duration-200 ${actions.descExpanded ? "" : "line-clamp-3 overflow-hidden"}`}>{description}</div>
                  <Button variant="ghost" size="sm" onPress={() => actions.setDescExpanded(!actions.descExpanded)} className="text-accent hover:text-accent/80 font-medium text-xs px-0 py-0.5">
                    {actions.descExpanded ? "Show Less" : "Read More"}
                  </Button>
                </div>
              )}
              <div className="grid grid-cols-2 gap-2 mono text-xs">
                <div className="border border-border-default rounded p-2"><div className="text-2xs text-text-muted uppercase">CVSS</div><div className="text-text-primary font-semibold">{selected?.vulnerability?.cvss ?? "—"}</div></div>
                <div className="border border-border-default rounded p-2"><div className="text-2xs text-text-muted uppercase">Risk</div><div className={`font-bold ${riskColor}`}>{selected?.riskScore ?? "—"}</div></div>
              </div>
              <div className="mono text-xs">
                <span className="text-text-muted">{kevOverdue ? "KEV due: " : "SLA due: "}</span>
                {shownDue ? (
                  <span className={`px-1.5 py-0.5 rounded border ${overdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-border-default"}`}>{shownDue.toLocaleDateString()} {kevOverdue ? "KEV OVERDUE" : overdue ? "OVERDUE" : ""}</span>
                ) : <span className="text-text-muted">—</span>}
                {kevOverdue && slaDue && <span className="text-text-muted"> · SLA {slaDue.toLocaleDateString()}</span>}
              </div>
              <div>{selected && <Chip color={findingChipColor(selected.status)} variant="soft" size="sm">{humanStatus(selected.status)}</Chip>}</div>
              <div className="mono text-xs"><span className="text-text-muted">Device: </span><span className="text-text-primary">{hostname}</span>{" "}{selected && <Link href={`/devices/${selected.deviceId}`} className="text-accent hover:underline">Open device</Link>}</div>
              <div className="mono text-xs flex items-center gap-2 flex-wrap">
                <span className="text-text-muted">Assignee: </span>
                {canTriage ? (
                  <select aria-label="Assignee" value={selected?.assigneeId ?? ""} onChange={(event) => actions.assignTo(selected, event.target.value)} className="rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1 text-xs text-text-primary">
                    <option value="">Unassigned</option>
                    {assigneeMissing && <option value={selected?.assigneeId} disabled>{assignee}</option>}
                    {actions.assignees.map((user: any) => <option key={user.id} value={user.id}>{user.email}</option>)}
                  </select>
                ) : <span className="text-text-primary">{assignee}</span>}
                {actions.assignMsg && <span className="text-2xs text-text-muted">{actions.assignMsg}</span>}
              </div>
              {selected?.status === "mitigated" && (
                <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">Compensating control</div>
                  <div><span className="text-text-muted">type: </span><span className="text-text-primary">{String(selected?.mitigation?.controlType || "—").replace(/_/g, " ")}</span></div>
                  <div><span className="text-text-muted">reference: </span><span className="text-text-primary">{selected?.mitigation?.reference || "—"}</span></div>
                  {selected?.mitigation?.notes && <div><span className="text-text-muted">notes: </span><span className="text-text-primary">{selected.mitigation.notes}</span></div>}
                  <div><span className="text-text-muted">review by: </span>{selected?.mitigationExpiresAt ? <span className={new Date(selected.mitigationExpiresAt).getTime() < Date.now() ? "text-vermilion" : "text-text-primary"}>{new Date(selected.mitigationExpiresAt).toLocaleDateString()}</span> : <span className="text-text-secondary">no review date</span>}</div>
                </div>
              )}
              {os ? (
                <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">OS evidence</div>
                  <div><span className="text-text-muted">os: </span><span className="text-text-primary">{os.product === "windows-server" ? `Windows Server ${os.release || ""}` : os.release === "7" || os.release === "8" || os.release === "8.1" ? `Windows ${os.release}` : os.release && /^\d{4}/.test(String(os.release)) ? `Windows 10 ${os.release}` : "Windows"}</span></div>
                  <div><span className="text-text-muted">installed build: </span><span className="text-text-primary">{os.fullBuild || "—"}</span></div>
                  <div><span className="text-text-muted">fixed in build: </span><span className={os.fixedBuild === "*" ? "text-vermilion" : "text-text-primary"}>{os.fixedBuild === "*" ? "none (OS end of life — no patch exists)" : os.fixedBuild || "—"}</span></div>
                  <div><span className="text-text-muted">lifecycle: </span><span className="text-text-primary">{lifecycleText}</span></div>
                  <div><span className="text-text-muted">source: </span><span className="text-text-secondary">{os.source || "nvd"}</span></div>
                </div>
              ) : softwareEvidence()}
              {os && software && softwareEvidence()}
              {detectionItems.length > 0 && (
                <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">Detection</div>
                  {detectionItems.map(([key, value]) => <div key={key}><span className="text-text-muted">{key}: </span>{value}</div>)}
                </div>
              )}
              <div className="mono text-xs text-text-muted space-y-1">
                <div>firstSeen: {selected?.firstSeen ? new Date(selected.firstSeen).toLocaleString() : "—"}</div>
                <div>lastSeen: {selected?.lastSeen ? new Date(selected.lastSeen).toLocaleString() : "—"}</div>
              </div>
              {actions.linkedLoading ? (
                <div className="mono text-2xs text-text-muted">Loading linked tasks…</div>
              ) : actions.linkedTasks !== null ? (
                <div className="border border-border-default rounded p-2 space-y-1">
                  <div className="text-2xs text-text-muted uppercase mono">Linked tasks{actions.linkedTasks.length ? ` (${actions.linkedTasks.length})` : ""}</div>
                  {actions.linkedTasks.length === 0 ? <div className="mono text-2xs text-text-muted">No linked tasks yet.</div> : actions.linkedTasks.map((task: any) => (
                    <div key={String(task.id)} className="flex items-center gap-2 mono text-2xs flex-wrap">
                      <Link href="/remediations" className="text-accent hover:underline" title={String(task.id)}><span aria-hidden>task …{String(task.id).slice(-8)}</span><span className="sr-only">task {String(task.id)}</span></Link>
                      <Chip color={findingChipColor(task.status)} variant="soft" size="sm">{humanStatus(task.status)}</Chip>
                      <span className="text-text-secondary">{humanAction(task.action)}</span>
                      <span className="text-text-muted">{task.updatedAt ? new Date(task.updatedAt).toLocaleString() : ""}</span>
                      {task.diagnosis && <span className="basis-full text-text-secondary"><span className="text-vermilion font-medium">Why: </span>{String(task.diagnosis.cause)}<span className="block mt-0.5"><span className="font-medium">Do: </span>{String(task.diagnosis.action)}</span></span>}
                    </div>
                  ))}
                  {shouldShowVerifiedOpenNote(selected?.status, actions.linkedTasks) && <div className="mono text-2xs text-text-secondary border border-border-default rounded px-2 py-1.5 bg-[var(--bg-code)]">task verified — requested version confirmed; finding stays open because the installed version is still affected</div>}
                </div>
              ) : null}
              <div className="flex gap-2 pt-1 flex-wrap">
                {selected && actions.canUseAi && actions.assistantAvailable ? (
                  <Button variant="secondary" size="sm" onPress={actions.askAiAboutSelected}>
                    <Sparkles size={14} className="shrink-0" aria-hidden="true" />Ask AI
                  </Button>
                ) : null}
                {registeredAiActions.length > 0 && onRunAiAction ? (
                  <div className="mb-1 basis-full rounded-lg border border-accent/40 bg-accent-soft/20 p-2">
                    <div className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-text-muted">Ask AI actions</div>
                    <div role="group" aria-label="Ask AI actions" className="flex flex-wrap gap-2">
                      {registeredAiActions.map((action) => (
                        <Button key={action.id} variant="secondary" size="sm" data-ai-action-id={action.id} onPress={() => onRunAiAction(action.id)}>
                          {action.label}
                        </Button>
                      ))}
                    </div>
                  </div>
                ) : null}
                {canTriage ? (
                  <Button variant="primary" size="sm" onPress={() => selected && actions.openTriageFor(selected)}><Tag size={14} className="shrink-0" />Triage</Button>
                ) : unavailableAction({ label: "Triage", reason: triageRefusal(selected ? findingActionSubject(selected, query.deviceNameById) : "the selected finding"), variant: "primary", icon: <Tag size={14} className="shrink-0" /> })}
                {renderFindingRemediationAction(selected, { actions, role, deviceNameById: query.deviceNameById, drawer: true })}
                {selected && <Link href={`/devices/${selected.deviceId}`} className="text-xs text-accent hover:underline px-2 py-1.5">Open device</Link>}
                {selected && String(selected?.vulnerability?.cveId || "").startsWith("EOL-") && <Link href="/eol" className="text-xs text-accent hover:underline px-2 py-1.5">Manage exception →</Link>}
              </div>
            </div>
          </Drawer.Body>
        </Drawer.Dialog>
      </Drawer.Content>
    </Drawer.Backdrop>
  );
}
