import type { ReactNode } from "react";
import Link from "next/link";
import { Button as HeroButton, Checkbox, Chip, ScrollShadow, Skeleton, Spinner, Table, Tooltip } from "@heroui/react";
import { Card, EmptyState, ErrorState } from "../ui";
import { Pager } from "../pager";
import { humanStatus } from "../format";
import { ResultAttestationChip } from "../remediation-proof";
import { canVerifyTask } from "../../lib/remediation-verify";
import { remediationStatusChip } from "../../lib/remediation-contract";
import { paramsOf, taskAttentionReason } from "../../lib/remediation-presentation";
import type { RemediationsQueryModel } from "../../lib/remediations-query";
import type { RemediationsActionsModel } from "../../lib/remediations-actions";
import type { RemediationSelection } from "../../lib/remediation-selection";
import { renderRemediationBulkBar } from "./bulk-bar";
import { renderRemediationTaskActions, type RemediationCapabilities } from "./task-actions";
import { renderFallbackBundleRow, renderTaskResultRow } from "./task-detail";

export function renderRemediationTaskTable(options: {
  query: RemediationsQueryModel;
  actions: RemediationsActionsModel;
  selection: RemediationSelection;
  digest: any;
  caps: RemediationCapabilities;
}): ReactNode {
  const { query, actions, selection, digest, caps } = options;
  return (
    <>
      <Card padding="p-0">
        {!query.loading && query.loadError && query.tasks.length > 0 && <div className="px-3 py-2 border-b border-[var(--border-default)] bg-warning/10 mono text-2xs text-text-secondary" role="status">Refresh failed — showing cached rows: {query.loadError}</div>}
        {query.loading ? (
          <div className="p-4 space-y-2">{[...Array(4)].map((_, index) => <Skeleton key={index} className="h-4 w-full" />)}</div>
        ) : query.loadError && query.tasks.length === 0 ? (
          <div className="p-4"><ErrorState message={query.loadError} onRetry={query.load} /></div>
        ) : query.filtered.length === 0 ? (
          <EmptyState
            icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 18 18 0 0118 0z"
            title={query.tasks.length ? "No tasks in this status" : "No remediation tasks yet"}
            description={query.tasks.length ? "Pick another status tab above." : "Create one from the Findings queue or the dashboard Remediate button. New tasks land here as PENDING APPROVAL."}
          />
        ) : (
          <>
            {renderRemediationBulkBar({ actions, selection, statusFilter: query.statusFilter, capBulk: caps.bulk })}
            <ScrollShadow className="max-h-[600px]">
              <div className="w-full overflow-x-auto">
                <Table>
                  <Table.ResizableContainer onResizeEnd={query.handleResizeEnd}>
                    <Table.Content
                      aria-label="Remediation tasks"
                      className="min-w-[1100px]"
                      selectionMode="multiple"
                      selectedKeys={selection.selected}
                      sortDescriptor={query.sortDescriptor}
                      onSortChange={query.handleSortChange}
                      onSelectionChange={(keys) => selection.onSelectionChange(keys, query.paged)}
                    >
                      <Table.Header className="sticky top-0 z-10">
                        <Table.Column className="pe-0" defaultWidth={36} minWidth={36}><Checkbox slot="selection" aria-label="Select all on page"><Checkbox.Content><Checkbox.Control><Checkbox.Indicator /></Checkbox.Control></Checkbox.Content></Checkbox></Table.Column>
                        <Table.Column id="status" allowsSorting isRowHeader minWidth={110} defaultWidth={query.colWidths.status ?? "1fr"}>{({ sortDirection }) => <><Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader><Table.ColumnResizer /></>}</Table.Column>
                        <Table.Column id="action" allowsSorting minWidth={120} defaultWidth={query.colWidths.action ?? "1fr"}>{({ sortDirection }) => <><Table.SortableColumnHeader sortDirection={sortDirection}>Action</Table.SortableColumnHeader><Table.ColumnResizer /></>}</Table.Column>
                        <Table.Column id="target" minWidth={100} defaultWidth={query.colWidths.target ?? "1fr"}>Target<Table.ColumnResizer /></Table.Column>
                        <Table.Column id="cve" minWidth={100} defaultWidth={query.colWidths.cve ?? "1fr"}>CVE<Table.ColumnResizer /></Table.Column>
                        <Table.Column id="device" minWidth={100} defaultWidth={query.colWidths.device ?? "1fr"}>Device<Table.ColumnResizer /></Table.Column>
                        <Table.Column id="created" allowsSorting minWidth={100} defaultWidth={query.colWidths.created ?? "1fr"}>{({ sortDirection }) => <><Table.SortableColumnHeader sortDirection={sortDirection}>Created</Table.SortableColumnHeader><Table.ColumnResizer /></>}</Table.Column>
                        <Table.Column id="actions" minWidth={150} defaultWidth={query.colWidths.actions ?? "1fr"} className="sticky right-0 z-20 bg-surface-secondary">Actions<Table.ColumnResizer /></Table.Column>
                      </Table.Header>
                      <Table.Body>
                        {query.paged.flatMap((task: any) => {
                          const params = paramsOf(task);
                          const result = typeof task.resultJson === "string" ? (() => { try { return JSON.parse(task.resultJson); } catch { return null; } })() : task.resultJson;
                          const hasResult = Boolean(result && (result.stdout || result.verification || result.exitCode !== undefined || result.preHash || result.postHash || result.receivedAt));
                          const target = params.pkg || params.kb || params.name || params.service || params.key || "—";
                          const noVerifyTarget = task.status === "success" && !canVerifyTask(task);
                          const cve = (task.findingId && query.findingCve[task.findingId]) || task.finding?.vulnerability?.cveId || task.finding?.cveId || task.finding?.cve || task.vulnerability?.cveId || params.cve || params.cveId || "";
                          const open = selection.expanded === task.id;
                          const statusLabel = task.status === "failed" && result && result.exitCode === 0 && result.verification ? "Not fixed" : humanStatus(task.status);
                          const timestamp = task.updatedAt || task.createdAt ? new Date(task.updatedAt || task.createdAt).getTime() : 0;
                          const silentSecs = selection.mounted && timestamp && !Number.isNaN(timestamp) ? Math.floor((Date.now() - timestamp) / 1000) : 0;
                          const silentOver60 = (task.status === "dispatched" || task.status === "executing") && silentSecs > 60;
                          const chip = remediationStatusChip({ status: task.status, statusLabel, resultJson: result, verifyTarget: canVerifyTask(task) });
                          const statusChip = <ResultAttestationChip chip={chip} />;
                          const attentionReason = taskAttentionReason(task, digest);
                          const attentionChip = attentionReason ? <Tooltip><Tooltip.Trigger><span className="inline-flex"><Chip color="warning" variant="soft" size="sm" className="font-mono text-2xs">Needs attention</Chip></span></Tooltip.Trigger><Tooltip.Content>{attentionReason}</Tooltip.Content></Tooltip> : null;
                          const rows: ReactNode[] = [
                            <Table.Row key={task.id} id={task.id} className={`hover:bg-surface-hover ${selection.selected.has(task.id) ? "bg-accent/5" : ""}`}>
                              <Table.Cell><Checkbox slot="selection" aria-label={`Select task ${task.id}`}><Checkbox.Content><Checkbox.Control><Checkbox.Indicator /></Checkbox.Control></Checkbox.Content></Checkbox></Table.Cell>
                              <Table.Cell>
                                {task.status === "dispatched" || task.status === "executing" ? (
                                  <span className="flex items-center gap-1.5 flex-wrap"><Spinner size="sm" color="current" /><span className="mono text-2xs text-text-secondary">{task.status === "dispatched" ? "Dispatched…" : "Executing…"}</span>{attentionChip}{hasResult && <HeroButton isIconOnly variant="ghost" size="sm" aria-label="Toggle details" onPress={() => selection.setExpanded(open ? null : task.id)}>{open ? "▾" : "▸"}</HeroButton>}</span>
                                ) : hasResult ? (
                                  <span className="flex items-center gap-1.5 flex-wrap">{statusChip}{attentionChip}<HeroButton isIconOnly variant="ghost" size="sm" aria-label="Toggle details" onPress={() => selection.setExpanded(open ? null : task.id)}>{open ? "▾" : "▸"}</HeroButton></span>
                                ) : <span className="flex items-center gap-1.5 flex-wrap">{statusChip}{attentionChip}</span>}
                              </Table.Cell>
                              <Table.Cell className="mono text-xs text-text-primary">{task.action.replace(/_/g, " ")}</Table.Cell>
                              <Table.Cell className="mono text-2xs text-text-secondary max-w-[180px] overflow-hidden"><Tooltip><Tooltip.Trigger><span className="block truncate max-w-full">{target}</span></Tooltip.Trigger><Tooltip.Content>{String(target)}</Tooltip.Content></Tooltip></Table.Cell>
                              <Table.Cell className="mono text-2xs whitespace-nowrap">{cve ? <Link href={`/findings?q=${cve}`} className="text-accent hover:underline">{cve}</Link> : noVerifyTarget ? <span className="text-text-muted block truncate" title="This task names no finding, so there is nothing to verify.">no finding linked</span> : <span className="text-text-muted">—</span>}</Table.Cell>
                              <Table.Cell className="mono text-2xs whitespace-nowrap">{task.deviceId ? <Link href={`/devices/${task.deviceId}`} className="text-accent hover:underline">{query.deviceName[task.deviceId] || String(task.deviceId).slice(-8)}</Link> : "—"}</Table.Cell>
                              <Table.Cell className="mono text-2xs text-text-muted whitespace-nowrap">{task.createdAt ? new Date(task.createdAt).toLocaleString() : "—"}</Table.Cell>
                              <Table.Cell className="sticky right-0 bg-surface">{renderRemediationTaskActions({ task, actions, caps, silentOver60 })}</Table.Cell>
                            </Table.Row>,
                          ];
                          const bundle = actions.fallbackBundles[task.id];
                          if (bundle) rows.push(renderFallbackBundleRow({ task, target, bundle, actions }));
                          if (open && hasResult && result) rows.push(renderTaskResultRow({ task, result }));
                          return rows;
                        })}
                      </Table.Body>
                    </Table.Content>
                  </Table.ResizableContainer>
                  <Table.Footer className="border-t border-[var(--border-default)] p-3 rounded-b-3xl">
                    <Pager
                      page={query.safePage}
                      totalPages={query.totalPages}
                      pageSize={query.pageSize}
                      pageSizes={[15, 25, 50, 100]}
                      total={query.serverTotal}
                      onPage={(next) => query.setPage(next)}
                      onPageSize={(size) => { query.setPageSize(size); query.setPage(1); }}
                    />
                  </Table.Footer>
                </Table>
              </div>
            </ScrollShadow>
          </>
        )}
      </Card>
      <div className="flex items-center justify-between text-2xs text-text-muted mono pt-1">
        <span>Flow: approve → dispatch → agent executes signed command → result → verify → (rollback if needed). Cancel stops queued work (running work finishes — no remote abort).</span>
        <span>{query.paged.length} of {query.filtered.length} shown (page {query.safePage}/{query.totalPages}) • auto-refresh 10s</span>
      </div>
    </>
  );
}
