import type { ReactNode } from "react";
import {
  Button,
  Card,
  Checkbox,
  Chip,
  ScrollShadow,
  Skeleton,
  Table,
  Tabs,
  Tooltip,
} from "@heroui/react";
import { ChevronRight, FileText, Tag } from "lucide-react";
import { EmptyState, ErrorState } from "../ui";
import { Pager } from "../pager";
import { findingChipColor, humanStatus, isKbQuery, kbHintMessage } from "../format";
import { capabilityFor } from "../rbac";
import { unavailableAction } from "../../lib/unavailable-action";
import { FINDINGS_ACCUM_CAP, pkgOf, type FindingsTableModel } from "../../lib/findings-table";
import type { FindingsActionsModel } from "../../lib/findings-actions";
import type { FindingsQueryModel } from "../../lib/findings-query";
import { renderFindingsBulkActions } from "./bulk-actions";
import { findingActionSubject, findingHost, isWeakMatch, renderFindingRemediationAction, renderWeakMatchChip } from "./finding-actions";

type FindingsTableOptions = {
  query: FindingsQueryModel;
  actions: FindingsActionsModel;
  table: FindingsTableModel;
  role: string | null | undefined;
  canTriage: boolean;
  canApprove: boolean;
};

export function renderFindingsTable(options: FindingsTableOptions): ReactNode {
  const { query, actions, table, role, canTriage, canApprove } = options;
  const triageRefusal = (subject: string) => capabilityFor(role, "triage", `records your triage decision on ${subject}, which is what starts its remediation clock and its SLA`);

  const onSelectionChange = (keys: any) => {
    actions.setChecked((prev) => {
      const next = new Set(prev);
      table.displayedFindings.forEach((finding: any) => next.delete(finding.id));
      if (keys === "all") table.displayedFindings.forEach((finding: any) => next.add(finding.id));
      else keys.forEach((key: any) => {
        const id = String(key);
        if (table.groupMembers.has(id)) table.groupMembers.get(id)!.forEach((member) => next.add(member));
        else next.add(id);
      });
      return next;
    });
  };

  return (
    <>
      <Card>
        {!query.loading && query.fetchError && query.findings.length > 0 && (
          <div className="px-3 py-2 border-b border-[var(--border-default)] bg-warning/10 mono text-2xs text-text-secondary" role="status">
            Refresh failed — showing cached rows: {query.fetchError}
          </div>
        )}
        <Card.Content className="p-0">
          {query.loading ? (
            <div className="p-4 space-y-2">{[...Array(5)].map((_, index) => <Skeleton key={index} className="h-4 w-full" />)}</div>
          ) : query.fetchError && query.findings.length === 0 ? (
            <div className="p-4"><ErrorState message={query.fetchError} onRetry={() => { void query.ensurePage(query.page, true); query.reloadDevices(); }} /></div>
          ) : query.findings.length === 0 ? (
            <>
              {query.kbHint && isKbQuery(query.search.submitted) && (
                <div className="mb-3 border border-border-default rounded p-2.5 bg-[var(--bg-code)]">
                  <div className="mono text-xs text-text-secondary">{kbHintMessage(query.kbHint.kb, query.kbHint.cves)}</div>
                  {query.kbHint.cves.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-2">
                      {query.kbHint.cves.slice(0, 12).map((cve) => <Button key={cve} variant="ghost" size="sm" className="mono text-2xs" onPress={() => query.search.reset(cve)}>{cve}</Button>)}
                    </div>
                  )}
                </div>
              )}
              <EmptyState
                icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                title="No findings"
                description={query.kbHint && isKbQuery(query.search.submitted) ? "No findings match the current filters - see the KB hint above." : "No findings match current filters. Try adjusting KEV, risk, group, or search."}
              />
            </>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2 px-0 py-2">
                {renderFindingsBulkActions({ actions, role, canTriage, canApprove })}
                <div className="ml-auto flex items-center gap-2">
                  <span className="mono text-2xs uppercase tracking-wide text-text-muted">View</span>
                  <Tabs selectedKey={query.view} onSelectionChange={(key) => query.setViewPersisted(String(key) === "flat" ? "flat" : "grouped")}>
                    <Tabs.ListContainer><Tabs.List aria-label="Table view">
                      <Tabs.Tab id="grouped" className="mono text-xs whitespace-nowrap">Grouped<Tabs.Indicator /></Tabs.Tab>
                      <Tabs.Tab id="flat" className="mono text-xs whitespace-nowrap">All<Tabs.Indicator /></Tabs.Tab>
                    </Tabs.List></Tabs.ListContainer>
                    <Tabs.Panel id="grouped">{null}</Tabs.Panel>
                    <Tabs.Panel id="flat">{null}</Tabs.Panel>
                  </Tabs>
                </div>
              </div>
              <ScrollShadow className="max-h-[600px] min-h-[600px]">
                <div className="w-full overflow-x-auto">
                  <Table>
                    <Table.ResizableContainer onResizeEnd={table.handleResizeEnd}>
                      <Table.Content
                        aria-label="Findings"
                        className="min-w-[1100px]"
                        selectionMode="multiple"
                        selectedKeys={actions.checked}
                        onSelectionChange={onSelectionChange}
                        sortDescriptor={query.sortDescriptor}
                        onSortChange={query.handleSortChange}
                      >
                        <Table.Header className="sticky top-0 z-10">
                          <Table.Column className="pe-0" defaultWidth={36} minWidth={36}>
                            <Checkbox aria-label="Select all on page" slot="selection" className="shrink-0">
                              <Checkbox.Content><Checkbox.Control><Checkbox.Indicator /></Checkbox.Control></Checkbox.Content>
                            </Checkbox>
                          </Table.Column>
                          <Table.Column id="package" defaultWidth={table.colWidths.package ?? "2fr"} minWidth={108}>Package<Table.ColumnResizer /></Table.Column>
                          <Table.Column allowsSorting id="cve" isRowHeader defaultWidth={table.colWidths.cve ?? "1fr"} minWidth={164}>
                            {({ sortDirection }: any) => <><Table.SortableColumnHeader sortDirection={sortDirection}>CVE</Table.SortableColumnHeader><Table.ColumnResizer /></>}
                          </Table.Column>
                          <Table.Column allowsSorting id="status" defaultWidth={table.colWidths.status ?? "1fr"} minWidth={112}>
                            {({ sortDirection }: any) => <><Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader><Table.ColumnResizer /></>}
                          </Table.Column>
                          <Table.Column allowsSorting id="risk" defaultWidth={table.colWidths.risk ?? "1fr"} minWidth={64}>
                            {({ sortDirection }: any) => <><Table.SortableColumnHeader sortDirection={sortDirection}>Risk</Table.SortableColumnHeader><Table.ColumnResizer /></>}
                          </Table.Column>
                          <Table.Column id="kev" defaultWidth={table.colWidths.kev ?? "1fr"} minWidth={60}>KEV<Table.ColumnResizer /></Table.Column>
                          <Table.Column id="device" defaultWidth={table.colWidths.device ?? "1fr"} minWidth={110}>Device<Table.ColumnResizer /></Table.Column>
                          <Table.Column allowsSorting id="sla" defaultWidth={table.colWidths.sla ?? "1fr"} minWidth={104}>
                            {({ sortDirection }: any) => <><Table.SortableColumnHeader sortDirection={sortDirection}>SLA due</Table.SortableColumnHeader><Table.ColumnResizer /></>}
                          </Table.Column>
                          <Table.Column id="description" defaultWidth={table.colWidths.description ?? "2fr"} minWidth={150}>Description<Table.ColumnResizer /></Table.Column>
                          <Table.Column id="group" defaultWidth={table.colWidths.group ?? "1fr"} minWidth={88}>Group<Table.ColumnResizer /></Table.Column>
                          <Table.Column id="cvss" defaultWidth={table.colWidths.cvss ?? "1fr"} minWidth={60}>CVSS<Table.ColumnResizer /></Table.Column>
                          <Table.Column className="sticky right-0 z-20 bg-surface-secondary flex-shrink-0 border-l border-[var(--border-default)]" defaultWidth={140} minWidth={140}>Actions</Table.Column>
                        </Table.Header>
                        <Table.Body>
                          {table.flatRows.map((item: any) => {
                            if (item.kind === "group") {
                              const group = item.node.group;
                              const members = item.node.children.map((child: any) => child.finding);
                              const maxRisk = Math.max(...members.map((member: any) => typeof member.riskScore === "number" ? member.riskScore : 0));
                              const riskColor = maxRisk >= 90 ? "text-vermilion" : maxRisk >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400";
                              const isOpen = table.expandedGroups.has(item.node.id);
                              const host = members[0]?.device?.hostname || query.deviceNameById[String(members[0]?.deviceId)] || "";
                              const deviceGroup = members[0]?.device?.group;
                              return (
                                <Table.Row key={item.node.id} id={item.node.id} textValue={`${group.pkg} (${group.count} findings)`}>
                                  <Table.Cell />
                                  <Table.Cell textValue={group.pkg}>
                                    <span className="flex items-center gap-1.5">
                                      <Button isIconOnly variant="ghost" size="sm" aria-label={isOpen ? `Collapse ${group.pkg}` : `Expand ${group.pkg}`} onPress={() => table.toggleGroup(item.node.id)}>
                                        <ChevronRight size={14} className={isOpen ? "rotate-90 transition-transform" : "transition-transform"} />
                                      </Button>
                                      <span className="block truncate mono text-xs font-semibold text-text-primary max-w-[160px] flex-1 min-w-0">{group.pkg}</span>
                                      <Chip color="default" variant="soft" size="sm" className="shrink-0 min-w-12 justify-center tabular-nums">{group.count}</Chip>
                                    </span>
                                  </Table.Cell>
                                  <Table.Cell><span className="mono text-2xs text-text-muted block truncate">{group.count} findings</span></Table.Cell>
                                  <Table.Cell>{group.openCount > 0 ? <span className="mono text-2xs text-text-muted whitespace-nowrap">{group.openCount} open</span> : <Chip color="success" variant="soft" size="sm">Closed</Chip>}</Table.Cell>
                                  <Table.Cell><span className={`mono font-bold ${riskColor}`}>{maxRisk}</span></Table.Cell>
                                  <Table.Cell>{group.kev ? <Chip color="danger" variant="soft" size="sm">KEV</Chip> : <span className="mono text-2xs text-text-muted">—</span>}</Table.Cell>
                                  <Table.Cell><span className="mono text-text-secondary text-2xs whitespace-nowrap">{host || "—"}</span></Table.Cell>
                                  <Table.Cell><span className="mono text-2xs text-text-muted">—</span></Table.Cell>
                                  <Table.Cell><span className="block truncate text-xs text-text-muted max-w-[260px]">{group.openCount} open on {host || "host"}</span></Table.Cell>
                                  <Table.Cell>{deviceGroup && deviceGroup !== "default" ? <Chip color="default" variant="soft" size="sm">{deviceGroup}</Chip> : <span className="mono text-2xs text-text-muted">{deviceGroup || "—"}</span>}</Table.Cell>
                                  <Table.Cell><span className="mono text-text-muted">—</span></Table.Cell>
                                  <Table.Cell className="sticky right-0 bg-surface border-l border-[var(--border-default)]" />
                                </Table.Row>
                              );
                            }

                            const finding = item.f;
                            const slaDue = finding.slaDue ? new Date(finding.slaDue) : null;
                            const overdue = typeof finding.overdue === "boolean" ? finding.overdue : slaDue ? slaDue.getTime() < Date.now() : false;
                            const kevDue = finding.vulnerability?.kev && finding.vulnerability?.kevDueDate ? new Date(finding.vulnerability.kevDueDate) : null;
                            const kevOverdue = finding.overdue === true && (finding.overdueSource === "kev" || finding.overdueSource === "both");
                            const shownDue = kevOverdue ? kevDue : slaDue;
                            const dueTitle = kevOverdue
                              ? `CISA KEV deadline ${kevDue!.toISOString().slice(0, 10)} has passed${slaDue ? ` (SLA ${slaDue.toISOString().slice(0, 10)})` : ""}`
                              : slaDue ? `SLA due ${slaDue.toISOString().slice(0, 10)}${finding.overdueSource === "both" ? " - CISA KEV deadline also passed" : ""}` : undefined;
                            const riskColor = finding.riskScore >= 90 ? "text-vermilion" : finding.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400";
                            const description = finding.description || finding.vulnerability?.description || "—";
                            const subject = findingActionSubject(finding, query.deviceNameById);
                            return (
                              <Table.Row key={finding.id} id={finding.id} className="cursor-pointer" onAction={() => { actions.setPinnedFinding(null); actions.setSelected(finding); actions.setDescExpanded(false); }}>
                                <Table.Cell className="pe-0">
                                  <Checkbox aria-label={`Select finding ${finding.id}`} slot="selection" className="shrink-0">
                                    <Checkbox.Content><Checkbox.Control><Checkbox.Indicator /></Checkbox.Control></Checkbox.Content>
                                  </Checkbox>
                                </Table.Cell>
                                <Table.Cell><span className="block truncate mono text-2xs text-text-secondary max-w-[160px]">{pkgOf(finding)}</span></Table.Cell>
                                <Table.Cell><span className="mono font-medium text-text-primary block truncate" title={finding.vulnerability?.cveId ?? undefined}>{item.indented && <span className="inline-block w-5" aria-hidden />}{finding.vulnerability?.cveId ?? "—"}</span></Table.Cell>
                                <Table.Cell><Chip color={findingChipColor(finding.status)} variant="soft" size="sm">{humanStatus(finding.status)}</Chip></Table.Cell>
                                <Table.Cell><span className={`mono font-bold ${riskColor}`}>{finding.riskScore}</span></Table.Cell>
                                <Table.Cell>
                                  <span className="flex items-center gap-1 flex-wrap">
                                    {finding.vulnerability?.kev ? <Chip color="danger" variant="soft" size="sm">KEV</Chip> : null}
                                    {isWeakMatch(finding) ? renderWeakMatchChip() : null}
                                    {!finding.vulnerability?.kev && !isWeakMatch(finding) ? <span className="mono text-2xs text-text-muted">—</span> : null}
                                  </span>
                                </Table.Cell>
                                <Table.Cell><span className="mono text-text-secondary text-2xs block truncate">{findingHost(finding, query.deviceNameById)}</span></Table.Cell>
                                <Table.Cell>
                                  {shownDue ? (
                                    <span title={dueTitle} className={`mono text-2xs px-1.5 py-0.5 rounded border whitespace-nowrap ${overdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-border-default"}`}>
                                      {shownDue.toLocaleDateString()} {kevOverdue ? "KEV OVERDUE" : overdue ? "OVERDUE" : ""}
                                    </span>
                                  ) : <span className="mono text-2xs text-text-muted">—</span>}
                                </Table.Cell>
                                <Table.Cell><span className="block truncate text-xs text-text-secondary max-w-[260px]" title={description !== "—" ? description : undefined}>{description}</span></Table.Cell>
                                <Table.Cell>{finding.device?.group && finding.device.group !== "default" ? <Chip color="default" variant="soft" size="sm">{finding.device.group}</Chip> : <span className="mono text-2xs text-text-muted">{finding.device?.group || "—"}</span>}</Table.Cell>
                                <Table.Cell><span className="mono">{finding.vulnerability?.cvss ?? "—"}</span></Table.Cell>
                                <Table.Cell className="sticky right-0 bg-surface border-l border-[var(--border-default)]">
                                  <div className="flex items-center gap-1">
                                    {canTriage ? (
                                      <Tooltip>
                                        <Button isIconOnly variant="ghost" size="sm" aria-label={`Triage ${subject}`} onPress={() => actions.openTriageFor(finding)}><Tag size={14} /></Button>
                                        <Tooltip.Content>Triage</Tooltip.Content>
                                      </Tooltip>
                                    ) : unavailableAction({ label: "Triage", subject, reason: triageRefusal(subject), variant: "ghost", iconOnly: true, icon: <Tag size={14} /> })}
                                    {renderFindingRemediationAction(finding, { actions, role, deviceNameById: query.deviceNameById })}
                                    <Tooltip>
                                      <Button isIconOnly variant="ghost" size="sm" aria-label={`Evidence for ${subject}`} onPress={() => actions.openEvidence(finding)} className="text-accent"><FileText size={14} /></Button>
                                      <Tooltip.Content>Evidence</Tooltip.Content>
                                    </Tooltip>
                                  </div>
                                </Table.Cell>
                              </Table.Row>
                            );
                          })}
                        </Table.Body>
                      </Table.Content>
                    </Table.ResizableContainer>
                  </Table>
                </div>
              </ScrollShadow>
            </>
          )}
        </Card.Content>
      </Card>
      {!query.loading && !(query.fetchError && query.findings.length === 0) && query.findings.length > 0 && (
        <Pager
          page={table.safePage}
          totalPages={table.totalPages}
          pageSize={query.pageSize}
          total={table.pagerTotal}
          onPage={(next) => query.setPage(next)}
          onPageSize={(size) => { query.setPageSize(size); query.setPage(1); }}
        />
      )}
      <div className="text-2xs text-text-muted mono">Sorted {query.sortDescriptor ? `${query.sortDescriptor.column} ${query.sortDescriptor.direction === "descending" ? "desc" : "asc"}` : "KEV-first, then highest risk, then nearest SLA due"}</div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-2xs text-text-muted mono">
        <span>
          {query.view === "grouped" && query.findings.length > 0 ? `Rows ${table.rowStart}–${table.rowEnd} · ` : ""}
          {query.serverTotal === null ? "count unavailable — the last read did not report one" : `${query.serverTotal.toLocaleString()} findings`}
          {` (page ${table.safePage}/${table.totalPages})`}
          {query.exhausted || query.fetchError || query.serverTotal === null ? "" : " · more load as you page"}
          {query.truncated ? ` · showing first ${FINDINGS_ACCUM_CAP.toLocaleString()} — refine filters to see the rest` : ""}
        </span>
      </div>
    </>
  );
}
