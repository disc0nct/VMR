import type { ReactNode } from "react";
import { Alert, Chip, CloseButton, Switch, Tabs } from "@heroui/react";
import { LayoutGrid } from "lucide-react";
import { FaBan, FaCalendarAlt, FaCheck, FaCheckCircle, FaExclamationTriangle, FaHourglassHalf, FaSpinner, FaTimes, FaTimesCircle, FaUndo } from "react-icons/fa";
import type { LucideIcon } from "lucide-react";
import type { IconType } from "react-icons";
import { Card, RefreshButton } from "../ui";
import { humanStatus } from "../format";
import { REMEDIATION_STATUSES, type RemediationsQueryModel } from "../../lib/remediations-query";
import type { useAutoRemediationSetting } from "../../lib/remediation-auto-setting";
import type { useRemediationDigest } from "../../lib/remediation-digest";

const STATUS_ICONS: Record<string, LucideIcon | IconType> = {
  All: LayoutGrid,
  pending_approval: FaHourglassHalf,
  scheduled: FaCalendarAlt,
  in_progress: FaSpinner,
  success: FaCheck,
  verified: FaCheckCircle,
  failed: FaTimesCircle,
  verify_failed: FaExclamationTriangle,
  rolled_back: FaUndo,
  rejected: FaTimes,
  cancelled: FaBan,
};

export function renderRemediationDigest(digestState: ReturnType<typeof useRemediationDigest>): ReactNode {
  const { digest, digestHidden, ackDigest } = digestState;
  if (!digest || digestHidden) return null;
  return (
    <div className="mx-4 lg:mx-6 mt-3">
      <Alert status={digest.breaker?.tripped || digest.needsAttention?.length > 0 ? "warning" : "success"}>
        <Alert.Indicator /><Alert.Content>
          <Alert.Title className="text-xs font-semibold">Auto-remediation — last 24h</Alert.Title>
          <Alert.Description className="text-xs">
            {digest.autoCreated} created · {digest.retried} retried · {digest.timedOut} timed out · {digest.suppressed} skipped (already handled) · {digest.ringWaiting} waiting on canary{digest.errors ? ` · ${digest.errors} errors` : ""}
            {digest.breaker?.tripped && <span className="block mt-0.5 text-danger font-medium">Circuit breaker OPEN: {digest.breaker.detail}</span>}
            {digest.needsAttention?.length > 0 && <span className="block mt-0.5">Needs review: {digest.needsAttention.slice(0, 3).map((entry: any) => entry.cve ? `${entry.cve} (${entry.reason})` : `task …${String(entry.taskId || "").slice(-6)}`).join(", ")}{digest.needsAttention.length > 3 ? ` +${digest.needsAttention.length - 3} more` : ""}</span>}
          </Alert.Description>
        </Alert.Content>
        <CloseButton aria-label="Acknowledge digest" onPress={ackDigest} />
      </Alert>
    </div>
  );
}

export function renderRemediationQueueHeader(options: {
  query: RemediationsQueryModel;
  autoRem: ReturnType<typeof useAutoRemediationSetting>;
  role: string | null | undefined;
}): ReactNode {
  const { query, autoRem, role } = options;
  const canAutoRem = role === "SuperAdmin";
  return (
    <Card
      padding="p-3"
      title="Queue"
      actions={<div className="flex items-center gap-3 flex-wrap">
        {/* The switch must be its own focus stop: a Tooltip.Trigger around a
            real control is two tab stops for one action and fails axe's
            nested-interactive rule. The reason is printed beside it. */}
        <span className="flex items-center gap-2">
          <span className="mono text-2xs uppercase tracking-wide text-text-muted">auto-remediation</span>
          <Chip color={autoRem.autoRem ? "success" : "default"} variant="soft" size="sm" className="font-mono text-2xs">{autoRem.autoRemLoading ? "…" : autoRem.autoRem ? "ON" : "OFF"}</Chip>
          <Switch isSelected={autoRem.autoRem} onChange={autoRem.toggleAutoRem} isDisabled={autoRem.autoRemLoading || !canAutoRem} aria-label="Toggle auto-remediation" size="sm"><Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content></Switch>
          {!canAutoRem && <span className="mono text-2xs text-text-muted">Requires SuperAdmin — you are {role || "not signed in"}</span>}
        </span>
        <RefreshButton loading={query.refreshing} onClick={() => query.load(true)} />
      </div>}
    >
      <div className="min-w-0 max-w-full overflow-x-auto overscroll-x-contain" role="group" aria-label="Status filter" tabIndex={0}>
        <Tabs selectedKey={query.statusFilter} onSelectionChange={(key) => query.setStatusFilter(String(key))}>
          <Tabs.ListContainer><Tabs.List aria-label="Status filter">
            {REMEDIATION_STATUSES.map((status) => {
              const count = status === "All" ? query.allCount : query.counts[status] || 0;
              const Icon = STATUS_ICONS[status];
              return (
                <Tabs.Tab key={status} id={status} className="mono text-2xs whitespace-nowrap" style={{ paddingInline: 10 }}>
                  <span className="flex items-center gap-1">{Icon ? <Icon size={12} className="shrink-0" aria-hidden="true" /> : null}<span>{humanStatus(status)} {count > 0 && `(${count})`}</span></span><Tabs.Indicator />
                </Tabs.Tab>
              );
            })}
          </Tabs.List></Tabs.ListContainer>
          {REMEDIATION_STATUSES.map((status) => <Tabs.Panel key={status} id={status}>{null}</Tabs.Panel>)}
        </Tabs>
      </div>
    </Card>
  );
}
