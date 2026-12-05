"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { Activity } from "lucide-react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Badge, Button, Card, EmptyState, ErrorState, Skeleton } from "../../components/ui";
import { useRole } from "../../components/rbac";
import { fetchStatus, type OperationalStatus, type StatusWorker } from "../../lib/status-client";

function seconds(value: number | null): string {
  if (value === null) return "—";
  return `${Number(value.toFixed(2))} s`;
}

function milliseconds(value: number | null): string {
  if (value === null) return "—";
  return `${Number((value / 1000).toFixed(2))} s`;
}

function dateTime(value: string | null): string {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isFinite(parsed.getTime()) ? parsed.toLocaleString() : "Unknown";
}

function freshnessVariant(worker: StatusWorker): "success" | "warning" | "neutral" {
  return worker.freshness === "fresh" ? "success" : worker.freshness === "stale" ? "warning" : "neutral";
}

/** Called directly by the page so hook-host tests see the real row values. */
function renderWorkerRow(worker: StatusWorker) {
  return (
    <tr key={worker.name} className="border-t border-[var(--border-default)]">
      <th scope="row" className="px-3 py-2 text-left font-mono text-xs font-medium text-text-primary">{worker.name}</th>
      <td className="px-3 py-2"><Badge variant={freshnessVariant(worker)}>{worker.freshness}</Badge></td>
      <td className="px-3 py-2 text-right font-mono text-xs text-text-secondary">{worker.runs}</td>
      <td className="px-3 py-2 text-right font-mono text-xs text-text-secondary">{worker.failures}</td>
      <td className="px-3 py-2 text-xs text-text-secondary">{dateTime(worker.lastTickAt)}</td>
      <td className="px-3 py-2 text-right font-mono text-xs text-text-secondary">{seconds(worker.lagSeconds)}</td>
      <td className="px-3 py-2 text-right font-mono text-xs text-text-secondary">{seconds(worker.lastDurationSeconds)}</td>
    </tr>
  );
}

function metric(label: string, value: string | number, detail?: string) {
  return (
    <div key={label} className="rounded-lg border border-[var(--border-default)] bg-surface p-3">
      <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">{label}</div>
      <div className="mt-1 text-xl font-semibold tabular-nums text-text-primary">{value}</div>
      {detail && <div className="mt-0.5 text-2xs text-text-muted">{detail}</div>}
    </div>
  );
}

/** Plain render helper, not a child component boundary. */
function renderDetails(status: OperationalStatus) {
  const stale = status.workers.some((worker) => worker.freshness !== "fresh");
  return (
    <>
      {stale && (
        <div role="status" className="rounded-lg border border-warning/30 bg-warning/10 px-4 py-3 text-sm text-text-primary">
          <strong>Stale worker telemetry.</strong> One or more registered workers has not completed a tick within its expected cadence. Refresh to sample again.
        </div>
      )}
      {status.service.status === "degraded" && !stale && (
        <div role="status" className="rounded-lg border border-warning/30 bg-warning/10 px-4 py-3 text-sm text-text-primary">
          Service degraded: database or queue telemetry is unavailable.
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
        <Badge variant={status.service.status === "ok" ? "success" : "warning"}>{status.service.status}</Badge>
        <span>Database {status.database.status}</span>
        <span>Snapshot {dateTime(status.asOf)}</span>
        <span>Metrics {status.metrics.enabled ? "enabled" : "disabled"}</span>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {metric("Pending ingest jobs", status.queues.ingest.pending, `${status.queues.ingest.processing} processing`)}
        {metric("Command queue depth", status.queues.commands.depth, status.queues.commands.oldestAgeSeconds === null ? "No queued delivery" : `Oldest ${seconds(status.queues.commands.oldestAgeSeconds)}`)}
        {metric("Ingest failures", status.ingestFailures.total, "Process-local total")}
        {metric("Scan duration p95", seconds(status.scans.durationP95Seconds), `${status.scans.sampleSize} sampled scans`)}
        {metric("Dispatch p95", seconds(status.dispatch.p95Seconds), `${status.dispatch.sampleSize} signed dispatches`)}
        {metric("Oldest ingest lease", seconds(status.queues.ingest.oldestLeaseAgeSeconds), status.queues.ingest.leasesTruncated ? "Lease sample truncated" : `${status.queues.ingest.inspectedLeases} inspected`)}
      </div>
      <Card title="Registered workers" subtitle="Only workers registered with the shutdown registry appear here.">
        {status.workers.length === 0 ? (
          <EmptyState icon="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" title="No worker telemetry yet" description="No registered worker has completed a tick in this process. Refresh after the first cadence elapses." />
        ) : (
          <div className="overflow-x-auto">
            <table aria-label="Worker telemetry" className="w-full min-w-[760px] border-collapse text-sm">
              <thead>
                <tr className="text-2xs font-mono uppercase tracking-wide text-text-muted">
                  <th scope="col" className="px-3 py-2 text-left">Worker</th>
                  <th scope="col" className="px-3 py-2 text-left">Freshness</th>
                  <th scope="col" className="px-3 py-2 text-right">Runs</th>
                  <th scope="col" className="px-3 py-2 text-right">Failures</th>
                  <th scope="col" className="px-3 py-2 text-left">Last tick</th>
                  <th scope="col" className="px-3 py-2 text-right">Lag</th>
                  <th scope="col" className="px-3 py-2 text-right">Duration</th>
                </tr>
              </thead>
              <tbody>{status.workers.map(renderWorkerRow)}</tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card title="Queue and scan state">
          <dl className="space-y-2 text-xs">
            <div className="flex justify-between gap-3"><dt className="text-text-muted">Ingest queue available</dt><dd className="font-mono text-text-primary">{status.queues.ingest.available ? "yes" : "no"}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-text-muted">Oldest pending ingest</dt><dd className="font-mono text-text-primary">{seconds(status.queues.ingest.oldestPendingAgeSeconds)}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-text-muted">Dead-letter files</dt><dd className="font-mono text-text-primary">{status.queues.ingest.dead}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-text-muted">Last completed scan</dt><dd className="text-right text-text-primary">{dateTime(status.scans.lastCompletedAt)}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-text-muted">Last failed scan</dt><dd className="text-right text-text-primary">{dateTime(status.scans.lastFailedAt)}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-text-muted">Scan duration p50</dt><dd className="font-mono text-text-primary">{seconds(status.scans.durationP50Seconds)}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-text-muted">Dispatch p50</dt><dd className="font-mono text-text-primary">{seconds(status.dispatch.p50Seconds)}</dd></div>
          </dl>
        </Card>
        <Card title="Timers outside the worker registry" subtitle="Visible diagnostics; these timers are not claimed to be drained.">
          {status.unownedTimers.length === 0 ? (
            <EmptyState title="No unowned timers reported" description="The status payload contains no timer diagnostics." />
          ) : (
            <ul className="space-y-3">
              {status.unownedTimers.map((timer) => (
                <li key={timer.name} className="border-b border-[var(--border-default)] pb-2 last:border-0">
                  <div className="font-mono text-xs text-text-primary">{timer.name}</div>
                  <div className="text-2xs text-text-muted">{timer.module} · every {milliseconds(timer.intervalMs)}</div>
                  <div className="mt-1 text-2xs text-warning">Not drained by worker registry</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}

export default function StatusPage() {
  const { loaded, can } = useRole();
  const allowed = can("view_status");
  const [data, setData] = useState<OperationalStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const requestVersion = useRef(0);

  const load = useCallback(async () => {
    const version = ++requestVersion.current;
    setLoading(true);
    setError(null);
    try {
      const next = await fetchStatus();
      if (version === requestVersion.current) setData(next);
    } catch (reason) {
      if (version === requestVersion.current) setError(reason instanceof Error ? reason.message : "Status request failed");
    } finally {
      if (version === requestVersion.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!loaded || !allowed) return;
    void load();
    return () => { requestVersion.current++; };
  }, [loaded, allowed, load]);

  return (
    <Shell active="/status">
      <PageHeader title="Status" subtitle="Live process, worker, queue and scan telemetry" actions={<Button loading={loading} onPress={() => void load()} aria-label="Refresh status">Refresh status</Button>} />
      <Content>
        {!loaded ? (
          <Skeleton className="h-24 w-full" />
        ) : !allowed ? (
          <div role="alert" className="rounded-lg border border-danger/30 bg-danger/10 p-4 text-sm text-text-primary">Status requires Analyst permissions or higher.</div>
        ) : loading && !data ? (
          <Skeleton className="h-40 w-full" />
        ) : error && !data ? (
          <ErrorState message={error} onRetry={() => void load()} />
        ) : data ? (
          <>
            {error && <div role="alert" className="rounded-lg border border-danger/30 bg-danger/10 p-3 text-sm text-text-primary">Refresh failed: {error}. Showing the previous snapshot.</div>}
            <div className="flex items-center gap-2 text-text-muted"><Activity size={16} aria-hidden /><span className="text-xs">Operational snapshot</span></div>
            {renderDetails(data)}
          </>
        ) : null}
      </Content>
    </Shell>
  );
}
