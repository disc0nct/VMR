"use client";
import { useEffect, useState } from "react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Skeleton, EmptyState } from "../../components/ui";
import { ThemeToggle } from "../../components/theme-toggle";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function AuditPage() {
  const [events, setEvents] = useState<any[]>([]);
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [filter, setFilter] = useState<string>("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    setLoading(true);
    const url = filter ? `${API}/audit?${new URLSearchParams({ action: filter })}` : `${API}/audit`;
    fetch(url).then(r => r.json()).then(d => { setEvents(d.events || []); setChainValid(d.chainValid); }).catch(() => {}).finally(() => setLoading(false));
  }, [filter]);

  return (
    <Shell active="/audit">
      <PageHeader title="Audit Trail" subtitle="Immutable hash-chained event log — h_n = sha256(h_{n-1} || event)"
        actions={
          <div className="flex items-center gap-2">
            <Badge variant={chainValid ? "success" : "danger"}>{chainValid ? "CHAIN VALID" : "CHAIN BROKEN"}</Badge>
            <ThemeToggle />
          </div>
        } />
      <Content>
        <div className="flex gap-1.5 flex-wrap">
          {[["", "All"], ["remediation.approved", "Approvals"], ["device.enrolled", "Enrollment"], ["finding.discovered", "Discovery"]].map(([v, label]) => (
            <button key={v} onClick={() => setFilter(v)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium ${filter === v ? "bg-accent text-white" : "border border-[var(--border-default)] text-text-secondary hover:bg-surface-hover"}`}>
              {label}
            </button>
          ))}
        </div>

        <Card padding="p-0">
          {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} />)}</div>
          : events.length === 0 ? <EmptyState title="No audit events" description="Actions will appear here as they occur — enrollment, triage, approvals, and more." />
          : (
            <div className="overflow-auto max-h-[70vh]">
              <table className="data-table">
                <thead><tr><th>Timestamp</th><th>Action</th><th>Target</th><th>Actor</th><th>Hash</th></tr></thead>
                <tbody>
                  {events.map((e: any) => (
                    <tr key={e.id}>
                      <td className="text-text-muted whitespace-nowrap text-2xs">{new Date(e.createdAt).toLocaleString()}</td>
                      <td><Badge variant={e.action.includes("approved") ? "success" : e.action.includes("failed") ? "danger" : "neutral"}>{e.action}</Badge></td>
                      <td className="text-text-secondary">{e.targetType}/{e.targetId || "—"}</td>
                      <td className="text-text-muted text-2xs">{e.actorId || "system"}</td>
                      <td className="mono text-2xs text-text-muted truncate max-w-[140px]" title={e.hashChain}>{e.hashChain?.slice(0, 16)}…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <div className="text-2xs text-text-muted">Append-only, tamper-evident. Every remediation transition emits before/after JSON. Export via <span className="mono">/api/v1/audit</span> for SIEM.</div>
      </Content>
    </Shell>
  );
}
