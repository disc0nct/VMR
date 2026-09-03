"use client";
import { useEffect, useState } from "react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Skeleton, EmptyState } from "../../components/ui";
import { ThemeToggle } from "../../components/theme-toggle";
import { Pager } from "../../components/pager";
import { authHeaders } from "../../components/auth";
import { humanAuditAction, fmtDateTime, timeAgo, shortHash } from "../../components/format";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";
const PAGE_SIZES = [10, 20, 50, 100];

export default function AuditPage() {
  const [events, setEvents] = useState<any[]>([]);
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [filter, setFilter] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [expanded, setExpanded] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    setLoadError(false);
    const url = filter ? `${API}/audit?${new URLSearchParams({ action: filter })}` : `${API}/audit`;
    // authHeaders() sends Authorization only when a token exists — public GET still works anon.
    fetch(url, { headers: authHeaders() })
      .then(r => r.json())
      .then(d => { setEvents(d.events || []); setChainValid(d.chainValid ?? true); })
      .catch(() => { setLoadError(true); })
      .finally(() => setLoading(false));
  }, [filter]);

  function changeFilter(v: string) {
    setFilter(v);
    setPage(1);
    setExpanded(null);
  }

  const total = events.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const visible = events.slice((safePage - 1) * pageSize, safePage * pageSize);

  const chainBadge = loading
    ? <Badge variant="neutral">VERIFYING…</Badge>
    : loadError
      ? <Badge variant="danger">UNVERIFIED (load failed)</Badge>
      : <Badge variant={chainValid ? "success" : "danger"}>{chainValid ? "CHAIN VALID" : "CHAIN BROKEN"}</Badge>;

  return (
    <Shell active="/audit">
      <PageHeader title="Audit Trail" subtitle="Immutable hash-chained event log — each entry seals the previous: hₙ = sha256(hₙ₋₁ ‖ event)"
        actions={
          <div className="flex items-center gap-2">
            {chainBadge}
            <ThemeToggle />
          </div>
        } />
      <Content>
        <div className="flex gap-1.5 flex-wrap">
          {[["", "All"], ["remediation.approved", "Approvals"], ["device.enrolled", "Enrollment"], ["finding.discovered", "Discovery"]].map(([v, label]) => (
            <button key={v} onClick={() => changeFilter(v)}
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
                  {visible.map((e: any) => {
                    const isOpen = expanded === String(e.id);
                    const before = e.beforeJson ?? e.before ?? null;
                    const after = e.afterJson ?? e.after ?? null;
                    return ([
                      <tr key={e.id} onClick={() => setExpanded(isOpen ? null : String(e.id))} className="cursor-pointer hover:bg-surface-hover">
                        <td className="text-text-muted whitespace-nowrap text-2xs" title={e.createdAt ? timeAgo(e.createdAt) : "—"}>{fmtDateTime(e.createdAt)}</td>
                        <td><Badge variant={e.action.includes("approved") ? "success" : e.action.includes("failed") ? "danger" : "neutral"}><span title={e.action}>{humanAuditAction(e.action || "")}</span></Badge></td>
                        <td className="text-text-secondary">{e.targetType}/{e.targetId || "—"}</td>
                        <td className="text-text-muted text-2xs">{e.actorId || "system"}</td>
                        <td className="mono text-2xs text-text-muted truncate max-w-[140px]" title={e.hashChain || ""}>{shortHash(e.hashChain)}</td>
                      </tr>,
                      isOpen ? (
                        <tr key={`${e.id}-detail`}>
                          <td colSpan={5} className="bg-[var(--bg-code)]">
                            <details open>
                              <summary className="cursor-pointer text-xs font-medium text-text-primary">Event payload (before / after)</summary>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-2">
                                <div>
                                  <div className="mono text-2xs text-text-muted mb-1">BEFORE</div>
                                  <pre className="mono text-2xs bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2 overflow-auto max-h-[240px]">{before != null ? JSON.stringify(before, null, 2) : "—"}</pre>
                                </div>
                                <div>
                                  <div className="mono text-2xs text-text-muted mb-1">AFTER</div>
                                  <pre className="mono text-2xs bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2 overflow-auto max-h-[240px]">{after != null ? JSON.stringify(after, null, 2) : "—"}</pre>
                                </div>
                              </div>
                            </details>
                          </td>
                        </tr>
                      ) : null,
                    ]);
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        {!loading && events.length > 0 && (
          <Pager page={safePage} totalPages={totalPages} pageSize={pageSize} pageSizes={PAGE_SIZES} total={total}
            onPage={(p) => { setPage(p); setExpanded(null); }}
            onPageSize={(s) => { setPageSize(s); setPage(1); setExpanded(null); }} />
        )}
        <div className="text-2xs text-text-muted">Append-only, tamper-evident. Every remediation transition emits before/after JSON. Export via <span className="mono">/api/v1/audit</span> for SIEM.</div>
      </Content>
    </Shell>
  );
}
