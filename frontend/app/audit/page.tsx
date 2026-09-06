"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { ThemeToggle } from "../../components/theme-toggle";
import { Pager } from "../../components/pager";
import { authHeaders } from "../../components/auth";
import { useRole } from "../../components/rbac";
import { humanAuditAction, fmtDateTime, timeAgo, shortHash } from "../../components/format";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";
const PAGE_SIZES = [10, 20, 50, 100];

function humanKeyLabel(key: string): string {
  const spaced = String(key)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_.\-]+/g, " ")
    .trim();
  const words = spaced.split(/\s+/).filter(Boolean).map(w => w.toLowerCase());
  if (words.length === 0) return String(key);
  const ACRONYMS: Record<string, string> = { cve: "CVE", id: "ID", ip: "IP", os: "OS", api: "API", url: "URL", siem: "SIEM" };
  return words.map((w, i) => {
    if (ACRONYMS[w]) return ACRONYMS[w];
    if (i === 0) return w.charAt(0).toUpperCase() + w.slice(1);
    return w;
  }).join(" ");
}

function humanValueDisplay(v: any): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "object") {
    try { return JSON.stringify(v); } catch { return String(v); }
  }
  if (typeof v === "string") {
    const t = v.trim();
    if (!t) return "—";
    // Underscores only: they mark enum-style values (pending_approval →
    // pending approval). Dashes/dots are kept verbatim — hostnames and
    // package versions ("user-virtualbox", "0.6.1-2ubuntu0.20.04.3") must
    // never be re-spaced.
    return t.replace(/_+/g, " ") || "—";
  }
  return String(v);
}

function humanPayload(obj: any): string[] {
  if (obj === null || obj === undefined) return [];
  if (typeof obj !== "object") return [humanValueDisplay(obj)];
  const entries = Object.entries(obj).slice(0, 6);
  if (entries.length === 0) {
    try { return [JSON.stringify(obj)]; } catch { return [String(obj)]; }
  }
  return entries.map(([k, v]) => `${humanKeyLabel(k)}: ${humanValueDisplay(v)}`);
}

function humanTarget(e: any): string {
  const after = e?.afterJson ?? e?.after ?? null;
  const before = e?.beforeJson ?? e?.before ?? null;
  const action = String(e?.action || "");
  const lower = action.toLowerCase();
  const targetType = String(e?.targetType || "");
  const targetId = e?.targetId != null ? String(e.targetId) : "";
  const shortId = targetId ? shortHash(targetId, 8) : "—";
  const afterObj = after && typeof after === "object" ? after as any : null;
  const beforeObj = before && typeof before === "object" ? before as any : null;
  if (lower.startsWith("remediation")) {
    let verbRaw = "";
    if (action.includes(".")) verbRaw = action.split(".").slice(1).join(" ").trim();
    else if (action.includes(" ")) verbRaw = action.split(" ").slice(1).join(" ").trim();
    const verb = verbRaw.replace(/_/g, "-").toLowerCase().trim() || "update";
    const cve = afterObj?.cve || beforeObj?.cve || afterObj?.finding?.cve || beforeObj?.finding?.cve || "";
    const idPart = targetId ? `(task ${shortHash(targetId, 7)})` : "";
    if (cve) return `Remediation ${verb} — ${cve} ${idPart}`.trim();
    return `Remediation ${verb} ${idPart}`.trim();
  }
  if (lower.startsWith("finding")) {
    const cve = afterObj?.cve || beforeObj?.cve || afterObj?.finding?.cve || "";
    return `Finding ${cve || shortId}`;
  }
  if (lower.startsWith("device")) {
    const host = afterObj?.hostname || beforeObj?.hostname || afterObj?.device?.hostname || "";
    return `Host ${host || shortId}`;
  }
  if (lower.startsWith("scan")) {
    const dev = afterObj?.deviceId || beforeObj?.deviceId || afterObj?.device_id || beforeObj?.device_id || afterObj?.hostId || targetId;
    const short = dev ? shortHash(String(dev), 8) : "—";
    return `Scan on ${short}`;
  }
  if (["setting", "policy", "user"].includes(targetType.toLowerCase()) || lower.startsWith("setting") || lower.startsWith("policy") || lower.startsWith("user")) {
    const label = targetType ? targetType.charAt(0).toUpperCase() + targetType.slice(1).toLowerCase() : "Record";
    const name = afterObj?.name || afterObj?.key || afterObj?.title || beforeObj?.name || beforeObj?.key || shortId;
    return `${label} ${name}`;
  }
  return `${targetType}/${shortId}`;
}

export default function AuditPage() {
  const router = useRouter();
  const { can, loaded } = useRole() as { can: (a: string) => boolean; loaded: boolean };
  // Viewer (and signed-out) roles lack view_audit — send them back to /.
  // Wait for the auth context to load first so authorized users aren't bounced.
  const pageDenied = !!loaded && can("view_audit") === false;
  const [events, setEvents] = useState<any[]>([]);
  // null = unknown: the backend sometimes omits chainValid — never default-true.
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  const [filter, setFilter] = useState<string>("");
  const [query, setQuery] = useState<string>("");
  const [dateFrom, setDateFrom] = useState<string>("");
  const [dateTo, setDateTo] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [expanded, setExpanded] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setLoadError(false);
    // limit=500 = backend max: the audit list is server-paginated now; fetch the
    // largest window and keep filtering/paging client-side as before.
    const url = filter ? `${API}/audit?${new URLSearchParams({ action: filter, limit: "500" })}` : `${API}/audit?limit=500`;
    // authHeaders() sends Authorization only when a token exists — public GET still works anon.
    // r.ok check: a 401/500 body must not resolve "successfully" and mask the
    // error as "No audit events" — throw so the catch sets the error state.
    try {
      const r = await fetch(url, { headers: authHeaders() });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      setEvents(d.events || []);
      setChainValid(typeof d.chainValid === "boolean" ? d.chainValid : null);
    } catch {
      setLoadError(true);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, [filter]);
  useEffect(() => {
    if (!pageDenied) return;
    try { sessionStorage.setItem("vmr_notice", "Audit trail requires view permission — you were sent back to the dashboard."); } catch {}
    const t = setTimeout(() => router.replace("/"), 1500);
    return () => clearTimeout(t);
  }, [pageDenied, router]);

  function changeFilter(v: string) {
    setFilter(v);
    setPage(1);
    setExpanded(null);
  }

  // Client-side text search (action / target / actor contains) + date-from/to.
  const q = query.trim().toLowerCase();
  const fromMs = dateFrom ? new Date(`${dateFrom}T00:00:00`).getTime() : NaN;
  const toMs = dateTo ? new Date(`${dateTo}T23:59:59.999`).getTime() : NaN;
  const searched = events.filter((e: any) => {
    if (q) {
      const afterH = e.afterJson ?? e.after ?? null;
      const beforeH = e.beforeJson ?? e.before ?? null;
      const afterCve = afterH && typeof afterH === "object" ? String((afterH as any).cve || "") : "";
      const afterHost = afterH && typeof afterH === "object" ? String((afterH as any).hostname || (afterH as any).deviceId || "") : "";
      const beforeCve = beforeH && typeof beforeH === "object" ? String((beforeH as any).cve || "") : "";
      const hay = `${e.action || ""} ${humanAuditAction(e.action || "")} ${e.targetType || ""}/${e.targetId || ""} ${humanTarget(e)} ${e.actorId || ""} ${afterCve} ${afterHost} ${beforeCve}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (!Number.isNaN(fromMs) || !Number.isNaN(toMs)) {
      const t = new Date(e.createdAt).getTime();
      if (Number.isNaN(t)) return false;
      if (!Number.isNaN(fromMs) && t < fromMs) return false;
      if (!Number.isNaN(toMs) && t > toMs) return false;
    }
    return true;
  });

  const total = searched.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const visible = searched.slice((safePage - 1) * pageSize, safePage * pageSize);

  const chainBadge = loading
    ? <Badge variant="neutral">VERIFYING…</Badge>
    : loadError
      ? <Badge variant="danger">UNVERIFIED (load failed)</Badge>
      : chainValid === null
        ? <Badge variant="neutral">CHAIN UNKNOWN</Badge>
        : <Badge variant={chainValid ? "success" : "danger"}>{chainValid ? "CHAIN VALID" : "CHAIN BROKEN"}</Badge>;

  if (pageDenied) {
    return (
      <Shell active="/audit">
        <PageHeader title="Audit Trail" subtitle="Immutable hash-chained event log" />
        <Content>
          <Card title="Not authorized">
            <div className="text-xs text-text-secondary">The audit trail requires view permission (Auditor role or above) — redirecting to the dashboard…</div>
          </Card>
        </Content>
      </Shell>
    );
  }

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
        <div className="flex gap-2 flex-wrap items-end">
          <div>
            <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search action / target / actor</label>
            <input value={query} onChange={e => { setQuery(e.target.value); setPage(1); setExpanded(null); }} placeholder="e.g. approved, dev_001, u_admin…"
              className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 text-xs w-64 text-text-primary placeholder:text-text-muted" />
          </div>
          <div>
            <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">From</label>
            <input type="date" value={dateFrom} onChange={e => { setDateFrom(e.target.value); setPage(1); }} className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 text-xs text-text-primary" />
          </div>
          <div>
            <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">To</label>
            <input type="date" value={dateTo} onChange={e => { setDateTo(e.target.value); setPage(1); }} className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 text-xs text-text-primary" />
          </div>
          {(query || dateFrom || dateTo) && <button onClick={() => { setQuery(""); setDateFrom(""); setDateTo(""); setPage(1); }} className="text-2xs text-accent hover:underline pb-2">Clear</button>}
        </div>

        <Card padding="p-0">
          {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} />)}</div>
          : loadError ? <EmptyState title="Could not load audit events" description="The request failed — this is a load error, not an empty log." action={<Button variant="primary" onClick={load}>Retry</Button>} />
          : searched.length === 0 ? <EmptyState title="No audit events" description={events.length === 0 ? "Actions will appear here as they occur — enrollment, triage, approvals, and more." : "No events match the current search / date filters."} />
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
                        <td className="text-text-secondary" title={`${e.targetType || ""}/${e.targetId || ""}`}>{humanTarget(e)}</td>
                        <td className="text-text-muted text-2xs">{e.actorId || "system"}</td>
                        <td className="mono text-2xs text-text-muted truncate max-w-[140px]" title={e.hashChain || ""}>{shortHash(e.hashChain)}</td>
                      </tr>,
                      isOpen ? (
                        <tr key={`${e.id}-detail`}>
                          <td colSpan={5} className="bg-[var(--bg-code)]">
                            <details open>
                              {/* stopPropagation + preventDefault: the row onClick already
                                  toggles `expanded`, so the native summary toggle must not
                                  fire or the row opens/closes twice per click. */}
                              <summary onClick={(ev) => { ev.stopPropagation(); ev.preventDefault(); setExpanded(isOpen ? null : String(e.id)); }} className="cursor-pointer text-xs font-medium text-text-primary">Event payload (before / after)</summary>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-2">
                                <div>
                                  <div className="mono text-2xs text-text-muted mb-1">BEFORE</div>
                                  {before != null ? (
                                    <div className="mono text-2xs bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2 overflow-auto max-h-[240px] space-y-0.5">
                                      {humanPayload(before).map((line, i) => <div key={i} className="truncate" title={line}>{line}</div>)}
                                    </div>
                                  ) : (
                                    <div className="mono text-2xs text-text-muted bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2">No previous state</div>
                                  )}
                                </div>
                                <div>
                                  <div className="mono text-2xs text-text-muted mb-1">AFTER</div>
                                  {after != null ? (
                                    <div className="mono text-2xs bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2 overflow-auto max-h-[240px] space-y-0.5">
                                      {humanPayload(after).map((line, i) => <div key={i} className="truncate" title={line}>{line}</div>)}
                                    </div>
                                  ) : (
                                    <div className="mono text-2xs text-text-muted bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2">No resulting state</div>
                                  )}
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
        {!loading && !loadError && searched.length > 0 && (
          <Pager page={safePage} totalPages={totalPages} pageSize={pageSize} pageSizes={PAGE_SIZES} total={total}
            onPage={(p) => { setPage(p); setExpanded(null); }}
            onPageSize={(s) => { setPageSize(s); setPage(1); setExpanded(null); }} />
        )}
        <div className="text-2xs text-text-muted">Append-only, tamper-evident. Every remediation transition emits before/after JSON. Export via <span className="mono">/api/v1/audit</span> for SIEM.</div>
      </Content>
    </Shell>
  );
}
