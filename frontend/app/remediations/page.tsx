"use client";
import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { useRole } from "../../components/rbac";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

const STATUSES = ["All", "pending_approval", "scheduled", "dispatched", "executing", "success", "verified", "failed", "rolled_back"] as const;

const STATUS_BADGE: Record<string, "success" | "warning" | "danger" | "info" | "neutral"> = {
  pending_approval: "warning", scheduled: "info", dispatched: "info", executing: "info",
  success: "success", verified: "success", failed: "danger", rolled_back: "neutral",
};

function tok() { return typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null; }
function hdrs() { const t = tok(); return { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) }; }

export default function RemediationsPage() {
  const { can } = useRole();
  const canAct = can("approve"); // Operator+ approves/dispatches/verifies/rolls back
  const [tasks, setTasks] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string>("All");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [t, d, f] = await Promise.all([
        fetch(`${API}/remediations`, { headers: { Authorization: `Bearer ${tok()}` } }).then(r => r.json()),
        fetch(`${API}/devices`).then(r => r.json()),
        fetch(`${API}/findings`, { headers: { Authorization: `Bearer ${tok()}` } }).then(r => r.json()),
      ]);
      setTasks(t.tasks || []);
      setDevices(d.devices || []);
      setFindings(f.findings || []);
    } catch {}
    setLoading(false);
  }, []);

  useEffect(() => {
    load();
    // 10s auto-refresh: dispatched/executing tasks resolve when the agent reports
    const iv = setInterval(load, 10000);
    return () => clearInterval(iv);
  }, [load]);

  const deviceName = useMemo(() => {
    const m: Record<string, string> = {};
    for (const d of devices) m[d.id] = d.hostname || d.id;
    return m;
  }, [devices]);
  const findingCve = useMemo(() => {
    const m: Record<string, string> = {};
    for (const f of findings) m[f.id] = f.vulnerability?.cveId || "";
    return m;
  }, [findings]);

  const filtered = statusFilter === "All" ? tasks : tasks.filter(t => t.status === statusFilter);
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const t of tasks) c[t.status] = (c[t.status] || 0) + 1;
    return c;
  }, [tasks]);

  function flash(s: string) { setMsg(s); setTimeout(() => setMsg(""), 6000); }

  async function act(id: string, verb: string, body: object = {}) {
    setBusyId(id + verb);
    try {
      const res = await fetch(`${API}/remediations/${id}/${verb}`, { method: "POST", headers: hdrs(), body: JSON.stringify(body) });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = typeof j.error === "string" ? j.error : JSON.stringify(j.error || res.status);
        flash(`${verb.toUpperCase()} failed: ${err}`);
      } else if (verb === "approve") {
        const need = j.task?.status === "pending_approval" ? ` — KEV needs 2 approvals (${(j.approvals || []).length} so far)` : "";
        flash(`Approved${need}`);
      } else {
        flash(`${verb[0].toUpperCase()}${verb.slice(1)} ok — ${j.task?.status || "done"}`);
      }
      await load();
    } catch { flash("Network error"); }
    setBusyId(null);
  }

  function rollback(id: string) {
    const reason = window.prompt("Rollback reason (audited):", "operator rollback");
    if (reason === null) return;
    act(id, "rollback", { reason: reason || "operator rollback" });
  }

  function paramsOf(t: any): any {
    const p = t.paramsJson;
    if (typeof p === "string") { try { return JSON.parse(p); } catch { return {}; } }
    return p || {};
  }

  return (
    <Shell active="/remediations">
      <PageHeader
        title="Remediations"
        subtitle="Operator queue — approve, dispatch, verify, roll back. Agents execute signed commands."
        actions={<Button variant="secondary" onClick={load}>Refresh</Button>}
      />
      <Content>
        {msg && <div className="mono text-xs bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2 text-text-primary mb-3">{msg}</div>}
        <Card padding="p-3">
          <div className="flex flex-wrap gap-1.5">
            {STATUSES.map(s => {
              const active = statusFilter === s;
              const n = s === "All" ? tasks.length : (counts[s] || 0);
              return (
                <button key={s} onClick={() => setStatusFilter(s)}
                  className={`px-2.5 py-1 rounded-md mono text-2xs ${active ? "bg-accent text-white" : "bg-[var(--bg-app)] border border-[var(--border-default)] text-text-secondary hover:text-text-primary"}`}>
                  {s === "All" ? "All" : s.replace(/_/g, " ")} {n > 0 && `(${n})`}
                </button>
              );
            })}
          </div>
        </Card>

        <Card padding="p-0">
          {loading ? (
            <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} />)}</div>
          ) : filtered.length === 0 ? (
            <EmptyState icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 18 18 0 0118 0z"
              title={tasks.length ? "No tasks in this status" : "No remediation tasks yet"}
              description={tasks.length ? "Pick another status tab above." : "Create one from the Findings queue or the dashboard Remediate button. New tasks land here as PENDING APPROVAL."} />
          ) : (
            <div className="overflow-auto max-h-[600px]">
              <table className="data-table">
                <thead>
                  <tr><th>Status</th><th>Action</th><th>Target</th><th>CVE</th><th>Device</th><th>Created</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {filtered.map((t: any) => {
                    const p = paramsOf(t);
                    const rj = typeof t.resultJson === "string" ? (() => { try { return JSON.parse(t.resultJson); } catch { return null; } })() : t.resultJson;
                    const target = p.pkg || p.kb || p.name || p.service || p.key || "—";
                    const cve = (t.findingId && findingCve[t.findingId]) || p.cve || "";
                    const open = expanded === t.id;
                    return (
                      <Fragment key={t.id}>
                      <tr className="hover:bg-surface-hover">
                        <td>
                          <button onClick={() => setExpanded(open ? null : t.id)} className="flex items-center gap-1.5" title="Toggle details">
                            <Badge variant={STATUS_BADGE[t.status] || "neutral"}>{t.status.replace(/_/g, " ")}</Badge>
                            {rj && <span className="mono text-2xs text-text-muted">{open ? "▾" : "▸"}</span>}
                          </button>
                        </td>
                        <td className="mono text-xs text-text-primary">{t.action.replace(/_/g, " ")}</td>
                        <td className="mono text-2xs text-text-secondary max-w-[180px]"><span className="block truncate" title={String(target)}>{target}</span></td>
                        <td className="mono text-2xs">{cve ? <Link href={`/findings?q=${cve}`} className="text-accent hover:underline">{cve}</Link> : <span className="text-text-muted">—</span>}</td>
                        <td className="mono text-2xs">{t.deviceId ? <Link href={`/devices/${t.deviceId}`} className="text-accent hover:underline">{deviceName[t.deviceId] || String(t.deviceId).slice(-8)}</Link> : "—"}</td>
                        <td className="mono text-2xs text-text-muted">{t.createdAt ? new Date(t.createdAt).toLocaleString() : "—"}</td>
                        <td>
                          <div className="flex gap-1 flex-wrap">
                            {!canAct ? (
                              <span title="Requires Operator role" className="opacity-50"><Button variant="ghost" disabled>Approve</Button></span>
                            ) : t.status === "pending_approval" ? (
                              <Button variant="primary" loading={busyId === t.id + "approve"} onClick={() => act(t.id, "approve")}>Approve</Button>
                            ) : t.status === "scheduled" ? (
                              <Button variant="primary" loading={busyId === t.id + "schedule"} onClick={() => act(t.id, "schedule", { windowId: "immediate" })}>Dispatch now</Button>
                            ) : t.status === "dispatched" || t.status === "executing" ? (
                              <span className="mono text-2xs text-text-muted self-center">waiting for agent (≤30s)</span>
                            ) : t.status === "success" ? (
                              <>
                                <Button variant="primary" loading={busyId === t.id + "verify"} onClick={() => act(t.id, "verify")}>Verify</Button>
                                <Button variant="ghost" loading={busyId === t.id + "rollback"} onClick={() => rollback(t.id)}>Rollback</Button>
                              </>
                            ) : t.status === "verified" ? (
                              <Button variant="ghost" loading={busyId === t.id + "rollback"} onClick={() => rollback(t.id)}>Rollback</Button>
                            ) : t.status === "failed" ? (
                              <Button variant="ghost" loading={busyId === t.id + "rollback"} onClick={() => rollback(t.id)}>Rollback</Button>
                            ) : (
                              <span className="mono text-2xs text-text-muted">—</span>
                            )}
                          </div>
                        </td>
                      </tr>
                      {open && rj && (
                        <tr>
                          <td colSpan={7} className="bg-[var(--bg-app)]">
                              <div className="mono text-2xs space-y-1 p-2">
                                <div><span className="text-text-muted">exit code: </span><span className={rj.exitCode === 0 ? "text-teal-600 dark:text-teal-400" : "text-vermilion"}>{String(rj.exitCode ?? "—")}</span>
                                  {rj.receivedAt && <span className="text-text-muted"> • reported {new Date(rj.receivedAt).toLocaleString()}</span>}</div>
                                {rj.stdout && <pre className="whitespace-pre-wrap break-all text-text-secondary max-h-32 overflow-auto border border-[var(--border-default)] rounded p-2 bg-[var(--bg-surface)]">{String(rj.stdout).slice(0, 1500)}</pre>}
                                {rj.verification && <div><span className="text-text-muted">verification: </span><span className="text-text-primary">{JSON.stringify(rj.verification).slice(0, 300)}</span></div>}
                                <div><span className="text-text-muted">pre-hash: </span><span className="text-text-primary">{String(rj.preHash || "—").slice(0, 24)}</span>
                                  <span className="text-text-muted"> • post-hash: </span><span className="text-text-primary">{String(rj.postHash || "—").slice(0, 24)}</span></div>
                              </div>
                          </td>
                        </tr>
                      )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <div className="flex items-center justify-between text-2xs text-text-muted mono pt-1">
          <span>Flow: approve → dispatch → agent executes signed command → result → verify → (rollback if needed)</span>
          <span>{filtered.length} of {tasks.length} • auto-refresh 10s</span>
        </div>
      </Content>
    </Shell>
  );
}
