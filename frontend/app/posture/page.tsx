"use client";
// Posture page â€” the configuration-hardening counterpart of the Findings
// page: fleet-wide latest-audit findings (Lynis / Apotrope), device scores,
// and the POSTURE-OWN remediation workflow (proposed -> approved -> applied
// -> verified by re-audit). Deliberately separate from the CVE remediation
// pipeline; catalog scripts are platform-reviewed, never auditor-pasted.
import { useEffect, useState } from "react";
import Link from "next/link";
import { Alert, Chip, SearchField, Label, Select, ListBox, ScrollShadow } from "@heroui/react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button } from "../../components/ui";
import { fmtDateTime, timeAgo } from "../../components/format";
import { authHeaders } from "../../components/auth";
import { useRole } from "../../components/rbac";

const API = process.env.NEXT_PUBLIC_API || "http://localhost:3001/api/v1";

const OPS = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator"];

type RemediationState = { id: string; status: string; action: string; verifiedAuditId: string | null; updatedAt: string };

function gradeChipClass(grade: string): string {
  switch (grade) {
    case "A": return "text-[var(--success)]";
    case "B": return "text-[var(--accent)]";
    case "C": return "text-[var(--warning)]";
    case "D": return "text-[var(--warning)]";
    case "F": return "text-[var(--vermilion)]";
    default: return "text-text-muted";
  }
}

function sevChip(status: string) {
  return status === "fail" ? <Chip color="danger" variant="soft" size="sm" className="uppercase shrink-0">fail</Chip>
    : <Chip color="warning" variant="soft" size="sm" className="uppercase shrink-0">warn</Chip>;
}

function remChip(status: string | null) {
  if (!status) return <Chip color="default" variant="soft" size="sm" className="shrink-0">no action</Chip>;
  const map: Record<string, { color: any; label: string }> = {
    proposed: { color: "warning", label: "proposed" },
    approved: { color: "accent", label: "approved" },
    dispatched: { color: "accent", label: "dispatched" },
    applied: { color: "accent", label: "applied" },
    verify_pending: { color: "warning", label: "verify pending" },
    verified: { color: "success", label: "verified" },
    failed: { color: "danger", label: "failed" },
    rejected: { color: "default", label: "rejected" },
  };
  const m = map[status] || { color: "default" as const, label: status };
  return <Chip color={m.color} variant="soft" size="sm" className="shrink-0">{m.label}</Chip>;
}

export default function PosturePage() {
  const { is } = useRole();
  const canAct = is(...OPS);
  const [devices, setDevices] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [loadError, setLoadError] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const [q, setQ] = useState("");
  const [qInput, setQInput] = useState("");
  const [sevFilter, setSevFilter] = useState("All");
  const [busy, setBusy] = useState("");
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    setLoadError("");
    fetch(`${API}/posture/findings`, { headers: authHeaders() })
      .then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then((d) => { setDevices(d.devices || []); setFindings(d.findings || []); })
      .catch(() => setLoadError("Failed to load posture data. Check the API and retry."));
  }, [reloadKey]);

  const filtered = findings.filter((f) => {
    if (sevFilter !== "All" && f.status !== sevFilter.toLowerCase()) return false;
    if (q.trim()) {
      const needle = q.trim().toLowerCase();
      const hay = `${f.checkId} ${f.title} ${f.hostname} ${f.cisId || ""}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });

  const requestAudit = async (deviceId: string, hostname: string) => {
    setBusy(`audit:${deviceId}`);
    try {
      const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
      const res = await fetch(`${API}/posture/devices/${deviceId}/audit-request`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: "{}",
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatusMsg(`Audit request failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error)}`);
      } else {
        setStatusMsg(j.duplicate ? `An audit is already in progress on ${hostname}.` : `Audit requested on ${hostname} - scores update when it completes.`);
        // Poll until the device's posture snapshot changes, then refresh.
        const tries = setInterval(() => {
          fetch(`${API}/posture/findings`, { headers: authHeaders() })
            .then((r) => r.json())
            .then((d) => {
              const dev = (d.devices || []).find((x: any) => x.deviceId === deviceId);
              setDevices(d.devices || []);
              setFindings(d.findings || []);
              if (dev && dev.lastAuditAt && new Date(dev.lastAuditAt).getTime() > Date.now() - 60000) clearInterval(tries);
            })
            .catch(() => {});
        }, 20000);
        setTimeout(() => { clearInterval(tries); setBusy(""); }, 15 * 60 * 1000);
        setBusy(""); // request accepted; the card poll above refreshes data
      }
    } catch {
      setStatusMsg("Audit request failed: network error.");
    } finally {
      if (busy === `audit:${deviceId}`) setBusy("");
    }
  };

  const proposeRemediation = async (deviceId: string, checkId: string) => {
    setBusy(`rem:${deviceId}:${checkId}`);
    try {
      const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
      const res = await fetch(`${API}/posture/devices/${deviceId}/remediations`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({ checkId }),
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatusMsg(`Remediation proposal failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error)}`);
      } else {
        setStatusMsg(`Proposed ${checkId} - approve it to dispatch the reviewed change.`);
        setReloadKey((k) => k + 1);
      }
    } catch {
      setStatusMsg("Remediation proposal failed: network error.");
    } finally {
      setBusy("");
    }
  };

  const approve = async (remId: string) => {
    setBusy(`appr:${remId}`);
    try {
      const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
      const res = await fetch(`${API}/posture/remediations/${remId}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: "{}",
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatusMsg(`Approve failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error)}`);
      } else {
        setStatusMsg("Approved - the change dispatches on the agent's next heartbeat and is verified by the next audit.");
        setReloadKey((k) => k + 1);
      }
    } catch {
      setStatusMsg("Approve failed: network error.");
    } finally {
      setBusy("");
    }
  };

  const reject = async (remId: string) => {
    setBusy(`rej:${remId}`);
    try {
      const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
      const res = await fetch(`${API}/posture/remediations/${remId}/reject`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({ reason: "Rejected by operator from the Posture page" }),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        setStatusMsg(`Reject failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error)}`);
      } else {
        setStatusMsg("Rejected.");
        setReloadKey((k) => k + 1);
      }
    } catch {
      setStatusMsg("Reject failed: network error.");
    } finally {
      setBusy("");
    }
  };

  return (
    <Shell active="/posture">
      <PageHeader
        title="Posture"
        subtitle="Configuration hardening across the fleet - Lynis (Linux) and Apotrope (Windows) audits, remediated in their own workflow and verified by re-audit"
      />
      <Content>
        {loadError ? (
          <Alert status="danger">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">Failed to load</Alert.Title>
              <Alert.Description className="text-xs">{loadError}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {statusMsg ? (
          <Alert status="accent">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">{statusMsg}</Alert.Title>
            </Alert.Content>
          </Alert>
        ) : null}

        {/* Host posture summary */}
        <Card title="Hosts" subtitle="Latest audit per host - click through for the full report">
          {devices.length === 0 ? (
            <p className="text-xs text-text-muted">
              No posture audits yet. Audits run daily on Linux hosts (Lynis) and on demand; Apotrope covers Windows 10 21H2+.
            </p>
          ) : (
            <div className="flex gap-3 flex-wrap">
              {devices.map((d) => (
                <Link key={d.deviceId} href={`/devices/${d.deviceId}`} className="block">
                  <div className="border border-[var(--border-default)] rounded-lg px-4 py-3 hover:border-[var(--accent)] transition-colors min-w-[220px]">
                    <div className="flex items-center gap-2">
                      <span className={`display text-2xl font-bold ${gradeChipClass(d.grade || "")}`}>{d.score}</span>
                      <span className="text-2xs text-text-muted">/ 100</span>
                      <Chip color={d.grade === "A" ? "success" : d.grade === "B" ? "accent" : d.grade === "F" ? "danger" : "warning"} variant="soft" size="sm">{d.grade || "?"}</Chip>
                    </div>
                    <div className="text-xs font-semibold mt-1">{d.hostname}</div>
                    <div className="text-2xs text-text-muted">{d.tool} {d.toolVersion} Â· {timeAgo(d.lastAuditAt)}</div>
                    <div className="text-2xs text-text-muted mt-1">{d.failedCount} failed Â· {d.warnedCount} warnings</div>
                    {canAct ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        className="mt-2 w-full"
                        disabled={busy === `audit:${d.deviceId}`}
                        onClick={(e: any) => { e.preventDefault(); e.stopPropagation(); requestAudit(d.deviceId, d.hostname); }}
                      >
                        {busy === `audit:${d.deviceId}` ? "Requested..." : "Run audit now"}
                      </Button>
                    ) : null}
                  </div>
                </Link>
              ))}
            </div>
          )}
        </Card>

        {/* Fleet findings */}
        <Card title={`Findings (${filtered.length.toLocaleString()})`} subtitle="Latest audit per host - remediate via the platform-reviewed catalog, verified by re-audit">
          <div className="flex gap-3 flex-wrap mb-3">
            <div className="min-w-[260px] flex-1">
              <SearchField
                value={qInput}
                onChange={(v: string) => { setQInput(v || ""); setQ(v || ""); }}
                aria-label="Search findings"
              >
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search check / host / CIS</Label>
                <SearchField.Group>
                  <SearchField.SearchIcon />
                  <SearchField.Input placeholder="e.g. SSH-7408, KRNL-5820, hostname" className="mono text-xs" />
                  <SearchField.ClearButton />
                </SearchField.Group>
              </SearchField>
            </div>
            <div className="min-w-[150px]">
              <Select value={sevFilter} onChange={(v: any) => setSevFilter(v == null ? "All" : String(v))} aria-label="Result type">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Result</Label>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="All" textValue="All">All<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="fail" textValue="Failed only">Failed only<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="warn" textValue="Warnings only">Warnings only<ListBox.ItemIndicator /></ListBox.Item>
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
          </div>

          {filtered.length === 0 ? (
            <p className="text-xs text-text-muted py-6 text-center">
              {findings.length === 0 ? "No posture findings yet - run an audit on a host above." : "No findings match the current filters."}
            </p>
          ) : (
            <ScrollShadow className="max-h-[560px] border border-[var(--border-default)] rounded-lg">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-2xs font-mono uppercase tracking-wide text-text-muted border-b border-[var(--border-default)]">
                    <th className="px-3 py-2">Result</th>
                    <th className="px-3 py-2">Check</th>
                    <th className="px-3 py-2">Host</th>
                    <th className="px-3 py-2">CIS</th>
                    <th className="px-3 py-2">Remediation</th>
                    <th className="px-3 py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-default)]">
                  {filtered.map((f) => {
                    const active = f.remediation && ["proposed", "approved", "dispatched", "applied", "verify_pending"].includes(f.remediation.status);
                    return (
                      <tr key={f.findingId} className="align-top">
                        <td className="px-3 py-2">{sevChip(f.status)}</td>
                        <td className="px-3 py-2">
                          <span className="mono text-text-muted">{f.checkId}</span>
                          <div className="text-text-secondary">{f.title || "check reported a weakness"}</div>
                          {f.suggestion && f.suggestion !== "-" ? <div className="text-2xs text-text-muted mt-0.5">{f.suggestion}</div> : null}
                        </td>
                        <td className="px-3 py-2">
                          <Link href={`/devices/${f.deviceId}`} className="text-accent hover:underline">{f.hostname}</Link>
                          <div className="text-2xs text-text-muted">{timeAgo(f.auditedAt)}</div>
                        </td>
                        <td className="px-3 py-2 mono text-2xs text-text-muted">{f.cisId || "â€”"}</td>
                        <td className="px-3 py-2">
                          <div className="flex flex-col gap-1 items-start">
                            {remChip(f.remediation?.status || null)}
                            {f.remediation?.status === "verified" ? (
                              <span className="text-2xs text-[var(--success)]">check passed on the next audit</span>
                            ) : null}
                            {f.remediation?.status === "verify_pending" ? (
                              <span className="text-2xs text-text-muted">waiting for the next audit to confirm</span>
                            ) : null}
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          {canAct ? (
                            <div className="flex gap-1.5 justify-end flex-wrap">
                              {!f.remediation && f.catalogued ? (
                                <Button size="sm" variant="secondary" disabled={busy === `rem:${f.deviceId}:${f.checkId}`}
                                  onClick={() => proposeRemediation(f.deviceId, f.checkId)}>
                                  {busy === `rem:${f.deviceId}:${f.checkId}` ? "..." : "Remediate"}
                                </Button>
                              ) : null}
                              {f.remediation?.status === "proposed" ? (
                                <>
                                  <Button size="sm" variant="secondary" disabled={busy === `appr:${f.remediation.id}`}
                                    onClick={() => approve(f.remediation.id)}>
                                    {busy === `appr:${f.remediation.id}` ? "..." : "Approve"}
                                  </Button>
                                  <Button size="sm" variant="secondary" disabled={busy === `rej:${f.remediation.id}`}
                                    onClick={() => reject(f.remediation.id)}>
                                    {busy === `rej:${f.remediation.id}` ? "..." : "Reject"}
                                  </Button>
                                </>
                              ) : null}
                              {!f.catalogued && !f.remediation ? (
                                <span className="text-2xs text-text-muted">not in catalog</span>
                              ) : null}
                            </div>
                          ) : (
                            <span className="text-2xs text-text-muted">read-only</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </ScrollShadow>
          )}
        </Card>
      </Content>
    </Shell>
  );
}
