"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Skeleton, EmptyState, Button } from "../../components/ui";
import { Pager } from "../../components/pager";
import { EnrollWizard } from "../../components/enroll-wizard";
import { DeleteDeviceButton } from "../../components/delete-device";
import { useRole } from "../../components/rbac";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function DevicesPage() {
  const { can } = useRole();
  const canDelete = can("delete_device");
  const [devices, setDevices] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(12);
  const [showEnroll, setShowEnroll] = useState(false);
  // Deep links from dashboard OS-mix donut / tier bars: /devices?os=Linux&tier=T4
  const [osFilter, setOsFilter] = useState("");
  const [tierFilter, setTierFilter] = useState("");
  useEffect(() => {
    try {
      const p = new URLSearchParams(window.location.search);
      setOsFilter(p.get("os") || "");
      setTierFilter(p.get("tier") || "");
    } catch {}
  }, []);
  function refresh() {
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    fetch(`${API}/devices`, { headers: t ? { Authorization: `Bearer ${t}` } : {} })
      .then(r => r.json()).then(d => { setDevices(d.devices || []); setLoading(false); }).catch(() => setLoading(false));
  }
  useEffect(() => {
    refresh();
  }, []);

  const osMatches = (d: any) => {
    if (!osFilter) return true;
    const os = String(d?.os || "").toLowerCase();
    const want = osFilter.toLowerCase();
    if (want === "linux") return os.includes("lin") || os.includes("ubuntu") || os.includes("debian");
    if (want === "windows") return os.includes("win");
    return want === "other" ? !(os.includes("lin") || os.includes("win")) : os.includes(want);
  };
  const filtered = devices.filter(d => osMatches(d) && (!tierFilter || `T${d.criticality}` === tierFilter));
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const paged = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  return (
    <Shell active="/devices">
      <PageHeader title="Devices" subtitle="Managed hosts running the VMR agent"
        actions={<Button variant="secondary" onClick={() => setShowEnroll(s => !s)}>{showEnroll ? "Hide enrollment" : "＋ Enroll new host"}</Button>} />
      <Content>
        {showEnroll && (
          <Card title="Enroll new host" subtitle="Pick the server address the new agent can reach, then run one command on it">
            <EnrollWizard compact />
          </Card>
        )}
        {loading ? <div className="space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-12" />)}</div>
        : devices.length === 0 ? (
          <Card><EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
            title="No devices" description="Install the VMR agent on your hosts. Use the enrollment wizard on the dashboard to get started."
            action={<Link href="/"><Button variant="primary">Go to enrollment wizard</Button></Link>} /></Card>
        ) : (
          <>
          {(osFilter || tierFilter) && (
            <div className="flex items-center gap-2 mono text-xs mb-2">
              <span className="text-text-muted">Filtered by:</span>
              {osFilter && <button onClick={() => setOsFilter("")} className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2 py-0.5 text-text-primary hover:border-vermilion" title="Clear OS filter">{osFilter} ✕</button>}
              {tierFilter && <button onClick={() => setTierFilter("")} className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2 py-0.5 text-text-primary hover:border-vermilion" title="Clear tier filter">{tierFilter} ✕</button>}
              <span className="text-text-muted">{filtered.length} of {devices.length} hosts</span>
            </div>
          )}
          <Card padding="p-0">
            <div className="overflow-auto">
              <table className="data-table">
                <thead><tr><th>Status</th><th>Hostname</th><th>OS</th><th>Group</th><th>Tier</th><th>Certificate</th><th>Last seen</th>{canDelete && <th>Actions</th>}</tr></thead>
                <tbody>
                  {paged.map((d: any) => (
                    <tr key={d.id}>
                      <td>{d.online ? <Badge variant="success">ONLINE</Badge> : <Badge variant="danger">OFFLINE</Badge>}</td>
                      <td><Link href={`/devices/${d.id}`} className="text-accent hover:underline mono font-medium">{d.hostname}</Link></td>
                      <td className="text-text-secondary">{d.os} {d.osVersion}</td>
                      <td><Badge variant="neutral">{d.group}</Badge></td>
                      <td>{d.criticality >= 4 ? <Badge variant="danger">T{d.criticality}</Badge> : <Badge variant="neutral">T{d.criticality}</Badge>}</td>
                      <td>{d.certFingerprint ? <Badge variant="success">✓ {String(d.certFingerprint).slice(0, 12)}…</Badge> : <span className="text-text-muted text-2xs">none</span>}</td>
                      <td className="text-text-muted text-2xs">{d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "—"}</td>
                      {canDelete && (
                        <td>
                          <DeleteDeviceButton deviceId={d.id} hostname={d.hostname} online={d.online} compact onDeleted={refresh} />
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="border-t border-[var(--border-default)] p-3">
              <Pager
                page={safePage}
                totalPages={totalPages}
                pageSize={pageSize}
                pageSizes={[12, 25, 50]}
                total={filtered.length}
                onPage={(p) => setPage(p)}
                onPageSize={(s) => { setPageSize(s); setPage(1); }}
              />
            </div>
          </Card>
          </>
        )}
      </Content>
    </Shell>
  );
}
