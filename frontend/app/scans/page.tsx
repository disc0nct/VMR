"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function ScansPage() {
  const [scans, setScans] = useState<any[]>([]);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState("");
  const [deviceMap, setDeviceMap] = useState<Record<string, string>>({});

  function loadScans() {
    setScansLoading(true);
    setScansError("");
    const t = localStorage.getItem("vmr_token");
    // GET /scans → { scans: [{ id, deviceId, status, startedAt, finishedAt, reportHash }] }
    // r.ok check: a 401/500 body must not resolve as an empty scan history.
    fetch(`${API}/scans`, { headers: t ? { Authorization: `Bearer ${t}` } : {} }).then(r => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    }).then(d => {
      const list = d.scans || d.logs || [];
      setScans(Array.isArray(list) ? list : []);
    }).catch(() => setScansError("Cannot reach API")).finally(() => setScansLoading(false));
  }

  function loadDevices() {
    const t = localStorage.getItem("vmr_token");
    fetch(`${API}/devices`, { headers: t ? { Authorization: `Bearer ${t}` } : {} }).then(r => r.json()).then(d => {
      const list = d.devices || [];
      const map: Record<string, string> = {};
      if (Array.isArray(list)) {
        for (const dev of list) {
          if (dev?.id) map[dev.id] = dev.hostname || "";
        }
      }
      setDeviceMap(map);
    }).catch(() => {});
  }

  useEffect(() => {
    loadScans();
    loadDevices();
  }, []);

  return (
    <Shell active="/scans">
      <PageHeader title="Scans" />
      <Content>
        <Card title="Scan history" subtitle="Agent marks completed on next heartbeat" padding="p-0"
          actions={<Button variant="ghost" onClick={loadScans}>Refresh</Button>}>
          {scansLoading ? <div className="p-4 space-y-2">{[...Array(3)].map((_, i) => <Skeleton key={i} />)}</div>
          : scansError ? <div className="p-4 text-center space-y-2"><div className="text-xs text-danger">{scansError}</div><Button variant="secondary" onClick={loadScans}>Retry</Button></div>
          : scans.length === 0 ? <EmptyState title="No scans yet" description="Scan history appears here after agents complete their first scan cycle." />
          : (
          <div className="overflow-auto max-h-[300px]">
            <table className="data-table">
              <thead><tr><th>Device</th><th>Status</th><th>Hash</th><th>Started</th></tr></thead>
              <tbody>
                {scans.slice(0, 10).map((s: any) => {
                  const hash = s.reportHash ?? s.hash ?? null;
                  const started = s.startedAt ?? s.started ?? s.createdAt ?? null;
                  const deviceId = s.deviceId || s.device || "";
                  const hostname = deviceId ? deviceMap[deviceId] : "";
                  return (
                  <tr key={s.id || `${s.deviceId}-${started}`}>
                    <td className="mono text-text-primary">
                      {hostname && deviceId ? (
                        <Link href={`/devices/${deviceId}`} className="text-accent hover:underline">{hostname}</Link>
                      ) : deviceId ? (
                        String(deviceId).slice(-8)
                      ) : (
                        "—"
                      )}
                    </td>
                    <td><Badge variant={s.status === "completed" ? "success" : s.status === "failed" ? "danger" : "neutral"}>{s.status || "—"}</Badge></td>
                    <td className="mono text-2xs text-text-muted truncate max-w-[160px]" title={hash || ""}>{hash ? `${String(hash).slice(0, 24)}…` : "—"}</td>
                    <td className="mono text-2xs text-text-muted">{started ? new Date(started).toLocaleString() : "—"}</td>
                  </tr>
                  ); })}
              </tbody>
            </table>
          </div>
          )}
        </Card>
      </Content>
    </Shell>
  );
}
