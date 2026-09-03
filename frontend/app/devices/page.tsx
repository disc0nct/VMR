"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Skeleton, EmptyState, Button } from "../../components/ui";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function DevicesPage() {
  const [devices, setDevices] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    fetch(`${API}/devices`).then(r => r.json()).then(d => { setDevices(d.devices || []); setLoading(false); }).catch(() => setLoading(false));
  }, []);

  return (
    <Shell active="/devices">
      <PageHeader title="Devices" subtitle="Managed hosts running the VMR agent" />
      <Content>
        {loading ? <div className="space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-12" />)}</div>
        : devices.length === 0 ? (
          <Card><EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
            title="No devices" description="Install the VMR agent on your hosts. Use the enrollment wizard on the dashboard to get started."
            action={<Link href="/"><Button variant="primary">Go to enrollment wizard</Button></Link>} /></Card>
        ) : (
          <Card padding="p-0">
            <div className="overflow-auto">
              <table className="data-table">
                <thead><tr><th>Hostname</th><th>OS</th><th>Group</th><th>Tier</th><th>Certificate</th><th>Last seen</th></tr></thead>
                <tbody>
                  {devices.map((d: any) => (
                    <tr key={d.id}>
                      <td><Link href={`/devices/${d.id}`} className="text-accent hover:underline mono font-medium">{d.hostname}</Link></td>
                      <td className="text-text-secondary">{d.os} {d.osVersion}</td>
                      <td><Badge variant="neutral">{d.group}</Badge></td>
                      <td>{d.criticality >= 4 ? <Badge variant="danger">T{d.criticality}</Badge> : <Badge variant="neutral">T{d.criticality}</Badge>}</td>
                      <td>{d.certFingerprint ? <Badge variant="success">✓ {String(d.certFingerprint).slice(0, 12)}…</Badge> : <span className="text-text-muted text-2xs">none</span>}</td>
                      <td className="text-text-muted text-2xs">{d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </Content>
    </Shell>
  );
}
