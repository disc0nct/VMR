"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { RefreshCw, RotateCcw } from "lucide-react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, EmptyState } from "../../components/ui";
import { humanStatus } from "../../components/format";
import { Alert, Chip, ScrollShadow, Skeleton, Table } from "@heroui/react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function ScansPage() {
  const [scans, setScans] = useState<any[]>([]);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState("");
  const [deviceMap, setDeviceMap] = useState<Record<string, string>>({});
  const [refreshing, setRefreshing] = useState(false);

  function loadScans(manual = false) {
    if (manual) setRefreshing(true);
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
    }).catch(() => setScansError("Cannot reach API")).finally(() => { setScansLoading(false); setRefreshing(false); });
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
      <PageHeader title="Scans" subtitle="Scan history — agent marks completed on next heartbeat" />
      <Content>
        <Card padding="p-0" actions={<Button variant="secondary" size="sm" loading={refreshing} onClick={() => loadScans(true)}><RefreshCw size={14} className="shrink-0" />Refresh</Button>}>
          {scansLoading ? <div className="p-4 space-y-2">{[...Array(3)].map((_, i) => <Skeleton key={i} />)}</div>
          : scansError ? (
            <div className="p-4">
              <Alert status="danger">
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Description className="text-xs">{scansError}</Alert.Description>
                  <div className="pt-1"><Button variant="secondary" onClick={() => loadScans()}><RotateCcw size={14} className="shrink-0" />Retry</Button></div>
                </Alert.Content>
              </Alert>
            </div>
          )
          : scans.length === 0 ? <EmptyState title="No scans yet" description="Scan history appears here after agents complete their first scan cycle." />
          : (
          <ScrollShadow className="max-h-[300px]">
            <Table variant="secondary">
              <Table.ScrollContainer>
                <Table.Content aria-label="Scan history" className="min-w-[560px]">
                  <Table.Header className="sticky top-0 z-10 bg-surface">
                    <Table.Column isRowHeader>Device</Table.Column>
                    <Table.Column>Status</Table.Column>
                    <Table.Column>Hash</Table.Column>
                    <Table.Column>Started</Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {scans.slice(0, 10).map((s: any) => {
                      const hash = s.reportHash ?? s.hash ?? null;
                      const started = s.startedAt ?? s.started ?? s.createdAt ?? null;
                      const deviceId = s.deviceId || s.device || "";
                      const hostname = deviceId ? deviceMap[deviceId] : "";
                      return (
                      <Table.Row key={s.id || `${s.deviceId}-${started}`}>
                        <Table.Cell className="mono text-text-primary">
                          {hostname && deviceId ? (
                            <Link href={`/devices/${deviceId}`} className="text-accent hover:underline">{hostname}</Link>
                          ) : deviceId ? (
                            String(deviceId).slice(-8)
                          ) : (
                            "—"
                          )}
                        </Table.Cell>
                        <Table.Cell>
                          <Chip color={s.status === "completed" ? "success" : s.status === "failed" ? "danger" : "default"} variant="soft" size="sm">{s.status ? humanStatus(s.status) : "—"}</Chip>
                        </Table.Cell>
                        <Table.Cell>
                          <span className="mono text-2xs text-text-muted truncate max-w-[160px] inline-block align-middle" title={hash || ""}>{hash ? `${String(hash).slice(0, 24)}…` : "—"}</span>
                        </Table.Cell>
                        <Table.Cell><span className="mono text-2xs text-text-muted">{started ? new Date(started).toLocaleString() : "—"}</span></Table.Cell>
                      </Table.Row>
                      ); })}
                  </Table.Body>
                </Table.Content>
              </Table.ScrollContainer>
            </Table>
          </ScrollShadow>
          )}
        </Card>
      </Content>
    </Shell>
  );
}
