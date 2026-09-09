"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { RefreshCw, RotateCcw } from "lucide-react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, EmptyState, RefreshButton } from "../../components/ui";
import { humanStatus } from "../../components/format";
import { Alert, Chip, ScrollShadow, Skeleton, Table } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const SCANS_COLS_KEY = "vmr-cols:scans:history";
function loadColWidths(): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(SCANS_COLS_KEY) : null;
    if (raw) {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const out: Record<string, number> = {};
      for (const k of Object.keys(parsed)) {
        const v = parsed[k];
        if (typeof v === "number" && Number.isFinite(v)) out[k] = v;
      }
      return out;
    }
  } catch {}
  return {};
}
function saveColWidths(widths: ReadonlyMap<unknown, unknown>) {
  try {
    const out: Record<string, number> = {};
    widths.forEach((v, k) => {
      const n = typeof v === "number" ? v : Number(v);
      if (Number.isFinite(n)) out[String(k)] = n;
    });
    window.localStorage.setItem(SCANS_COLS_KEY, JSON.stringify(out));
  } catch {}
}

// Numeric/date-aware cell comparator: numbers numerically, ISO dates by time,
// everything else with localeCompare.
function compareCells(a: unknown, b: unknown): number {
  if (a == null && b == null) return 0;
  if (a == null) return -1;
  if (b == null) return 1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  const sa = String(a);
  const sb = String(b);
  const ta = Date.parse(sa);
  const tb = Date.parse(sb);
  if (!Number.isNaN(ta) && !Number.isNaN(tb)) return ta - tb;
  return sa.localeCompare(sb);
}

export default function ScansPage() {
  const [scans, setScans] = useState<any[]>([]);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState("");
  const [deviceMap, setDeviceMap] = useState<Record<string, string>>({});
  const [refreshing, setRefreshing] = useState(false);
  const [colWidths] = useState<Record<string, number>>(loadColWidths);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }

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

  const scanSortGetters: Record<string, (s: any) => unknown> = {
    device: (s: any) => {
      const deviceId = s.deviceId || s.device || "";
      return deviceId ? deviceMap[deviceId] || deviceId : "";
    },
    status: (s: any) => s.status,
    started: (s: any) => s.startedAt ?? s.started ?? s.createdAt,
  };
  const scanSortGetter = sortDescriptor ? scanSortGetters[String(sortDescriptor.column)] : undefined;
  const scanSortDir = sortDescriptor?.direction;
  const sortedScans = scanSortGetter && scanSortDir
    ? [...scans].sort((a, b) => {
        const c = compareCells(scanSortGetter(a), scanSortGetter(b));
        return scanSortDir === "descending" ? -c : c;
      })
    : scans;

  return (
    <Shell active="/scans">
      <PageHeader title="Scans" subtitle="Scan history — agent marks completed on next heartbeat" />
      <Content>
        <Card padding="p-0" actions={<RefreshButton loading={refreshing} onClick={() => loadScans(true)} />}>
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
            <Table>
              <Table.ScrollContainer>
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Scan history" className="min-w-[560px]" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header className="sticky top-0 z-10 bg-surface">
                    <Table.Column isRowHeader id="device" allowsSorting defaultWidth={colWidths.device ?? 170} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Device</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="status" allowsSorting defaultWidth={colWidths.status ?? 130} minWidth={100}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="hash" defaultWidth={colWidths.hash ?? 170} minWidth={120}>
                      Hash
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="started" allowsSorting defaultWidth={colWidths.started ?? 190} minWidth={140}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Started</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {sortedScans.slice(0, 10).map((s: any) => {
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
                </Table.ResizableContainer>
              </Table.ScrollContainer>
            </Table>
          </ScrollShadow>
          )}
        </Card>
      </Content>
    </Shell>
  );
}
