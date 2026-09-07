"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Alert, Chip, Label, SearchField, Table, Tooltip } from "@heroui/react";
import { prettyOs } from "../../components/format";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Skeleton, EmptyState, Button } from "../../components/ui";

import { Pager } from "../../components/pager";
import { EnrollWizard } from "../../components/enroll-wizard";
import { DeleteDeviceButton } from "../../components/delete-device";
import { useRole } from "../../components/rbac";
import { RefreshCw, UserPlus, X } from "lucide-react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <Alert status="danger">
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Description className="mono text-xs">{message}</Alert.Description>
        <div className="pt-1"><Button variant="secondary" onClick={onRetry}>Retry</Button></div>
      </Alert.Content>
    </Alert>
  );
}

function normalizeTier(raw: string): string {
  const v = raw.trim().toUpperCase();
  if (/^[1-5]$/.test(v)) return `T${v}`;
  if (/^T[1-5]$/.test(v)) return v;
  return raw;
}

export default function DevicesPage() {
  const { can } = useRole();
  const canDelete = can("delete_device");
  const [devices, setDevices] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(12);
  const [showEnroll, setShowEnroll] = useState(false);
  const [search, setSearch] = useState("");
  const [loadError, setLoadError] = useState("");
  // Deep links from dashboard OS-mix donut / tier bars: /devices?os=Linux&tier=T4
  const [osFilter, setOsFilter] = useState("");
  const [tierFilter, setTierFilter] = useState("");
  useEffect(() => {
    try {
      const p = new URLSearchParams(window.location.search);
      setOsFilter(p.get("os") || "");
      setTierFilter(normalizeTier(p.get("tier") || ""));
    } catch {}
  }, []);
  function refresh(manual = false) {
    setLoadError("");
    if (manual) setRefreshing(true);
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    fetch(`${API}/devices`, { headers: t ? { Authorization: `Bearer ${t}` } : {} })
      .then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then(d => { setDevices(d.devices || []); setLoading(false); })
      .catch(() => { setLoadError("Failed to load hosts. Check the API and retry."); setLoading(false); })
      .finally(() => setRefreshing(false));
  }
  useEffect(() => {
    refresh();
  }, []);

  // reset to page 1 whenever filters change
  useEffect(() => {
    setPage(1);
  }, [osFilter, tierFilter, search]);

  const osMatches = (d: any) => {
    if (!osFilter) return true;
    const os = String(d?.os || "").toLowerCase();
    const want = osFilter.toLowerCase();
    if (want === "linux") return os.includes("lin") || os.includes("ubuntu") || os.includes("debian");
    if (want === "windows") return os.includes("win");
    return want === "other" ? !(os.includes("lin") || os.includes("win")) : os.includes(want);
  };
  const filtered = devices.filter(d =>
    osMatches(d) &&
    (!tierFilter || normalizeTier(`T${d.criticality}`) === normalizeTier(tierFilter) || `T${d.criticality}` === tierFilter) &&
    (!search.trim() || String(d?.hostname || "").toLowerCase().includes(search.trim().toLowerCase()))
  );
  const hasFilters = Boolean(osFilter || tierFilter || search.trim());
  function clearFilters() { setOsFilter(""); setTierFilter(""); setSearch(""); }
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const paged = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  return (
    <Shell active="/devices">
      <PageHeader title="Devices" subtitle="Managed hosts running the VMR agent" />
      <Content>
        {showEnroll && (
          <Card title="Enroll new host" subtitle="Pick the server address the new agent can reach, then run one command on it">
            <EnrollWizard compact />
          </Card>
        )}
        {loading ? <div className="space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-12" />)}</div>
        : (loadError && devices.length === 0) ? (
          <ErrorState message={loadError} onRetry={() => { setLoading(true); refresh(); }} />
        ) : devices.length === 0 ? (
          <Card><EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
            title="No devices" description="Install the VMR agent on your hosts. Use the enrollment wizard on the dashboard to get started."
            action={<Link href="/"><Button variant="primary">Go to enrollment wizard</Button></Link>} /></Card>
        ) : (
          <>
          <Card padding="p-3"
            title="Hosts"
            actions={
              <div className="flex items-center gap-2">
                <Button variant="secondary" size="sm" loading={refreshing} onClick={() => refresh(true)}><RefreshCw size={14} className="shrink-0" />Refresh</Button>
                <Button variant="primary" size="sm" onClick={() => setShowEnroll(s => !s)}>{showEnroll ? <><X size={14} className="shrink-0" />Hide enrollment</> : <><UserPlus size={14} className="shrink-0" />Enroll new host</>}</Button>
              </div>
            }
          >
            <div className="vmr-filter-row flex flex-wrap gap-4 items-end">
              <div className="flex-1 min-w-[180px]">
                <SearchField value={search} onChange={setSearch} name="search">
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search hostname</Label>
                  <SearchField.Group>
                    <SearchField.SearchIcon />
                    <SearchField.Input placeholder="Filter by hostname…" className="mono text-xs" />
                    <SearchField.ClearButton />
                  </SearchField.Group>
                </SearchField>
              </div>
              {(osFilter || tierFilter) && (
                <div className="flex items-center gap-2 mono text-xs">
                  <span className="text-text-muted">Filtered by:</span>
                  {osFilter && <Tooltip><Tooltip.Trigger><Button variant="ghost" size="sm" className="h-6 rounded px-2 py-0.5 bg-[var(--bg-code)] border border-[var(--border-default)] text-text-primary hover:border-vermilion" onClick={() => setOsFilter("")}>{osFilter} ✕</Button></Tooltip.Trigger><Tooltip.Content>Clear OS filter</Tooltip.Content></Tooltip>}
                  {tierFilter && <Tooltip><Tooltip.Trigger><Button variant="ghost" size="sm" className="h-6 rounded px-2 py-0.5 bg-[var(--bg-code)] border border-[var(--border-default)] text-text-primary hover:border-vermilion" onClick={() => setTierFilter("")}>{tierFilter} ✕</Button></Tooltip.Trigger><Tooltip.Content>Clear tier filter</Tooltip.Content></Tooltip>}
                  <span className="text-text-muted">{filtered.length} of {devices.length} hosts</span>
                </div>
              )}
            </div>
          </Card>
          {filtered.length === 0 ? (
            <Card><EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
              title="No hosts match"
              description={hasFilters ? "No hosts match the current filters." : "No hosts to show."}
              action={hasFilters ? <Button variant="secondary" onClick={clearFilters}><X size={12} className="shrink-0" />Clear filters</Button> : undefined} /></Card>
          ) : (
          <Card padding="p-0">
            <Table variant="secondary">
              <Table.ScrollContainer>
                <Table.Content aria-label="Devices" className="min-w-[900px]">
                  <Table.Header>
                    <Table.Column>Status</Table.Column>
                    <Table.Column isRowHeader>Hostname</Table.Column>
                    <Table.Column>OS</Table.Column>
                    <Table.Column>Group</Table.Column>
                    <Table.Column>Tier</Table.Column>
                    <Table.Column>Certificate</Table.Column>
                    <Table.Column>Last seen</Table.Column>
                    {canDelete && <Table.Column>Actions</Table.Column>}
                  </Table.Header>
                  <Table.Body>
                    {paged.map((d: any) => (
                      <Table.Row key={d.id} id={d.id}>
                        <Table.Cell>{d.online ? <Chip color="success" variant="soft" size="sm">Online</Chip> : <Chip color="danger" variant="soft" size="sm">Offline</Chip>}</Table.Cell>
                        <Table.Cell><Link href={`/devices/${d.id}`} className="text-accent hover:underline mono font-medium whitespace-nowrap">{d.hostname}</Link></Table.Cell>
                        <Table.Cell><span className="text-text-secondary">{prettyOs(d.os, d.osVersion)}</span></Table.Cell>
                        <Table.Cell>{d.group && d.group !== "default" ? <Chip color="default" variant="soft" size="sm">{d.group}</Chip> : <span className="mono text-2xs text-text-muted">{d.group || "—"}</span>}</Table.Cell>
                        <Table.Cell>{d.criticality >= 4 ? <Chip color="danger" variant="soft" size="sm">T{d.criticality}</Chip> : <Chip color="default" variant="soft" size="sm">T{d.criticality}</Chip>}</Table.Cell>
                        <Table.Cell>{d.certFingerprint ? <Chip color="success" variant="soft" size="sm">✓ {String(d.certFingerprint).slice(0, 12)}…</Chip> : <span className="text-text-muted text-2xs">none</span>}</Table.Cell>
                        <Table.Cell><span className="text-text-muted text-2xs whitespace-nowrap">{d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "—"}</span></Table.Cell>
                        {canDelete && (
                          <Table.Cell>
                            <DeleteDeviceButton deviceId={d.id} hostname={d.hostname} online={d.online} compact onDeleted={() => refresh()} />
                          </Table.Cell>
                        )}
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
              </Table.ScrollContainer>
              <Table.Footer>
                <div className="flex-1 border-t border-[var(--border-default)] p-3">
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
              </Table.Footer>
            </Table>
          </Card>
          )}
          </>
        )}
      </Content>
    </Shell>
  );
}
