"use client";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Chip, Label, SearchField, Table, Tooltip } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { prettyOs, parseDevicesParams } from "../../components/format";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Skeleton, EmptyState, Button, ErrorState, RefreshButton } from "../../components/ui";

import { Pager } from "../../components/pager";
import { EnrollWizard } from "../../components/enroll-wizard";
import { DeleteDeviceButton } from "../../components/delete-device";
import { useRole } from "../../components/rbac";
import { UserPlus, X } from "lucide-react";
import { fetchApi } from "../../components/api";

function normalizeTier(raw: string): string {
  const v = raw.trim().toUpperCase();
  if (/^[1-5]$/.test(v)) return `T${v}`;
  if (/^T[1-5]$/.test(v)) return v;
  return raw;
}

// Module-level (stable identity): applies ?q&status&os&tier on mount AND on
// same-route query changes — the findings page ?deviceId= pattern. Must live
// outside the page component — a nested component would remount every render
// and stomp user edits.
// EXPORTED as a test seam, for the same reason `lib/filter-query.ts` exports
// `QueryParamsReader` and `app/settings/page.tsx` exports `Toggle`: the repo's
// React-hooks host runs the page under test plus exactly ONE declared seam
// component, because it cannot mount children. Two separate claims are riding on
// this one export, and both were argued independently:
//
//   1. The filter chips are otherwise unreachable from a test - the page never
//      learns it was filtered, draws no chip, and an assertion about the chip's
//      composition would be **vacuously green**.
//   2. This page has no visible filter control at all, so the "N of M hosts"
//      count is reachable ONLY through a deep link. Without the seam a test
//      cannot run this component and therefore **cannot observe the server total
//      whatsoever** - the alternative would have been deleting the assertion,
//      which `AGENTS.md` forbids.
export function QueryReader({ onParams }: { onParams: (p: URLSearchParams) => void }) {
  const sp = useSearchParams();
  useEffect(() => { onParams(sp); }, [sp, onParams]);
  return null;
}

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const DEVICES_COLS_KEY = "vmr-cols:devices:list:v2";
function loadColWidths(): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(DEVICES_COLS_KEY) : null;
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
    window.localStorage.setItem(DEVICES_COLS_KEY, JSON.stringify(out));
  } catch {}
}

// Inventory staleness uses ONLY already-returned fields (heartbeatAgeSeconds,
// lastHeartbeat, lastSeen). Stale when heartbeat > 120s or last contact > 5 min.
function staleMessageFor(d: any): string | null {
  const hbAge = typeof d?.heartbeatAgeSeconds === "number" && Number.isFinite(d.heartbeatAgeSeconds)
    ? d.heartbeatAgeSeconds
    : null;
  if (hbAge != null && hbAge > 120) return `Inventory stale - last heartbeat ${hbAge}s ago, rescan`;
  const last = d?.lastHeartbeat || d?.lastSeen || null;
  const t = last ? new Date(last).getTime() : NaN;
  if (Number.isFinite(t) && Date.now() - t > 5 * 60 * 1000) {
    const secs = Math.round((Date.now() - t) / 1000);
    return `Inventory stale - last heartbeat ${secs}s ago, rescan`;
  }
  return null;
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

export default function DevicesPage() {
  const { can } = useRole();
  const canDelete = can("delete_device");
  const [devices, setDevices] = useState<any[]>([]);
  // Server total from the /devices envelope (pre-client-filter count). The
  // endpoint currently returns the full list + total (no server window yet);
  // null = envelope carried no total, fall back to the loaded length.
  const [serverTotal, setServerTotal] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(12);
  const [showEnroll, setShowEnroll] = useState(false);
  const [search, setSearch] = useState("");
  const [loadError, setLoadError] = useState("");
  // Search scroll lock: typing/clearing the search must not move the page
  // scrollbar or the inner table scroll (see findings page for the pattern).
  const scrollLock = useRef({ y: 0, until: 0, mainH: 0, inners: [] as { el: HTMLElement; top: number }[] });
  const lockScroll = () => {
    const main = document.querySelector('main');
    scrollLock.current = {
      y: main ? main.scrollTop : window.scrollY,
      until: Date.now() + 2500,
      mainH: main ? main.scrollHeight : 0,
      inners: Array.from(document.querySelectorAll('.table__scroll-container, .scroll-shadow, [class*="scroll-container"]'))
        .map((el) => ({ el: el as HTMLElement, top: (el as HTMLElement).scrollTop }))
        .filter((s) => s.top > 0),
    };
  };
  const [colWidths] = useState<Record<string, number>>(loadColWidths);  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }
  // Deep links from dashboard OS-mix donut / tier bars / findings queue:
  // /devices?q=wks&status=online&os=Linux&tier=T4 — applied on mount AND on
  // same-route query changes via QueryReader below (a mount-only
  // location.search read misses client-side navigation / back-forward).
  const [osFilter, setOsFilter] = useState("");
  const [tierFilter, setTierFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const applyParams = useCallback((p: URLSearchParams) => {
    const parsed = parseDevicesParams(p);
    // Set-if-present (never blank a filter the URL doesn't mention) so
    // unrelated same-route param changes don't wipe user edits; an explicit
    // empty ?q= still clears the search box.
    if (p.has("q")) setSearch((prev) => (prev === parsed.q ? prev : parsed.q));
    if (p.has("status")) setStatusFilter((prev) => (prev === parsed.status ? prev : parsed.status));
    if (p.get("os") != null && p.get("os") !== "") setOsFilter((prev) => (prev === parsed.os ? prev : parsed.os));
    if (p.get("tier") != null && p.get("tier") !== "") setTierFilter((prev) => (prev === parsed.tier ? prev : parsed.tier));
  }, []);
  // (QueryReader below, module-level, applies URL params incl. same-route navs.)
  // Server-side q (hostname/group/os — see inventory routes): debounced so
  // typing doesn't fan out a request per keystroke; empty string = all hosts.
  const [serverQ, setServerQ] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setServerQ(search.trim()), 350);
    return () => clearTimeout(t);
  }, [search]);
  // Scroll lock restore - placed AFTER serverQ's declaration. While the
  // search window is active, EVERY render restores window scroll + the inner
  // table scroll positions (results arriving must not move anything).
  useLayoutEffect(() => {
    const main = document.querySelector('main');
    if (!main) return;
    if (Date.now() > scrollLock.current.until) {
      if (main.style.minHeight) main.style.minHeight = '';
      return;
    }
    // Freeze the scrollable height so the browser cannot clamp the saved
    // scroll position when the filtered result set is shorter (the actual
    // cause of the scrollbar jumping during searches).
    if (scrollLock.current.mainH) main.style.minHeight = scrollLock.current.mainH + 'px';
    main.scrollTop = scrollLock.current.y;
    for (const s of scrollLock.current.inners) {
      if (s.el.isConnected) s.el.scrollTop = s.top;
    }
    const t = setTimeout(() => { main.style.minHeight = ''; }, 2600);
    return () => clearTimeout(t);
  });
  // Keep the URL ?q= in sync with the search box (findings ?deviceId= mirrors
  // URL→box; devices also writes box→URL so deep-links stay shareable).
  // replaceState doesn't notify useSearchParams — no apply loop.
  const syncQRef = useRef(false);
  useEffect(() => {
    if (!syncQRef.current) { syncQRef.current = true; return; }
    try {
      const url = new URL(window.location.href);
      const cur = url.searchParams.get("q") ?? "";
      if (cur === serverQ) return;
      if (serverQ) url.searchParams.set("q", serverQ);
      else url.searchParams.delete("q");
      window.history.replaceState(null, "", url.toString());
    } catch {}
  }, [serverQ]);
  function refresh(manual = false) {
    setLoadError("");
    if (manual) setRefreshing(true);
    // Server paging params (scans-page pattern): q + limit/offset. The
    // devices endpoint currently ignores limit/offset and returns the full
    // q-filtered list + `total`, so the table below filters, sorts, and
    // slices CLIENT-side and page turns do NOT refetch (effect deps stay
    // [serverQ]).
    // CONTRACT if the backend ever windows this endpoint: this page MUST
    // change with it — refetch on page/pageSize AND drop the client slice
    // (detectable: total > devices.length means rows ARE the page). Until
    // then the params below are forwarded inertly.
    const params = new URLSearchParams();
    if (serverQ) params.set("q", serverQ);
    params.set("limit", String(pageSize));
    params.set("offset", String((page - 1) * pageSize));
    fetchApi(`/devices?${params}`)
      .then(d => {
        // Anti-flicker: refetches return the same list in a NEW array
        // (clearing the search, refresh button) - skipping identical data
        // keeps the table from re-rendering/flashing for no reason.
        const next = JSON.stringify(d.devices || []);
        setDevices(prev => (JSON.stringify(prev) === next ? prev : (d.devices || [])));
        setServerTotal(typeof d.total === "number" && Number.isFinite(d.total) ? d.total : null);
        setLoading(false);
      })
      .catch(() => { setLoadError("Failed to load hosts. Check the API and retry."); setLoading(false); })
      .finally(() => setRefreshing(false));
  }
  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serverQ]);

  // reset to page 1 whenever filters change
  useEffect(() => {
    setPage(1);
  }, [osFilter, tierFilter, statusFilter, search]);

  const statusMatches = (d: any) => {
    if (!statusFilter) return true;
    if (statusFilter === "online") return !!d.online;
    if (statusFilter === "offline") return !d.online;
    return true;
  };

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
    statusMatches(d) &&
    (!tierFilter || normalizeTier(`T${d.criticality}`) === normalizeTier(tierFilter) || `T${d.criticality}` === tierFilter)
    // No hostname re-filtering here: the debounced server `q` already matched
    // hostname/group/os, and client-side narrowing would hide server hits
    // (e.g. group/OS matches whose hostname lacks the query text).
  );
  const hasFilters = Boolean(osFilter || tierFilter || statusFilter || search.trim());
  function clearFilters() { lockScroll(); setOsFilter(""); setTierFilter(""); setStatusFilter(""); setSearch(""); }
  const deviceSortGetters: Record<string, (d: any) => unknown> = {
    status: (d: any) => (d.online ? 1 : 0),
    hostname: (d: any) => d.hostname,
    os: (d: any) => d.os,
    lastSeen: (d: any) => d.lastSeen,
  };
  const sortGetter = sortDescriptor ? deviceSortGetters[String(sortDescriptor.column)] : undefined;
  const sortDir = sortDescriptor?.direction;
  const sorted = sortGetter && sortDir
    ? [...filtered].sort((a, b) => {
        const c = compareCells(sortGetter(a), sortGetter(b));
        return sortDir === "descending" ? -c : c;
      })
    : filtered;
  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const paged = sorted.slice((safePage - 1) * pageSize, safePage * pageSize);

  return (
    <Shell active="/devices">
      <PageHeader title="Devices" subtitle="Managed hosts running the VMR agent" />
      <Content>
        <Suspense fallback={null}>
          <QueryReader onParams={applyParams} />
        </Suspense>
        {showEnroll && (
          <Card title="Enroll new host" subtitle="Pick the server address the new agent can reach, then run one command on it">
            <EnrollWizard compact />
          </Card>
        )}
        {loading ? <div className="space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-12" />)}</div>
        : (loadError && devices.length === 0) ? (
          <ErrorState message={loadError} onRetry={() => { setLoading(true); refresh(); }} />
        ) : devices.length === 0 && !hasFilters ? (
          <Card><EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
            title="No devices" description="Install the VMR agent on your hosts. Use the enrollment wizard on the dashboard to get started."
            action={<Button variant="primary" onPress={() => setShowEnroll(true)}>Go to enrollment wizard</Button>} /></Card>
        ) : (
          <>
          <Card padding="p-3"
            title="Hosts"
            actions={
              <div className="flex items-center gap-2">
                <RefreshButton loading={refreshing} onClick={() => refresh(true)} />
                <Button variant="primary" size="sm" onClick={() => setShowEnroll(s => !s)}>{showEnroll ? <><X size={14} className="shrink-0" />Hide enrollment</> : <><UserPlus size={14} className="shrink-0" />Enroll new host</>}</Button>
              </div>
            }
          >
            <div className="vmr-filter-row flex flex-wrap gap-4 items-end">
              <div className="flex-1 min-w-[180px]">
                <SearchField value={search} onChange={(v: string) => { lockScroll(); setSearch(v || ""); }} name="search">
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search hosts</Label>
                  <SearchField.Group>
                    <SearchField.SearchIcon />
                    <SearchField.Input placeholder="Hostname, group, or OS…" className="mono text-xs" />
                    <SearchField.ClearButton />
                  </SearchField.Group>
                </SearchField>
              </div>
              {(osFilter || tierFilter || statusFilter) && (
                /* FE-010, rule 1: an ENABLED control goes STRAIGHT under
                   <Tooltip>. Each of these three was
                   `Tooltip.Trigger > Button`, and HeroUI's Trigger renders its
                   OWN div role="button" with a tabIndex — so every filter chip
                   was TWO focus stops and announced a button that pressed
                   Enter on nothing. The name also now says WHICH filter it
                   clears: three chips reading "linux ✕ / fleet ✕ / online ✕"
                   are indistinguishable to anyone reading the row aloud. */
                <div className="flex items-center gap-2 mono text-xs">
                  <span className="text-text-muted">Filtered by:</span>
                  {osFilter && <Tooltip><Button variant="ghost" size="sm" aria-label={`Clear the ${osFilter} OS filter`} className="h-6 rounded px-2 py-0.5 bg-[var(--bg-code)] border border-[var(--border-default)] text-text-primary hover:border-vermilion" onClick={() => setOsFilter("")}>{osFilter} ✕</Button><Tooltip.Content>Clear OS filter</Tooltip.Content></Tooltip>}
                  {tierFilter && <Tooltip><Button variant="ghost" size="sm" aria-label={`Clear the ${tierFilter} tier filter`} className="h-6 rounded px-2 py-0.5 bg-[var(--bg-code)] border border-[var(--border-default)] text-text-primary hover:border-vermilion" onClick={() => setTierFilter("")}>{tierFilter} ✕</Button><Tooltip.Content>Clear tier filter</Tooltip.Content></Tooltip>}
                  {statusFilter && <Tooltip><Button variant="ghost" size="sm" aria-label={`Clear the ${statusFilter} status filter`} className="h-6 rounded px-2 py-0.5 bg-[var(--bg-code)] border border-[var(--border-default)] text-text-primary hover:border-vermilion" onClick={() => setStatusFilter("")}>{statusFilter} ✕</Button><Tooltip.Content>Clear status filter (?status=online|offline)</Tooltip.Content></Tooltip>}
                  <span className="text-text-muted">{filtered.length} of {serverTotal ?? devices.length} hosts</span>
                </div>
              )}
            </div>
          </Card>
          {filtered.length === 0 ? (
            <Card><EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
              title="No hosts match"
              description={hasFilters ? "No hosts match the current filters." : "No hosts to show."}
              action={hasFilters ? <Button variant="secondary" onClick={clearFilters}><X size={12} className="shrink-0" />Clear search</Button> : undefined} /></Card>
          ) : (
          <Card padding="p-0">
            <Table>
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Devices" className="min-w-[900px]" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header>
                    <Table.Column id="status" allowsSorting defaultWidth={colWidths.status ?? "1fr"} minWidth={90}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column isRowHeader id="hostname" allowsSorting defaultWidth={colWidths.hostname ?? "1fr"} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Hostname</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="os" allowsSorting defaultWidth={colWidths.os ?? "1fr"} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>OS</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="group" defaultWidth={colWidths.group ?? "1fr"} minWidth={90}>
                      Group
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="tier" defaultWidth={colWidths.tier ?? "1fr"} minWidth={70}>
                      Tier
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="cert" defaultWidth={colWidths.cert ?? "1fr"} minWidth={100}>
                      Certificate
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="lastSeen" allowsSorting defaultWidth={colWidths.lastSeen ?? "1fr"} minWidth={140}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Last seen</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    {canDelete && <Table.Column>Actions</Table.Column>}
                  </Table.Header>
                  <Table.Body>
                    {paged.map((d: any) => (
                      <Table.Row key={d.id} id={d.id}>
                        <Table.Cell>
                          <div className="flex items-center gap-1.5 flex-wrap">
                            {d.online ? <Chip color="success" variant="soft" size="sm">Online</Chip> : <Chip color="danger" variant="soft" size="sm">Offline</Chip>}
                            {/* FE-010: these three are INFORMATIONAL, not
                                unavailable — nothing is disabled here. The defect
                                is that HeroUI's Tooltip.Trigger is focusable and
                                role="button" whether or not it is named, so all
                                three were blank tab stops: a keyboard user
                                reached "a button" and was told nothing about
                                which chip it was or why it was on screen. The
                                spans are removed too — the Trigger is already
                                the focus target, so a wrapper inside it was a
                                second, pointless box. */}
                            {d.provisionHealth && (
                              <Tooltip><Tooltip.Trigger aria-label={`Manager ${d.provisionHealth.kind} is failing to provision on this host`}><Chip color="warning" variant="soft" size="sm">Mgr {d.provisionHealth.kind} failing</Chip></Tooltip.Trigger><Tooltip.Content>Manager provisioning failed {d.provisionHealth.consecutiveFailures}x on this host (manager.provision_failed)</Tooltip.Content></Tooltip>
                            )}
                            {d.pendingReboot?.flag && (
                              <Tooltip><Tooltip.Trigger aria-label="Reboot pending: a remediation on this host needs a reboot to take effect"><Chip color="warning" variant="soft" size="sm">Reboot pending</Chip></Tooltip.Trigger><Tooltip.Content>A remediation needs a reboot to take effect{d.pendingReboot.since ? ` (since ${new Date(d.pendingReboot.since).toLocaleString()})` : ''} - open the device and use Reboot.</Tooltip.Content></Tooltip>
                            )}
                            {(() => {
                              const stale = staleMessageFor(d);
                              return stale ? (
                                <Tooltip><Tooltip.Trigger aria-label="Inventory is stale: this host has not been rescanned recently"><Chip color="warning" variant="soft" size="sm" className="whitespace-nowrap">Stale - rescan</Chip></Tooltip.Trigger><Tooltip.Content>{stale}</Tooltip.Content></Tooltip>
                              ) : null;
                            })()}
                          </div>
                        </Table.Cell>
                        <Table.Cell><div><Link href={`/devices/${d.id}`} className="text-accent hover:underline mono font-medium whitespace-nowrap">{d.hostname}</Link><div className="mono text-2xs text-text-muted whitespace-nowrap">{d.hostId || "—"}</div></div></Table.Cell>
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
                </Table.ResizableContainer>
              <Table.Footer>
                <div className="flex-1 border-t border-[var(--border-default)] p-3 rounded-b-3xl">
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
