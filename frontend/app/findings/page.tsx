"use client";
import { useEffect, useState, useCallback, useMemo, Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { Pager } from "../../components/pager";
import { useAuth } from "../../components/auth";
import { useRole } from "../../components/rbac";
import { DeleteDeviceButton } from "../../components/delete-device";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

type Filters = {
  kev: boolean;
  riskMin: number;
  group: string;
  q: string;
  status: string; // All | open | dismissed | verified | triaged
};

function pkgOf(f: any): string {
  let e: any = f?.evidenceJson;
  if (typeof e === "string") {
    try { e = JSON.parse(e); } catch { return "—"; }
  }
  if (!e || typeof e !== "object") return "—";
  // Windows OS findings carry os evidence (product/release/build) — the
  // "package" is the OS itself, so show a human OS label instead of "—".
  if (e.os) {
    const prod = String(e.os.product || "");
    const rel = String(e.os.release || "");
    if (prod === "windows-server") return `Windows Server ${rel} (OS)`;
    if (prod === "windows") {
      if (rel === "7" || rel === "8" || rel === "8.1") return `Windows ${rel} (OS)`;
      if (rel && /^\d{4}/.test(rel)) return `Windows 10 ${rel} (OS)`;
      return "Windows (OS)";
    }
    return "Windows (OS)";
  }
  return e.pkg ?? e.software?.name ?? e.package ?? "—";
}

// Module-level (stable identity): applies ?deviceId&severity&kev&status&q on
// mount AND on same-route query changes. Must live outside the page component
// — a nested component would remount every render and stomp user edits.
function QueryReader({ onParams }: { onParams: (p: URLSearchParams) => void }) {
  const sp = useSearchParams();
  useEffect(() => { onParams(sp); }, [sp, onParams]);
  return null;
}

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="border border-danger/30 bg-danger/10 rounded-lg p-4 text-center space-y-2">
      <div className="mono text-xs text-danger">{message}</div>
      <Button variant="secondary" onClick={onRetry}>Retry</Button>
    </div>
  );
}

export default function FindingsPage() {  const auth = useAuth();
  const { can } = useRole();
  const [findings, setFindings] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [groups, setGroups] = useState<string[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [filters, setFilters] = useState<Filters>({ kev: false, riskMin: 0, group: "", q: "", status: "All" });
  const [deviceFilter, setDeviceFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [selected, setSelected] = useState<any | null>(null);
  const [triageTarget, setTriageTarget] = useState<any | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkDismissOpen, setBulkDismissOpen] = useState(false);
  const [bulkReason, setBulkReason] = useState("");
  // Bulk selection: ids of checked rows on this page (the drawer uses
  // `selected` for the open finding — different state, different name).
  // Stale ids are harmless — the server reports them per item (404).
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [triageStatus, setTriageStatus] = useState("triaged");
  const [triageReason, setTriageReason] = useState("");
  const [triageMsg, setTriageMsg] = useState("");
  const [triageLoading, setTriageLoading] = useState(false);
  const [fetchError, setFetchError] = useState("");

  const canTriage = can("triage");
  const canRemediate = can("approve"); // Operator+ creates remediation tasks (approved in Remediations queue)
  const canDeleteDevice = can("delete_device"); // Operator+ removes a device (uninstalls its agent)
  const [remMsg, setRemMsg] = useState("");
  const [kbPrompt, setKbPrompt] = useState<any | null>(null);
  const [kbInput, setKbInput] = useState("");
  const [kbLookup, setKbLookup] = useState<{ loading: boolean; kbs: string[]; catalogued: string[]; source: string; articles?: any[]; bestKb?: string | null }>({ loading: false, kbs: [], catalogued: [], source: "" });
  // Multi-select of KB articles in the Remediate-KB prompt: one task per
  // selected KB (a CVE fix can span a monthly rollup + a servicing-stack
  // prerequisite). Empty set = create nothing.
  const [kbSelected, setKbSelected] = useState<Set<string>>(new Set());

  // Auto-lookup the KB for the CVE the moment the prompt opens — the
  // operator should never have to type a KB number manually. deviceId ranks
  // KBs against the device's OS/arch server-side (MSRC lists one KB per
  // affected product).
  useEffect(() => {
    if (!kbPrompt) return;
    const cve = kbPrompt.vulnerability?.cveId;
    if (!cve) return;
    setKbLookup({ loading: true, kbs: [], catalogued: [], source: "" });
    setKbSelected(new Set());
    setKbInput("");
    const t = localStorage.getItem("vmr_token");
    fetch(`${API}/lifecycle/kb-lookup/${encodeURIComponent(cve)}?deviceId=${encodeURIComponent(kbPrompt.deviceId || "")}`, {
      headers: t ? { Authorization: `Bearer ${t}` } : {},
    })
      .then(r => (r.ok ? r.json() : { kbs: [], catalogued: [], articles: [], source: "error" }))
      .then(j => {
        setKbLookup({ loading: false, kbs: j.kbs || [], catalogued: j.catalogued || [], source: j.source || "", articles: j.articles || [], bestKb: j.bestKb || null });
        // Pre-select the KB ranked best for this host (operator can add more).
        if (j.bestKb) setKbSelected(new Set([j.bestKb]));
      })
      .catch(() => setKbLookup({ loading: false, kbs: [], catalogued: [], articles: [], source: "error" }));
  }, [kbPrompt]);

  async function handleRemediate(f: any, kbOverride?: string) {
    const t = localStorage.getItem("vmr_token");
    const isKb = f.vulnerability?.fixedVersion?.startsWith("KB");
    const isOsFinding = !!f?.evidenceJson?.os;
    const kb = kbOverride || (isKb ? String(f.vulnerability?.fixedVersion).replace(/^KB/i, "") : "");
    try {
      const res = await fetch(`${API}/remediations`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({
          deviceId: f.deviceId, findingId: f.id,
          action: isKb || isOsFinding ? "patch_install" : "pkg_update",
          params: {
            ...(isKb || isOsFinding ? { kb } : {}),
            pkg: f.evidenceJson?.software?.name || f.evidenceJson?.pkg || f.vulnerability?.cveId, targetVersion: f.vulnerability?.fixedVersion || "latest", cve: f.vulnerability?.cveId,
          },
        }),
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) setRemMsg(`Failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error || res.status).slice(0, 80)}`);
      else setRemMsg(`Task created (${j.task?.status?.replace(/_/g, " ")}) - approve it in the Remediations queue`);
    } catch {
      setRemMsg("Network error");
    }
    setTimeout(() => setRemMsg(""), 6000);
  }

  // Multi-KB remediation: one patch_install task per selected KB (sequential
  // in the queue). Each POST gets its own Idempotency-Key. Summarizes ok/failed.
  async function handleRemediateMulti(f: any, kbs: string[]) {
    const t = localStorage.getItem("vmr_token");
    const ok: string[] = [];
    const failed: string[] = [];
    for (const kb of kbs) {
      try {
        const idem = (typeof crypto !== "undefined" && "randomUUID" in crypto) ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
        const res = await fetch(`${API}/remediations`, {
          method: "POST",
          headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}), "Idempotency-Key": idem },
          body: JSON.stringify({
            deviceId: f.deviceId, findingId: f.id, action: "patch_install",
            params: { kb, pkg: f.evidenceJson?.software?.name || f.evidenceJson?.pkg || f.vulnerability?.cveId, targetVersion: f.vulnerability?.fixedVersion || "latest", cve: f.vulnerability?.cveId },
          }),
        });
        const j = await res.json().catch(() => ({}));
        if (res.ok) ok.push(`KB${kb}`);
        else failed.push(`KB${kb}: ${typeof j.error === "string" ? j.error.slice(0, 40) : res.status}`);
      } catch {
        failed.push(`KB${kb}: network`);
      }
    }
    if (failed.length) setRemMsg(`Created ${ok.length} task(s): ${ok.join(", ") || "none"} — failed: ${failed.join("; ")}`);
    else setRemMsg(`Created ${ok.length} task(s): ${ok.join(", ")} — approve them in the Remediations queue`);
    setTimeout(() => setRemMsg(""), 8000);
  }

  const fetchFindings = useCallback(async () => {
    setLoading(true);
    setFetchError("");
    const params = new URLSearchParams();
    if (filters.kev) params.set("kev", "true");
    if (filters.riskMin > 0) params.set("risk_min", String(filters.riskMin));
    if (filters.group) params.set("group", filters.group);
    if (filters.q.trim()) params.set("q", filters.q.trim());
    const stNorm = filters.status.toLowerCase();
    if (filters.status !== "All") {
      // Verified tab covers both `verified` and `verified_fixed`: the server
      // only understands single literal statuses, so we fetch unfiltered and
      // narrow client-side (see `filtered` below).
      if (stNorm !== "verified") params.set("status", filters.status);
    }
    if (stNorm === "dismissed") params.set("includeDismissed", "true");
    // for All we hide dismissed by default; for dismissed tab we include
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    try {
      const res = await fetch(`${API}/findings?${params.toString()}`, { headers: t ? { Authorization: `Bearer ${t}` } : {} });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const j = await res.json();
      setFindings(j.findings || []);
      setStats(j.stats || null);
    } catch {
      setFetchError("Failed to load findings. Check the API and retry.");
    }
    setLoading(false);
  }, [filters]);

  useEffect(() => {
    fetchFindings();
  }, [fetchFindings]);

  // Deep link support (dashboard charts, device pages, remediations CVE links):
  // /findings?deviceId=x&severity=High&kev=true&status=open&q=CVE-... .
  // useSearchParams under Suspense so SAME-route query changes (client-side
  // navigation / back-forward / manual URL edit) also apply — a mount-only
  // location.search read misses those. Wrapped in useCallback identity via refs.
  const applyParams = useCallback((p: URLSearchParams) => {
    const did = p.get("deviceId");
    if (did) setDeviceFilter(did);
    const sev = p.get("severity");
    if (sev && ["Critical", "High", "Medium", "Low"].includes(sev)) setSeverityFilter(sev);
    const st = p.get("status");
    if (st) setFilters((s) => ({ ...s, status: st }));
    const q = p.get("q");
    if (q) setFilters((s) => ({ ...s, q }));
    if (p.get("kev") === "true") setFilters((s) => ({ ...s, kev: true }));
  }, []);
  // (QueryReader below, module-level, applies URL params incl. same-route navs.)

  const reloadDevices = useCallback(() => {
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    fetch(`${API}/devices`, { headers: t ? { Authorization: `Bearer ${t}` } : {} })
      .then(r => r.json())
      .then(d => {
        const devs: any[] = d.devices || [];
        setDevices(devs);
        const gs = [...new Set(devs.map((x: any) => x.group).filter(Boolean))] as string[];
        setGroups(gs);
      })
      .catch(() => { setFetchError("Failed to load findings. Check the API and retry."); });
  }, []);

  useEffect(() => {
    // load groups from devices
    reloadDevices();
  }, [reloadDevices]);

  // device selected in the filter (for the Remove-device action)
  const filterDevice = useMemo(() => {
    if (!deviceFilter) return null;
    return devices.find((d: any) => String(d.id) === String(deviceFilter)) || null;
  }, [devices, deviceFilter]);
  const filterDeviceFindingCount = useMemo(() => {
    if (!deviceFilter) return 0;
    return findings.filter((f: any) => String(f.deviceId) === String(deviceFilter)).length;
  }, [findings, deviceFilter]);

  function handleDeviceDeleted() {
    setDeviceFilter("");
    if (selected) setSelected(null);
    reloadDevices();
    fetchFindings();
  }

  // id -> hostname map for the device filter + table fallback
  const deviceNameById = useMemo(() => {
    const m: Record<string, string> = {};
    for (const d of devices) {
      if (d && d.id) m[String(d.id)] = d.hostname || String(d.id);
    }
    return m;
  }, [devices]);

  // client-side filters: device + severity + firstSeen range (server still handles kev/risk/group/q/status)
  // + status narrowing for the Verified tab (covers both `verified` and `verified_fixed`)
  const filtered = useMemo(() => {
    const stN = filters.status.toLowerCase();
    return findings.filter((f: any) => {
      if (filters.status !== "All") {
        if (stN === "verified") {
          if (f.status !== "verified" && f.status !== "verified_fixed") return false;
        } else if (String(f.status || "").toLowerCase() !== stN) return false;
      }
      if (deviceFilter && String(f.deviceId) !== String(deviceFilter)) return false;
      const r = typeof f.riskScore === "number" ? f.riskScore : 0;
      if (severityFilter === "Critical" && !(r >= 90)) return false;
      if (severityFilter === "High" && !(r >= 70 && r <= 89)) return false;
      if (severityFilter === "Medium" && !(r >= 40 && r <= 69)) return false;
      if (severityFilter === "Low" && !(r < 40)) return false;
      if (dateFrom || dateTo) {
        if (!f.firstSeen) return false;
        const t = new Date(f.firstSeen).getTime();
        if (Number.isNaN(t)) return false;
        if (dateFrom) {
          const from = new Date(`${dateFrom}T00:00:00`).getTime();
          if (t < from) return false;
        }
        if (dateTo) {
          const to = new Date(`${dateTo}T23:59:59.999`).getTime();
          if (t > to) return false;
        }
      }
      return true;
    });
  }, [findings, deviceFilter, severityFilter, dateFrom, dateTo, filters.status]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const paged = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  // reset to page 1 whenever any filter changes
  useEffect(() => {
    setPage(1);
  }, [filters, deviceFilter, severityFilter, dateFrom, dateTo]);

  // Esc closes the detail drawer + triage modal + bulk dismiss modal
  useEffect(() => {
    if (!selected && !triageTarget && !bulkDismissOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setSelected(null); setTriageTarget(null); setBulkDismissOpen(false); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selected, triageTarget, bulkDismissOpen]);

  // Optimized batch triage: ONE request for the whole selection (single HTTP
  // round-trip; server applies per-item rules and reports each outcome).
  async function bulkTriage(action: "dismiss" | "reopen", reason?: string) {
    const ids = [...checked];
    if (!ids.length) return;
    setBulkBusy(true);
    try {
      const t = localStorage.getItem("vmr_token");
      const res = await fetch(`${API}/findings/bulk`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({ ids, action, reason }),
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setRemMsg(`Failed bulk ${action}: ${typeof j.error === "string" ? j.error : res.status}`);
      } else {
        const errs = (j.results || []).filter((r: any) => !r.ok);
        setRemMsg(
          j.failed
            ? `Failed bulk ${action}: ${j.ok} ok, ${j.failed} refused (${errs.slice(0, 2).map((r: any) => `${String(r.id).slice(-8)}: ${r.error}`).join("; ")})`
            : `${action === "dismiss" ? "Dismissed" : "Reopened"} ${j.ok} finding${j.ok === 1 ? "" : "s"}`
        );
        setChecked(new Set());
      }
      fetchFindings();
    } catch { setRemMsg("Failed bulk action: network error"); }
    setBulkBusy(false);
    setTimeout(() => setRemMsg(""), 6000);
  }

  function confirmBulkDismiss() {
    const reason = bulkReason.trim();
    if (reason.length < 5 || !can("approve")) return;
    setBulkDismissOpen(false);
    bulkTriage("dismiss", reason);
  }

  async function handleTriage() {
    if (!triageTarget) return;
    if (triageStatus === "dismissed" && triageReason.trim().length < 5) {
      setTriageMsg("dismissedReason required (min 5 chars)");
      return;
    }
    if (triageStatus === "dismissed" && !can("approve")) {
      setTriageMsg("Requires Operator to dismiss — you are Analyst/Auditor/Viewer");
      return;
    }
    if (!canTriage) {
      setTriageMsg("Requires Analyst+ to triage");
      return;
    }
    setTriageLoading(true);
    setTriageMsg("");
    const t = localStorage.getItem("vmr_token");
    try {
      const res = await fetch(`${API}/findings/${triageTarget.id}/triage`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({ status: triageStatus, dismissedReason: triageReason }),
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setTriageMsg(typeof j.error === "string" ? j.error : "Failed");
      } else {
        setTriageMsg("Triaged");
        setTriageTarget(null);
        setTriageReason("");
        fetchFindings();
        setTimeout(() => setTriageMsg(""), 2000);
      }
    } catch {
      setTriageMsg("Network error — cannot reach API");
    } finally {
      setTriageLoading(false);
    }
  }

  const overdueCount = findings.filter((f: any) => f.slaDue && new Date(f.slaDue) < new Date()).length;

  const selSlaDue = selected?.slaDue ? new Date(selected.slaDue) : null;
  const selOverdue = selSlaDue ? selSlaDue.getTime() < Date.now() : false;
  const selDesc = selected ? (selected.description || selected.vulnerability?.description || "—") : "";
  const selHostname = selected ? (selected.hostname || selected.device?.hostname || deviceNameById[String(selected.deviceId)] || (selected.deviceId ? String(selected.deviceId).slice(-8) : "—")) : "—";
  const selSw = selected?.evidenceJson?.software || null;
  const selSwName = selSw?.name || selected?.evidenceJson?.pkg || selected?.evidenceJson?.package || "—";
  const selSwVersion = selSw?.version || selected?.evidenceJson?.version || "—";
  const selSwInstalled = selSw?.installed || selSwVersion;
  const selSwFixed = selSw?.fixed || selSw?.fixedVersion || selected?.vulnerability?.fixedVersion || "—";
  const selOs = selected?.evidenceJson?.os || null;
  const selRiskColor = selected
    ? (selected.riskScore >= 90 ? "text-vermilion" : selected.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400")
    : "";

  function openTriageFor(f: any) {
    setTriageTarget(f);
    setTriageStatus(f.status === "dismissed" ? "open" : "dismissed");
    setTriageReason(f.dismissedReason || "");
  }

  return (
    <Shell active="/findings">
      <PageHeader
        title="Findings"
        subtitle={`Global queue — ${stats ? `${stats.total} total · ${stats.kevCount} KEV · ${stats.critical} critical · ${stats.overdue} overdue` : "loading"} ${overdueCount ? `· ${overdueCount} overdue now` : ""}`}
        actions={
          <div className="flex items-center gap-2">
            <span className="mono text-2xs text-text-muted">KEV first • risk desc • SLA asc</span>
            <Button variant="secondary" onClick={fetchFindings}>Refresh</Button>
          </div>
        }
      />
      <Content>
        <Suspense fallback={null}>
          <QueryReader onParams={applyParams} />
        </Suspense>
        {/* Filters bar */}
        <Card padding="p-3">
          <div className="flex flex-wrap gap-4 items-end">
            {/* Search CVE */}
            <div className="flex-1 min-w-[180px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search CVE</label>
              <input
                value={filters.q}
                onChange={e => setFilters(s => ({ ...s, q: e.target.value }))}
                placeholder="CVE-2024-3094 or keyword"
                className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
              />
            </div>
            {/* Group dropdown */}
            <div className="min-w-[140px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Group</label>
              <select
                value={filters.group}
                onChange={e => setFilters(s => ({ ...s, group: e.target.value }))}
                className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary"
              >
                <option value="">All groups</option>
                {groups.map(g => (
                  <option key={g} value={g}>{g}</option>
                ))}
                {!groups.length && <option value="servers">servers</option>}
                {!groups.length && <option value="workstations">workstations</option>}
                {!groups.length && <option value="default">default</option>}
              </select>
            </div>
            {/* Device dropdown */}
            <div className="min-w-[160px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Device</label>
              <div className="flex items-center gap-1.5">
                <select
                  value={deviceFilter}
                  onChange={e => setDeviceFilter(e.target.value)}
                  className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary"
                >
                  <option value="">All devices</option>
                  {devices.map((d: any) => (
                    <option key={d.id} value={d.id}>{d.hostname || d.id}</option>
                  ))}
                </select>
                {canDeleteDevice && filterDevice && (
                  <span title={`Remove ${filterDevice.hostname} (uninstalls its agent)`}>
                    <DeleteDeviceButton
                      deviceId={filterDevice.id}
                      hostname={filterDevice.hostname || filterDevice.id}
                      online={filterDevice.online}
                      findingCount={filterDeviceFindingCount}
                      compact
                      onDeleted={handleDeviceDeleted}
                    />
                  </span>
                )}
              </div>
            </div>
            {/* Severity dropdown */}
            <div className="min-w-[140px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Severity</label>
              <select
                value={severityFilter}
                onChange={e => setSeverityFilter(e.target.value)}
                className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary"
              >
                <option value="All">All</option>
                <option value="Critical">Critical (≥90)</option>
                <option value="High">High (70–89)</option>
                <option value="Medium">Medium (40–69)</option>
                <option value="Low">Low (&lt;40)</option>
              </select>
            </div>
            {/* FirstSeen date range */}
            <div className="min-w-[130px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">FirstSeen from</label>
              <input
                type="date"
                value={dateFrom}
                onChange={e => setDateFrom(e.target.value)}
                className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary"
              />
            </div>
            <div className="min-w-[130px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">FirstSeen to</label>
              <input
                type="date"
                value={dateTo}
                onChange={e => setDateTo(e.target.value)}
                className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary"
              />
            </div>
            {/* Risk slider */}
            <div className="min-w-[160px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Risk min: {filters.riskMin}</label>
              <input
                type="range"
                min={0}
                max={100}
                value={filters.riskMin}
                onChange={e => setFilters(s => ({ ...s, riskMin: parseInt(e.target.value, 10) }))}
                className="w-full accent-accent"
              />
              <div className="flex justify-between mono text-2xs text-text-muted"><span>0</span><span>100</span></div>
            </div>
            {/* KEV toggle */}
            <div className="flex flex-col gap-1">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted">KEV only</label>
              <button
                onClick={() => setFilters(s => ({ ...s, kev: !s.kev }))}
                role="switch"
                aria-checked={filters.kev}
                aria-label="Toggle KEV filter"
                className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors ${filters.kev ? "bg-accent" : "bg-[var(--border-strong)]"}`}
              >
                <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${filters.kev ? "translate-x-[18px]" : "translate-x-[3px]"}`} />
              </button>
            </div>
            {/* Status tabs */}
            <div className="flex flex-col gap-1">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted">Status</label>
              <div className="flex rounded-md border border-[var(--border-default)] overflow-hidden">
                {["All", "open", "triaged", "dismissed", "verified", "failed"].map(tab => {
                  const active = tab === "All" ? filters.status === "All" : filters.status.toLowerCase() === tab;
                  return (
                    <button
                      key={tab}
                      onClick={() => setFilters(s => ({ ...s, status: tab }))}
                      className={`px-3 py-1.5 mono text-xs capitalize ${active ? "bg-accent text-white" : "bg-surface text-text-secondary hover:bg-surface-hover"}`}
                    >
                      {tab}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </Card>

        {/* Findings table */}
        <Card padding="p-0">
          {loading ? (
            <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} />)}</div>
          ) : (fetchError && findings.length === 0) ? (
            <div className="p-4"><ErrorState message={fetchError} onRetry={() => { fetchFindings(); reloadDevices(); }} /></div>
          ) : filtered.length === 0 ? (
            <EmptyState
              icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
              title="No findings"
              description="No findings match current filters. Try adjusting KEV, risk, group, or search."
            />
          ) : (
            <>
              {checked.size > 0 && (
                <div className="flex flex-wrap items-center gap-2 px-3 py-2 border-b border-[var(--border-default)] bg-[var(--bg-app)]">
                  <span className="mono text-2xs text-text-primary font-medium">{checked.size} selected</span>
                  {can("approve") ? (
                    <Button variant="secondary" onClick={() => { setBulkReason(""); setBulkDismissOpen(true); }}>Dismiss</Button>
                  ) : (
                    <span title="Requires Operator role to dismiss" className="opacity-50"><Button variant="ghost" disabled>Dismiss</Button></span>
                  )}
                  {canTriage ? (
                    <Button variant="ghost" loading={bulkBusy} onClick={() => bulkTriage("reopen")}>Reopen</Button>
                  ) : (
                    <span title="Requires Analyst role to reopen" className="opacity-50"><Button variant="ghost" disabled>Reopen</Button></span>
                  )}
                  <button onClick={() => setChecked(new Set())} className="mono text-2xs text-text-muted hover:text-text-primary underline">Clear</button>
                </div>
              )}
              <div className="overflow-auto max-h-[600px]">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th><input type="checkbox" aria-label="Select all on page" checked={paged.length > 0 && paged.every((f: any) => checked.has(f.id))} onChange={(e) => {
                        const next = new Set(checked);
                        if (e.target.checked) paged.forEach((f: any) => next.add(f.id));
                        else paged.forEach((f: any) => next.delete(f.id));
                        setChecked(next);
                      }} /></th>
                      <th>CVE</th>
                      <th>Package</th>
                      <th>Description</th>
                      <th>CVSS</th>
                      <th>Risk</th>
                      <th>KEV</th>
                      <th>Device</th>
                      <th>Group</th>
                      <th>SLA due</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paged.map((f: any) => {
                      const slaDue = f.slaDue ? new Date(f.slaDue) : null;
                      const overdue = slaDue ? slaDue.getTime() < Date.now() : false;
                      const riskColor = f.riskScore >= 90 ? "text-vermilion" : f.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400";
                      const desc = f.description || f.vulnerability?.description || "—";
                      return (
                        <tr
                          key={f.id}
                          onClick={(e) => {
                            const t = e.target as HTMLElement;
                            if (t.closest("button,a,select,input,textarea")) return;
                            setSelected(f);
                          }}
                          className="cursor-pointer hover:bg-surface-hover"
                        >
                          <td><input type="checkbox" aria-label={`Select finding ${f.id}`} checked={checked.has(f.id)} onChange={(e) => {
                            const next = new Set(checked);
                            if (e.target.checked) next.add(f.id); else next.delete(f.id);
                            setChecked(next);
                          }} /></td>
                          <td className="mono font-medium text-text-primary">{f.vulnerability?.cveId ?? "—"}</td>
                          <td className="mono text-2xs text-text-secondary max-w-[160px]">
                            <span className="block truncate" title={pkgOf(f)}>{pkgOf(f)}</span>
                          </td>
                          <td className="max-w-[260px]">
                            <span className="block truncate text-xs text-text-secondary" title={desc}>{desc}</span>
                          </td>
                          <td className="mono">{f.vulnerability?.cvss ?? "—"}</td>
                          <td className={`mono font-bold ${riskColor}`}>{f.riskScore}</td>
                          <td>{f.vulnerability?.kev ? <Badge variant="danger">KEV</Badge> : <span className="mono text-2xs text-text-muted">—</span>}</td>
                          <td className="mono text-text-secondary text-2xs">{f.device?.hostname || deviceNameById[String(f.deviceId)] || f.deviceId?.slice(-8)}</td>
                          <td><Badge variant="neutral">{f.device?.group || "—"}</Badge></td>
                          <td>
                            {slaDue ? (
                              <span className={`mono text-2xs px-1.5 py-0.5 rounded border ${overdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-[var(--border-default)]"}`}>
                                {slaDue.toLocaleDateString()} {overdue && "OVERDUE"}
                              </span>
                            ) : (
                              <span className="mono text-2xs text-text-muted">—</span>
                            )}
                          </td>
                          <td><Badge variant={f.status === "verified" || f.status === "verified_fixed" ? "success" : f.status === "dismissed" ? "neutral" : f.status === "failed" ? "danger" : "neutral"}>{f.status}</Badge></td>
                           <td>
                             <div className="flex gap-1">
                               {canTriage ? (
                                 <Button variant="ghost" onClick={() => { setTriageTarget(f); setTriageStatus(f.status === "dismissed" ? "open" : "dismissed"); setTriageReason(f.dismissedReason || ""); }}>
                                   Triage
                                 </Button>
                               ) : (
                                 <span title="Requires Analyst+" className="inline-flex"><Button variant="ghost" disabled>Triage</Button></span>
                               )}
                                 {f?.evidenceJson?.os ? (
                                   f?.evidenceJson?.os?.fixedBuild && f?.evidenceJson?.os?.fixedBuild !== "*" ? (
                                     canRemediate ? (
                                       <Button variant="ghost" onClick={() => { setKbPrompt(f); setKbInput(""); }} title={`Remediate this OS CVE via a Windows update (KB) — installed build ${f.evidenceJson?.os?.fullBuild || "?"}, fixed in ${f.evidenceJson?.os?.fixedBuild || "?"}`}>
                                         Remediate KB…
                                       </Button>
                                     ) : (
                                       <span title="Requires Operator+" className="inline-flex"><Button variant="ghost" disabled>OS upgrade</Button></span>
                                     )
                                   ) : (
                                     <Button variant="ghost" disabled title="No patch available — this OS is end of life; no Windows update fixes this CVE. OS replacement or compensating controls required.">OS Upgrade</Button>
                                   )
                                 ) : canRemediate ? (
                                  <Button variant="ghost" onClick={() => handleRemediate(f)} title={`Queue a ${f.vulnerability?.fixedVersion?.startsWith("KB") ? "patch" : "package update"} for approval`}>
                                    Remediate
                                  </Button>
                                ) : (
                                  <span title="Requires Operator+" className="inline-flex"><Button variant="ghost" disabled>Remediate</Button></span>
                                )}
                               <Link href={`/devices/${f.deviceId}#evidence`} className="text-xs text-accent hover:underline px-2 py-1">Evidence</Link>
                             </div>
                           </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="border-t border-[var(--border-default)] p-3">
                <Pager
                  page={safePage}
                  totalPages={totalPages}
                  pageSize={pageSize}
                  pageSizes={[10, 15, 25, 50, 100]}
                  total={filtered.length}
                  onPage={(p) => setPage(p)}
                  onPageSize={(s) => { setPageSize(s); setPage(1); }}
                />
              </div>
            </>
          )}
        </Card>

        {/* Right-hand detail drawer */}
        {selected && (
          <div className="fixed inset-0 z-40 bg-black/50" onClick={() => setSelected(null)}>
            <div
              onClick={e => e.stopPropagation()}
              className="absolute right-0 top-0 h-full w-full sm:max-w-md bg-surface border-l border-[var(--border-default)] shadow-xl overflow-auto p-4 space-y-3"
              role="dialog"
              aria-label="Finding details"
            >
              <div className="flex justify-between items-start gap-2">
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <h3 className="font-semibold text-text-primary mono">{selected.vulnerability?.cveId ?? "—"}</h3>
                    {selected.vulnerability?.kev && <Badge variant="danger">KEV</Badge>}
                  </div>
                  <div className="mono text-2xs text-text-muted mt-1">Finding {selected.id}</div>
                </div>
                <button onClick={() => setSelected(null)} className="text-text-muted hover:text-text-primary px-2 py-1" aria-label="Close details">✕</button>
              </div>
              <div className="text-xs text-text-secondary leading-relaxed">{selDesc}</div>
              <div className="grid grid-cols-2 gap-2 mono text-xs">
                <div className="border border-[var(--border-default)] rounded p-2">
                  <div className="text-2xs text-text-muted uppercase">CVSS</div>
                  <div className="text-text-primary font-semibold">{selected.vulnerability?.cvss ?? "—"}</div>
                </div>
                <div className="border border-[var(--border-default)] rounded p-2">
                  <div className="text-2xs text-text-muted uppercase">Risk</div>
                  <div className={`font-bold ${selRiskColor}`}>{selected.riskScore ?? "—"}</div>
                </div>
              </div>
              <div className="mono text-xs">
                <span className="text-text-muted">SLA due: </span>
                {selSlaDue ? (
                  <span className={`px-1.5 py-0.5 rounded border ${selOverdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-[var(--border-default)]"}`}>
                    {selSlaDue.toLocaleDateString()} {selOverdue && "OVERDUE"}
                  </span>
                ) : (
                  <span className="text-text-muted">—</span>
                )}
              </div>
              <div>
                <Badge variant={selected.status === "verified" || selected.status === "verified_fixed" ? "success" : selected.status === "dismissed" ? "neutral" : selected.status === "failed" ? "danger" : "neutral"}>{selected.status}</Badge>
              </div>
              <div className="mono text-xs">
                <span className="text-text-muted">Device: </span>
                <span className="text-text-primary">{selHostname}</span>{" "}
                <Link href={`/devices/${selected.deviceId}`} className="text-accent hover:underline">Open device</Link>
              </div>
              {canDeleteDevice && selected?.deviceId && (
                <div>
                  <DeleteDeviceButton
                    deviceId={String(selected.deviceId)}
                    hostname={selHostname}
                    online={devices.find((d: any) => String(d.id) === String(selected.deviceId))?.online}
                    findingCount={findings.filter((f: any) => String(f.deviceId) === String(selected.deviceId)).length}
                    compact
                    onDeleted={handleDeviceDeleted}
                  />
                </div>
              )}
              {selOs ? (
                /* OS finding: the vulnerable "package" is the operating
                   system itself — render OS evidence, not empty software fields. */
                <div className="border border-[var(--border-default)] rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">OS evidence</div>
                  <div><span className="text-text-muted">os: </span><span className="text-text-primary">{selOs.product === "windows-server" ? `Windows Server ${selOs.release || ""}` : selOs.release === "7" || selOs.release === "8" || selOs.release === "8.1" ? `Windows ${selOs.release}` : selOs.release && /^\d{4}/.test(String(selOs.release)) ? `Windows 10 ${selOs.release}` : "Windows"}</span></div>
                  <div><span className="text-text-muted">installed build: </span><span className="text-text-primary">{selOs.fullBuild || "—"}</span></div>
                  <div><span className="text-text-muted">fixed in build: </span><span className={selOs.fixedBuild === "*" ? "text-vermilion" : "text-text-primary"}>{selOs.fixedBuild === "*" ? "none (OS end of life — no patch exists)" : (selOs.fixedBuild || "—")}</span></div>
                  <div><span className="text-text-muted">source: </span><span className="text-text-secondary">{selOs.source || "nvd"}</span></div>
                </div>
              ) : (
                <div className="border border-[var(--border-default)] rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">Software evidence</div>
                  <div><span className="text-text-muted">name: </span><span className="text-text-primary">{selSwName}</span></div>
                  <div><span className="text-text-muted">version: </span><span className="text-text-primary">{selSwVersion}</span></div>
                  <div><span className="text-text-muted">installed: </span><span className="text-text-primary">{selSwInstalled}</span></div>
                  <div><span className="text-text-muted">fixed: </span><span className="text-text-primary">{selSwFixed}</span></div>
                </div>
              )}
              {selOs && selSw && (
                <div className="border border-[var(--border-default)] rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">Software evidence</div>
                  <div><span className="text-text-muted">name: </span><span className="text-text-primary">{selSwName}</span></div>
                  <div><span className="text-text-muted">version: </span><span className="text-text-primary">{selSwVersion}</span></div>
                  <div><span className="text-text-muted">installed: </span><span className="text-text-primary">{selSwInstalled}</span></div>
                  <div><span className="text-text-muted">fixed: </span><span className="text-text-primary">{selSwFixed}</span></div>
                </div>
              )}
              <div className="mono text-xs text-text-muted space-y-1">
                <div>firstSeen: {selected.firstSeen ? new Date(selected.firstSeen).toLocaleString() : "—"}</div>
                <div>lastSeen: {selected.lastSeen ? new Date(selected.lastSeen).toLocaleString() : "—"}</div>
              </div>
              <div className="flex gap-2 pt-1 flex-wrap">
                {canTriage ? (
                  <Button variant="primary" onClick={() => openTriageFor(selected)}>Triage</Button>
                ) : (
                  <span title="Requires Analyst+"><Button variant="primary" disabled>Triage</Button></span>
                )}
                 {selected?.evidenceJson?.os ? (
                   selected?.evidenceJson?.os?.fixedBuild && selected?.evidenceJson?.os?.fixedBuild !== "*" ? (
                     canRemediate ? (
                       <Button variant="secondary" onClick={() => { setKbPrompt(selected); setKbInput(""); }} title={`Remediate this OS CVE via a Windows update (KB) — installed build ${selected?.evidenceJson?.os?.fullBuild || "?"}, fixed in ${selected?.evidenceJson?.os?.fixedBuild || "?"}`}>Remediate KB…</Button>
                     ) : (
                       <span title="Requires Operator+"><Button variant="secondary" disabled>OS upgrade</Button></span>
                     )
                   ) : (
                     <Button variant="secondary" disabled title="No patch available — this OS is end of life; no Windows update fixes this CVE. OS replacement or compensating controls required.">OS Upgrade</Button>
                   )
                 ) : canRemediate ? (
                  <Button variant="secondary" onClick={() => handleRemediate(selected)}>Remediate</Button>
                ) : (
                  <span title="Requires Operator+"><Button variant="secondary" disabled>Remediate</Button></span>
                )}
                <Link href={`/devices/${selected.deviceId}`} className="text-xs text-accent hover:underline px-2 py-1.5">Open device</Link>
              </div>
            </div>
          </div>
        )}

        {/* Triage modal */}
        {triageTarget && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={() => setTriageTarget(null)}>
            <div onClick={e => e.stopPropagation()} className="bg-surface border border-[var(--border-default)] rounded-lg w-full max-w-md p-4 space-y-3" role="dialog" aria-label="Triage finding">
              <div className="flex justify-between items-center">
                <h3 className="font-semibold text-text-primary">Triage {triageTarget.vulnerability?.cveId ?? "—"}</h3>
                <button onClick={() => setTriageTarget(null)} className="text-text-muted hover:text-text-primary" aria-label="Close">✕</button>
              </div>
              <div className="text-xs text-text-secondary">Device {triageTarget.deviceId} • risk {triageTarget.riskScore} • {triageTarget.vulnerability?.description?.slice(0,80) ?? ""}</div>
              <div>
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Status</label>
                <select value={triageStatus} onChange={e => setTriageStatus(e.target.value)} className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs">
                  <option value="triaged">triaged</option>
                  <option value="dismissed">dismissed</option>
                  <option value="open">open</option>
                  <option value="verified">verified</option>
                </select>
              </div>
              {triageStatus === "dismissed" && (
                <div>
                  <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Dismissed reason *</label>
                  <textarea
                    value={triageReason}
                    onChange={e => setTriageReason(e.target.value)}
                    rows={3}
                    placeholder="false positive per vendor — required"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs"
                  />
                  <div className="mono text-2xs text-text-muted mt-1">{triageReason.trim().length}/5 min</div>
                </div>
              )}
              {triageMsg && <div className={`text-xs ${triageMsg.includes("Requires") || triageMsg.includes("required") ? "text-vermilion" : "text-accent"}`}>{triageMsg}</div>}
              <div className="flex justify-end gap-2">
                <Button variant="secondary" onClick={() => setTriageTarget(null)}>Cancel</Button>
                <Button variant="primary" loading={triageLoading} onClick={handleTriage} disabled={triageStatus === "dismissed" && triageReason.trim().length < 5}>
                  Confirm
                </Button>
              </div>
              <div className="mono text-2xs text-text-muted">Audit: finding.triage will be written with hash-chain</div>
            </div>
          </div>
        )}

        {/* Bulk dismiss: one reason for the whole selection (audited per finding).
            Dismiss is the audited equivalent of delete here — findings are never
            hard-deleted so the audit trail and evidence bundles stay intact. */}
        {bulkDismissOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={() => setBulkDismissOpen(false)}>
            <div onClick={e => e.stopPropagation()} className="bg-surface border border-[var(--border-default)] rounded-lg w-full max-w-md p-4 space-y-3" role="dialog" aria-label="Bulk dismiss findings">
              <div className="flex justify-between items-center">
                <h3 className="font-semibold text-text-primary">Dismiss {checked.size} finding{checked.size === 1 ? "" : "s"}</h3>
                <button onClick={() => setBulkDismissOpen(false)} className="text-text-muted hover:text-text-primary" aria-label="Close">✕</button>
              </div>
              <div>
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Why are these not real? (audited per finding) *</label>
                <textarea
                  value={bulkReason}
                  onChange={e => setBulkReason(e.target.value)}
                  rows={3}
                  placeholder="e.g. False positives on lab fleet, confirmed via rescan"
                  className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none resize-none"
                />
                <div className={`text-2xs mono mt-1 ${bulkReason.trim().length >= 5 ? "text-text-muted" : "text-vermilion"}`}>{bulkReason.trim().length}/5 min characters</div>
              </div>
              <div className="flex justify-end gap-2">
                <Button variant="secondary" onClick={() => setBulkDismissOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={bulkBusy} onClick={confirmBulkDismiss} disabled={bulkReason.trim().length < 5 || !can("approve")}>Dismiss {checked.size}</Button>
              </div>
              <div className="mono text-2xs text-text-muted">Audit: finding.triage (dismissed) will be written per finding with hash-chain</div>
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono">
          <span>Sorted KEV-first via server ORDER is_kev DESC, risk DESC, sla_due ASC</span>
          <span>{paged.length} of {filtered.length} shown (page {safePage}/{totalPages})</span>
        </div>

        {/* Row-action toast (drawer has its own inline message) */}
        {remMsg && (
          <div className={`fixed bottom-4 right-4 z-50 max-w-sm px-4 py-2.5 rounded-lg border shadow-xl mono text-xs ${remMsg.startsWith("Failed") ? "bg-vermilion text-white border-vermilion" : "bg-surface border-[var(--border-default)] text-text-primary"}`}>
            {remMsg}
          </div>
        )}

        {/* OS finding KB prompt: auto-fetches the KB number for the CVE from
            NVD (server kb-lookup) and pre-fills it — operator just confirms.
            Server stamps msuUrl/msuSha256 if the KB is catalogued. */}
        {kbPrompt && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={() => setKbPrompt(null)}>
            <div onClick={e => e.stopPropagation()} className="bg-surface border border-[var(--border-default)] rounded-lg w-full max-w-md p-4 space-y-3" role="dialog" aria-label="Remediate OS CVE via KB">
              <div className="flex justify-between items-center">
                <h3 className="font-semibold text-text-primary">Remediate {kbPrompt.vulnerability?.cveId} via KB update</h3>
                <button onClick={() => setKbPrompt(null)} className="text-text-muted hover:text-text-primary" aria-label="Close">✕</button>
              </div>
              <div className="text-2xs text-text-secondary">
                Installed build: {kbPrompt.evidenceJson?.os?.fullBuild || "?"} · fixed in: {kbPrompt.evidenceJson?.os?.fixedBuild || "?"}
              </div>
              <div>
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">KB article number(s) *</label>
                {kbLookup.loading ? (
                  <div className="mono text-xs text-text-muted py-1.5">Looking up the KB for {kbPrompt.vulnerability?.cveId}…</div>
                ) : kbLookup.kbs.length > 0 ? (
                  <div className="space-y-1">
                    {/* Ranked list: the KB matching THIS host's OS/arch first.
                        Checkboxes enable multi-select (e.g. rollup + SSU); the
                        best match is pre-selected. */}
                    <div className="flex items-center justify-between text-2xs mono text-text-muted">
                      <span>{kbLookup.kbs.length} KB(s) published for this CVE — ranked for this host</span>
                      <span className="flex gap-1.5">
                        <button type="button" className="underline hover:text-text-primary" onClick={() => setKbSelected(new Set(kbLookup.catalogued.filter((k: string) => kbLookup.kbs.includes(k))))}>select all catalogued</button>
                        <button type="button" className="underline hover:text-text-primary" onClick={() => setKbSelected(new Set())}>clear</button>
                      </span>
                    </div>
                    {kbLookup.kbs.map((k) => {
                      const art = (kbLookup.articles || []).find((a: any) => a.kb === k);
                      const isBest = art?.match === "best";
                      const cat = kbLookup.catalogued.includes(k);
                      const checked = kbSelected.has(k);
                      return (
                        <label key={k} className={`flex items-start gap-2 mono text-xs px-2.5 py-1.5 rounded-md border cursor-pointer ${checked ? "border-accent bg-[var(--bg-code)] text-text-primary" : "border-[var(--border-default)] text-text-secondary hover:border-accent"}`}>
                          <input type="checkbox" className="mt-0.5 accent-accent" checked={checked} onChange={() => setKbSelected(s => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; })} />
                          <span className="min-w-0 flex-1">
                            <span className="text-text-primary">KB{k}</span>
                            {isBest && <span className="ml-1.5 text-2xs px-1 rounded bg-accent/20 text-accent border border-accent/40">recommended for this host</span>}
                            {cat && <span className="ml-1.5 text-2xs">✓ installable (catalogued)</span>}
                            {art?.product && <span className="block text-2xs text-text-muted truncate" title={art.product}>{art.product}</span>}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                ) : (
                  <input
                    autoFocus
                    value={kbInput}
                    onChange={e => setKbInput(e.target.value)}
                    placeholder="No KB found automatically — type manually"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
                  />
                )}
              {kbLookup.kbs.length > 0 && !kbLookup.loading && kbInput && !kbLookup.kbs.includes(kbInput.replace(/^kb/i, "")) && (
                  <div className="mono text-2xs text-text-muted mt-1">custom: {kbInput}</div>
                )}
                <div className="text-2xs mono mt-1 text-text-muted">
                  {kbLookup.source === "msrc" ? "KB list from Microsoft Security Update Guide (MSRC)" : kbLookup.source === "nvd-reference" ? "KB extracted from NVD references" : kbLookup.source === "nvd-description" ? "KB extracted from NVD description" : kbLookup.kbs.length === 0 ? "No KB found for this CVE" : ""}
                  {kbLookup.catalogued.length > 0 ? ` · ${kbLookup.catalogued.length} KB catalogued on server` : " · no KB catalogued on server yet (agent/dist/msu)"}
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <Button variant="secondary" onClick={() => setKbPrompt(null)}>Cancel</Button>
                {kbLookup.kbs.length > 0 ? (
                  <Button variant="primary" onClick={() => { const f = kbPrompt; const kbs = [...kbSelected]; setKbPrompt(null); if (kbs.length) handleRemediateMulti(f, kbs); }} disabled={kbSelected.size === 0}>
                    Create {kbSelected.size > 1 ? `${kbSelected.size} tasks` : "task"}
                  </Button>
                ) : (
                  <Button variant="primary" onClick={() => { const f = kbPrompt; setKbPrompt(null); handleRemediate(f, kbInput.trim()); }} disabled={!kbInput.trim()}>Create task</Button>
                )}
              </div>
            </div>
          </div>
        )}
      </Content>
    </Shell>
  );
}
