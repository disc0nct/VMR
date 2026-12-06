"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, Skeleton, CopyButton, EmptyState } from "../../components/ui";
import { Download, FileText, RotateCcw, ShieldCheck } from "lucide-react";
import { Alert, Button as HeroButton, ButtonGroup, Chip, Link, Table } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell, BarChart, Bar, Legend } from "recharts";
import { describeApiFailure, fetchApi, fetchRaw, requireArrayField } from "../../components/api";
import { bundleTruncationNotice, bundleZipRequest, canExportFindingsCsv, downloadContractRefusal, evidenceBundleFilename, findingsCsvFilename } from "../../lib/report-exports";
import { capabilityFor, useRole } from "../../components/rbac";
import { reasonText } from "../../lib/unavailable-action";

/**
 * P2 Task 14 / FE-022 — the report-period contract, client half.
 *
 * The SERVER owns the period. This page used to caption every card from its
 * own `period` state, so it printed "Period 7d" over whatever the response
 * happened to contain — including a response for a different window, and
 * including no response at all. The contract
 * (`docs/decisions/2026-09-25-report-period-contract.md`) says the label comes
 * from the response's own `window` block, and the page may only name a period
 * that block confirms.
 */
type PeriodWindow = {
  period?: string;
  days?: number | null;
  from?: string | null;
  to?: string;
  bound?: string;
  timezone?: string;
  label?: string;
};

/** The window block of a response, or null when it carries none. */
function windowOf(body: any): PeriodWindow | null {
  const w = body?.window as PeriodWindow | undefined;
  return w && typeof w === "object" && typeof w.period === "string" && typeof w.label === "string" ? w : null;
}

/** The period caption for ONE card, or the reason there is not one. */
function periodCaption(answeredFor: string | null, requested: string, loaded: boolean): string {
  if (!loaded) return `No period — this read failed, so nothing on it is scoped to a ${requested} window`;
  if (answeredFor === null) return `Period unconfirmed — the response carried no window, so these numbers are not scoped to ${requested}`;
  if (answeredFor !== requested) return `Period unconfirmed — asked for ${requested}, the server answered ${answeredFor}`;
  return `Period ${answeredFor}`;
}

/** Whole-population exports take no `?period=`, so they are named for what they are. */
const EXPORT_SCOPE = "all";


// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
function loadColWidths(key: string): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(key) : null;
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
function saveColWidths(key: string, widths: ReadonlyMap<unknown, unknown>) {
  try {
    const out: Record<string, number> = {};
    widths.forEach((v, k) => {
      const n = typeof v === "number" ? v : Number(v);
      if (Number.isFinite(n)) out[String(k)] = n;
    });
    window.localStorage.setItem(key, JSON.stringify(out));
  } catch {}
}
const MATRIX_COLS_KEY = "vmr-cols:reports:matrix:v2";
const COMPLIANCE_COLS_KEY = "vmr-cols:reports:compliance:v2";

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
function matrixTotal(row: any): number {
  return (row.critical || 0) + (row.high || 0) + (row.medium || 0) + (row.low || 0);
}

export default function ReportsPage() {
  const router = useRouter();
  const { role, is } = useRole();
  // Export surface, straight from the route contracts: the CSV export is
  // Analyst+ (backend requireRole) and an evidence bundle must be scoped to a
  // device for everyone except SuperAdmin — an unscoped bundle is every
  // tenant's evidence and the server answers a hard 400.
  const canExport = canExportFindingsCsv(role);
  // ONE sentence, in ONE place, for BOTH places this page states the refusal:
  // the visible span beside the replaced control and the error a press sets.
  // They were two hand-written strings around `minRoleFor(...)` and had already
  // drifted in wording; now neither can be written at all.
  const csvExportRefusal = reasonText("Export CSV", capabilityFor(role, "export_reports"));
  const bundleUnscopedAllowed = is("SuperAdmin");
  const [bundleDevices, setBundleDevices] = useState<{ id: string; hostname: string }[]>([]);
  const [bundleDeviceId, setBundleDeviceId] = useState("");
  // The device list is what makes the bundle control usable, so ITS OWN read
  // state is kept. The old `.catch(() => setBundleDevices([]))` rendered the
  // same empty picker a caller with no devices gets, i.e. a failed read was
  // presented as "you have no hosts" and the button below it was disabled with
  // no reason given.
  const [bundleDevicesState, setBundleDevicesState] = useState<"loading" | "ready" | "unavailable">("loading");
  const [bundleDevicesError, setBundleDevicesError] = useState("");
  const [selWeek, setSelWeek] = useState<string | null>(null);
  const [period, setPeriod] = useState<"7d" | "30d" | "90d" | "all">("30d");
  const [summary, setSummary] = useState<any>(null);
  const [compliance, setCompliance] = useState<any>(null);
  const [trends, setTrends] = useState<any>(null);
  const [pdf, setPdf] = useState<any>(null);
  const [loadingPdf, setLoadingPdf] = useState(false);
  const [pdfError, setPdfError] = useState("");
  const [bundleHash, setBundleHash] = useState<string>("");
  const [bundleNotice, setBundleNotice] = useState("");
  const [bundleLoading, setBundleLoading] = useState(false);
  const [bundleError, setBundleError] = useState("");
  const [exportError, setExportError] = useState("");
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [complianceLoading, setComplianceLoading] = useState(true);
  const [trendsLoading, setTrendsLoading] = useState(true);
  const [matrixWidths] = useState<Record<string, number>>(() => loadColWidths(MATRIX_COLS_KEY));
  const [complianceWidths] = useState<Record<string, number>>(() => loadColWidths(COMPLIANCE_COLS_KEY));
  const [matrixSort, setMatrixSort] = useState<SortDescriptor | undefined>(undefined);
  const [complianceSort, setComplianceSort] = useState<SortDescriptor | undefined>(undefined);
  function handleMatrixSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setMatrixSort((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }
  function handleComplianceSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setComplianceSort((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }

  function loadAll() {
    setSummaryLoading(true);
    // P2 Task 14: a 2xx whose body is not the contract is an ERROR, not an
    // empty report. `burndown` is a list this route always sends, so a body
    // without one is a broken/misrouted read — `d.burndown || []` turned that
    // into an empty page, and the page then captioned it with a period.
    fetchApi(`/reports/summary?period=${period}`)
      .then((d: any) => { requireArrayField(d, "burndown", `/reports/summary?period=${period}`); setSummary(d); })
      .catch(() => { setSummary(null); })
      .finally(() => setSummaryLoading(false));
    setComplianceLoading(true);
    // Same pattern as summary: on failure the state stays null and loading
    // flips false → the card renders an error state, never an infinite
    // skeleton. `reports` is the list the compliance table renders, so its
    // absence is a failed read and NOT "this tenant has no history".
    fetchApi(`/reports/compliance?period=${period}`)
      .then((d: any) => { requireArrayField(d, "reports", `/reports/compliance?period=${period}`); setCompliance(d); })
      .catch(() => { setCompliance(null); })
      .finally(() => setComplianceLoading(false));
    setTrendsLoading(true);
    fetchApi(`/reports/trends?period=${period}`)
      .then((d: any) => { requireArrayField(d, "burndown", `/reports/trends?period=${period}`); setTrends(d); })
      .catch(() => { setTrends(null); })
      .finally(() => setTrendsLoading(false));
  }

  useEffect(loadAll, [period]);

  // Device list for the evidence-bundle selector. Auxiliary: a failure leaves
  // the bundle button blocked WITH its reason and never takes the page down.
  //
  // No `?limit=`: `GET /devices` does not paginate (inventory/routes.ts reads
  // the tenant's devices with no `take`), so `limit=200` was a number that
  // looked like a cap and was not one — and would have become a silent
  // truncation the day the route grew pagination. `requireArrayField` is the
  // same rule the summary cards use: a body with no `devices` list is a failed
  // read, not a tenant with no hosts.
  useEffect(() => {
    let alive = true;
    setBundleDevicesState("loading");
    setBundleDevicesError("");
    fetchApi(`/devices`)
      .then((d: any) => {
        if (!alive) return;
        setBundleDevices(requireArrayField(d, "devices", "/devices").map((x: any) => ({ id: String(x.id), hostname: String(x.hostname || x.id) })));
        setBundleDevicesState("ready");
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setBundleDevices([]);
        setBundleDevicesError(describeApiFailure(e, "Cannot read the host list, so the evidence-bundle device scope is unavailable. Retry, and check the API."));
        setBundleDevicesState("unavailable");
      });
    return () => { alive = false; };
  }, []);

  async function handleExportCsv() {
    setExportError("");
    if (!canExport) {
      setExportError(csvExportRefusal);
      return;
    }
    try {
      const res = await fetchRaw(`/reports/export/csv`);
      // Never save an error page as .csv — check ok, then the MEDIA TYPE.
      // `res.ok` alone is not enough and the old guard was not either: it only
      // fired when the type was wrong AND the body was empty, so a 200 HTML
      // proxy error page (non-empty) was written to the operator's disk as
      // `vmr-findings-all.csv` and opened as a fleet with zero findings.
      if (!res.ok) {
        let detail = "";
        try { detail = (await res.text()).slice(0, 100); } catch {}
        setExportError(`CSV export failed (${res.status})${detail ? `: ${detail}` : ""}`);
        return;
      }
      const blob = await res.blob();
      const refusal = downloadContractRefusal("csv", res.headers.get("Content-Type") || "", blob.size);
      if (refusal) { setExportError(refusal.reason); return; }
      const url = URL.createObjectURL(new Blob([blob], { type: "text/csv" }));
      const a = document.createElement("a");
      a.href = url;
      // `GET /reports/export/csv` takes no `?period=` — it is every finding
      // the caller may see. The filename used to carry the selected period
      // anyway, so a 7d operator received `…-7d.csv` holding all-time rows.
      a.download = findingsCsvFilename(EXPORT_SCOPE);
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      setExportError("CSV export failed — cannot reach API");
    }
  }

  async function loadPdf() {
    setLoadingPdf(true);
    setPdfError("");
    setPdf(null);
    try {
      // P2 Task 14: the PDF is stamped with its period on the cover, and the
      // server defaults an unstated period to 30d. Asking for it with no
      // period handed a 90d operator a document labelled 30d.
      const j = await fetchApi(`/reports/compliance/pdf?period=${period}`);
      setPdf(j);
    } catch (e: any) {
      setPdfError(e?.status ? `PDF generation failed (${e.status})${e.message ? `: ${String(e.message).slice(0, 100)}` : ""}` : "PDF generation failed — cannot reach API");
    }
    setLoadingPdf(false);
  }

  async function handleBundleVerify() {
    setBundleLoading(true);
    setBundleHash("");
    setBundleNotice("");
    setBundleError("");
    // The unscoped bundle is SuperAdmin-only, and a device that is not in the
    // list this account can see is refused by the server as not found — so the
    // console refuses it first, with the reason, instead of spending a round
    // trip to be told 404.
    const req = bundleZipRequest(role, bundleDeviceId, bundleDevices.map((d) => d.id));
    if (req.blocked) {
      setBundleError(req.blocked);
      setBundleLoading(false);
      return;
    }
    try {
      const res = await fetchRaw(req.path);
      // Never save an error page as .zip — check ok, then the MEDIA TYPE.
      // This one used `res.ok` alone, so a 200 HTML body was written to disk as
      // `vmr-evidence-…zip` AND its SHA-256 was printed inline as
      // `sha256(bundle.zip)`: an integrity attestation for bytes that are not a
      // bundle, which is worse than no attestation because it looks verified.
      if (!res.ok) {
        let detail = "";
        try { detail = (await res.text()).slice(0, 100); } catch {}
        setBundleError(`Bundle download failed (${res.status})${detail ? `: ${detail}` : ""}`);
        return;
      }
      const buf = await res.arrayBuffer();
      const refusal = downloadContractRefusal("zip", res.headers.get("Content-Type") || "", buf.byteLength);
      if (refusal) { setBundleError(refusal.reason); return; }
      // A capped bundle is not a wrong bundle, but its hash is the hash of a
      // PARTIAL archive — so the cap is stated, in the same place the hash is.
      setBundleNotice(bundleTruncationNotice(res.headers) || "");
      // try to get header hash first
      const headerHash = res.headers.get("X-Bundle-SHA256") || res.headers.get("X-Content-SHA256");
      if (headerHash) {
        setBundleHash(headerHash);
      } else {
        // compute sha256 client-side
        const hashBuf = await crypto.subtle.digest("SHA-256", buf);
        const hashHex = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, "0")).join("");
        setBundleHash(hashHex);
      }
      // also trigger download
      const blob = new Blob([buf], { type: "application/zip" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      // The bundle is one device's whole evidence tree, so its scope is the
      // device — not the report period.
      a.download = evidenceBundleFilename(EXPORT_SCOPE, bundleDeviceId);
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e: any) {
      setBundleError("Bundle download failed — cannot reach API");
    }
    setBundleLoading(false);
  }

  // KPI helper: missing values render bare "—", never "—%" or "—h".
  function kpi(v: any, suffix = ""): string {
    return v === null || v === undefined || v === "" ? "—" : `${v}${suffix}`;
  }

  const burndownData = trends?.burndown || summary?.burndown || compliance?.burndown || [];
  // P2 Task 14: the caption and the window both come from the response, and
  // each card is captioned from the read IT is built from — a card that failed
  // to load has no period to claim, whatever its neighbours managed to read.
  const summaryWindow = windowOf(summary);
  const complianceWindow = windowOf(compliance);
  const kpiCaption = periodCaption(summaryWindow?.period ?? null, period, summary != null);
  const complianceCaption = periodCaption(complianceWindow?.period ?? null, period, compliance != null);
  // Flows are the numbers the period is allowed to move; a `null` there is the
  // server saying it could not count them, and it renders as "—", not as 0.
  const flow = {
    introduced: summary?.findings?.introduced,
    active: summary?.findings?.active,
    fixed: summary?.findings?.fixedInWindow,
    tasks: summary?.remediation?.createdInWindow,
  };
  const flowReadable = flow.introduced != null || flow.active != null || flow.fixed != null || flow.tasks != null;
  const osData = summary?.distribution?.os ? [
    { name: "Windows", value: summary.distribution.os.Windows || 0 },
    { name: "Linux", value: summary.distribution.os.Linux || 0 },
    { name: "Other", value: summary.distribution.os.other || 0 },
  ].filter(d => d.value > 0) : [];

  // Criticality distribution: 1-4 tiers
  const critData = summary?.distribution?.criticality ? Object.entries(summary.distribution.criticality).map(([k,v]) => ({ tier: `T${k}`, count: v as number })) : [];

  const kpiCards = summary ? [
    ["Compliance %", kpi(summary?.compliance?.conformite ?? summary?.compliance?.slaCompliance, "%"), "display text-xl font-bold text-accent"],
    ["Open highest-risk", kpi(summary?.findings?.criticalOpen ?? summary?.findings?.critical), "display text-xl font-bold"],
    ["Fixed highest-risk", kpi(summary?.findings?.criticalFixed ?? summary?.findings?.fixed7d), "display text-xl font-bold text-accent"],
    ["Auto rate", kpi(summary?.remediation?.autoRate, "%"), "display text-xl font-bold"],
    ["Playbook success", kpi(summary?.remediation?.playbookSuccessRate, "%"), "display text-xl font-bold text-accent"],
    ["MTTR", kpi(summary?.remediation?.mttrHours, "h"), "display text-xl font-bold"],
    ["Non-compliant", kpi(summary?.compliance?.nonConformes), "display text-xl font-bold text-danger"],
    ["Reappeared", kpi(summary?.findings?.reappeared ?? 0), "display text-xl font-bold"],
    ["Detection to fix", kpi(summary?.remediation?.detectionToCorrectionHours ?? summary?.remediation?.mttrHours, "h"), "display text-xl font-bold"],
    ["Post validation", kpi(summary?.remediation?.validationRate, "%"), "display text-xl font-bold text-accent"],
  ] : [];

  // Capped-totals clarity (A13 UI): findings.total / devices.total describe
  // the capped slice while fleet.total / totalUncapped are exact. Render
  // "1000 of 7687" + a clarifier so the strip/matrix can't be misread.
  const findingsTotal = summary?.findings?.total;
  const findingsUncapped = summary?.findings?.totalUncapped ?? summary?.findings?.fleet?.total;
  const findingsCapped = Boolean(summary?.findings?.totalCapped)
    && typeof findingsUncapped === "number" && typeof findingsTotal === "number"
    && findingsUncapped > findingsTotal;
  const findingsLabel = findingsTotal == null || findingsTotal === undefined ? "—"
    : findingsCapped ? `${findingsTotal} of ${findingsUncapped}` : `${findingsTotal}`;
  const devicesTotal = summary?.devices?.total;
  const devicesUncapped = summary?.devices?.totalUncapped;
  const devicesCapped = Boolean(summary?.devices?.totalCapped)
    && typeof devicesUncapped === "number" && typeof devicesTotal === "number"
    && devicesUncapped > devicesTotal;
  const devicesLabel = devicesTotal == null || devicesTotal === undefined ? "—"
    : devicesCapped ? `${devicesTotal} of ${devicesUncapped}` : `${devicesTotal}`;

  const matrixSortGetters: Record<string, (row: any) => unknown> = {
    os: (row: any) => row.os,
    total: (row: any) => matrixTotal(row),
  };
  const matrixSortGetter = matrixSort ? matrixSortGetters[String(matrixSort.column)] : undefined;
  const matrixSortDir = matrixSort?.direction;
  const matrixRows: any[] = summary?.osSeverityMatrix || [];
  const sortedMatrix = matrixSortGetter && matrixSortDir
    ? [...matrixRows].sort((a, b) => {
        const c = compareCells(matrixSortGetter(a), matrixSortGetter(b));
        return matrixSortDir === "descending" ? -c : c;
      })
    : matrixRows;

  const matrixSum = matrixRows.reduce((a: number, r: any) => a + matrixTotal(r), 0);

  const complianceSortGetters: Record<string, (r: any) => unknown> = {
    period: (r: any) => r.period,
    generated: (r: any) => r.generatedAt,
  };
  const complianceSortGetter = complianceSort ? complianceSortGetters[String(complianceSort.column)] : undefined;
  const complianceSortDir = complianceSort?.direction;
  const complianceRows: any[] = compliance?.reports || [];
  const sortedCompliance = complianceSortGetter && complianceSortDir
    ? [...complianceRows].sort((a, b) => {
        const c = compareCells(complianceSortGetter(a), complianceSortGetter(b));
        return complianceSortDir === "descending" ? -c : c;
      })
    : complianceRows;

  return (
    <Shell active="/reports">
      <PageHeader title="Reports & Compliance" subtitle="Executive summaries, CIS benchmarks, SLA compliance, exports" />
      <Content>
        {/* 10 KPIs §10 */}
        <Card title="KPIs — 10 compliance metrics" subtitle={`${kpiCaption}${summaryWindow && summaryWindow.period === period ? ` • window ${summaryWindow.label}` : ""} • source: ${summary?.source || "—"}`}
          actions={<ButtonGroup className="mono text-xs"><HeroButton variant={period==="7d" ? "primary" : "outline"} size="sm" onPress={() => setPeriod("7d")}>7d</HeroButton><HeroButton variant={period==="30d" ? "primary" : "outline"} size="sm" onPress={() => setPeriod("30d")}>30d</HeroButton><HeroButton variant={period==="90d" ? "primary" : "outline"} size="sm" onPress={() => setPeriod("90d")}>90d</HeroButton><HeroButton variant={period==="all" ? "primary" : "outline"} size="sm" onPress={() => setPeriod("all")}>All</HeroButton></ButtonGroup>}>
          {summary ? (
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
              {kpiCards.map(([label, value, cls]) => (
                <div key={label as string} className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2.5">
                  <div className="text-2xs font-mono uppercase text-text-muted">{label}</div>
                  <div className={cls as string}>{value as string}</div>
                </div>
              ))}
            </div>
          ) : summaryLoading ? <Skeleton className="h-24" />
          : <EmptyState title="Could not load report summary" description="The summary request failed — KPIs are unavailable, not zero." action={<Button variant="primary" onClick={loadAll}><RotateCcw size={14} className="shrink-0" />Retry</Button>} />}
          {flowReadable && (
            <div className="mt-3 mono text-2xs text-text-muted">
              In the selected window: {kpi(flow.introduced)} introduced • {kpi(flow.active)} active • {kpi(flow.fixed)} fixed • {kpi(flow.tasks)} tasks created
            </div>
          )}
          {/* The stocks above are period-invariant by contract: a shorter window
              must never read as a smaller fleet. This used to render only when
              the flow read succeeded, so the explanation vanished exactly when
              the numbers were least trustworthy. */}
          {summary && (
            <div className="mt-1 mono text-2xs text-text-muted">The 10 KPIs above are all-time counts, as of the window&apos;s upper bound — not period totals.</div>
          )}
          {summary && <div className="mt-3 mono text-2xs text-text-muted">Risk {summary.riskScore} • SLA {summary?.compliance?.slaCompliance ?? "—"}% • CIS {summary?.compliance?.cisScore ?? "—"} • {devicesLabel} hosts • {findingsLabel} findings{findingsCapped ? " (capped sample — matrix sums to the capped slice)" : ""} • MTTR {summary?.remediation?.mttrHours ?? "—"}h • auto {summary?.remediation?.autoRate ?? "—"}% • playbooks {summary?.remediation?.playbookSuccessRate ?? "—"}% • reappeared {summary?.findings?.reappeared ?? 0}</div>}
        </Card>

        {/* Burndown full-width */}
        <Card title="Risk Burndown — 4 weeks" subtitle="Burndown [week, open, closed, riskAvg] • its own fixed 4-week window (not the selected period) • full-width">
          {burndownData.length ? (
            <div className="h-[220px] mt-2">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={burndownData} onClick={(s: any) => { const p = s?.activePayload?.[0]?.payload; if (p?.week) setSelWeek((cur) => (cur === p.week ? null : p.week)); }} style={{ cursor: "pointer" }}>
                  <defs><linearGradient id="burn" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#F59E0B" stopOpacity={0.35}/><stop offset="100%" stopColor="#F59E0B" stopOpacity={0}/></linearGradient></defs>
                  <XAxis dataKey="week" tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} width={30} />
                  <Tooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
                  <Area type="monotone" dataKey="riskAvg" name="riskAvg" stroke="#F59E0B" fill="url(#burn)" strokeWidth={2} dot={{ r: 3, cursor: "pointer" }} activeDot={{ r: 5, cursor: "pointer" }} />
                  <Area type="monotone" dataKey="open" name="open" stroke="#DC2626" fill="transparent" strokeWidth={1.5} dot={false} />
                  <Area type="monotone" dataKey="closed" name="closed" stroke="#14B8A6" fill="transparent" strokeWidth={1.5} dot={false} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (trendsLoading || summaryLoading || complianceLoading) ? <Skeleton className="h-[220px]" />
          : <EmptyState title="Could not load trend data" description="The burndown request failed — the chart is unavailable, not empty." action={<Button variant="primary" onClick={loadAll}><RotateCcw size={14} className="shrink-0" />Retry</Button>} />}
          {burndownData.length ? <div className="mt-2 flex gap-4 mono text-2xs text-text-muted"><span className="flex items-center gap-1"><span className="w-3 h-0.5 bg-amber-500" /> riskAvg</span><span className="flex items-center gap-1"><span className="w-3 h-0.5 bg-[var(--danger)]" /> open</span><span className="flex items-center gap-1"><span className="w-3 h-0.5 bg-[var(--accent)]" /> closed</span><span className="ml-auto">click a point for week detail</span></div> : null}
          {(() => {
            const sel = selWeek ? burndownData.find((b: any) => b.week === selWeek) : null;
            if (!sel) return null;
            const idx = burndownData.indexOf(sel);
            const prev = idx > 0 ? burndownData[idx - 1] : null;
            const delta = prev ? Math.round(((sel.riskAvg ?? 0) - (prev.riskAvg ?? 0)) * 10) / 10 : null;
            return (
              <div className="mt-2 mono text-2xs rounded border border-[var(--border-default)] bg-[var(--bg-app)] px-2 py-1.5 text-text-primary">
                Week {sel.week}: risk avg {sel.riskAvg ?? "—"}
                {delta != null && <span className={delta <= 0 ? " text-teal-600 dark:text-teal-400" : " text-vermilion"}> ({delta > 0 ? "▲ +" : "▼ "}{delta} vs {prev?.week})</span>}
                {" "}<span className="text-text-muted">•</span> {sel.open ?? 0} open <span className="text-text-muted">•</span> {sel.closed ?? 0} closed
              </div>
            );
          })()}
        </Card>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Distribution donut Windows/Linux + Criticality bar */}
          <Card title="OS distribution" subtitle="Windows / Linux • click a slice to filter devices">
            {osData.length ? (
              <div className="h-[180px]">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={osData} cx="50%" cy="50%" innerRadius={50} outerRadius={70} dataKey="value" onClick={(d: any) => { const name = d?.name ?? d?.payload?.name; if (name) router.push(`/devices?os=${encodeURIComponent(name)}`); }} cursor="pointer">
                      {osData.map((d: any) => <Cell key={d.name} fill={d.name === "Windows" ? "var(--accent)" : d.name === "Linux" ? "var(--warning)" : "var(--text-muted)"} cursor="pointer" />)}
                    </Pie>
                    <Tooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
                    <Legend formatter={(v: string, entry: any) => `${v}: ${entry?.payload?.value ?? ""}`} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            ) : <div className="mono text-xs text-text-muted p-6 text-center">No OS data — add hosts to generate distribution</div>}
          </Card>
          <Card title="Criticality distribution" subtitle="T1-T4 • click a bar to filter devices">
            {critData.length ? (
              <div className="h-[180px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={critData}>
                    <XAxis dataKey="tier" tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} width={24} />
                    <Tooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
                    <Bar dataKey="count" fill="#14B8A6" radius={[4,4,0,0]} cursor="pointer" onClick={(d: any) => { const tier = d?.tier ?? d?.payload?.tier; if (tier) router.push(`/devices?tier=${encodeURIComponent(tier)}`); }} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : <div className="mono text-xs text-text-muted p-6 text-center">No criticality data</div>}
          </Card>
        </div>

        {/* OS × risk-band matrix: findings per OS row and risk-band column (bands are riskScore thresholds, not CVSS severity) */}
        <Card title="Findings by OS and risk band" subtitle={findingsCapped ? `Which operating systems carry the highest-risk load • showing ${findingsLabel} findings (capped sample)` : "Which operating systems carry the highest-risk load"}>
          {sortedMatrix.length ? (
            <>
            <div className="overflow-auto">
              <Table>
                  <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(MATRIX_COLS_KEY, widths)}>
                  <Table.Content aria-label="Findings by OS and risk band" className="min-w-[560px]" sortDescriptor={matrixSort} onSortChange={handleMatrixSortChange}>
                    <Table.Header>
                      <Table.Column isRowHeader id="os" allowsSorting defaultWidth={matrixWidths.os ?? "1fr"} minWidth={110}>
                        {({sortDirection}) => (
                          <><Table.SortableColumnHeader sortDirection={sortDirection}>OS</Table.SortableColumnHeader><Table.ColumnResizer /></>
                        )}
                      </Table.Column>
                      <Table.Column id="critical" defaultWidth={matrixWidths.critical ?? "1fr"} minWidth={90}>
                        Risk ≥90
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="high" defaultWidth={matrixWidths.high ?? "1fr"} minWidth={90}>
                        Risk 70–89
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="medium" defaultWidth={matrixWidths.medium ?? "1fr"} minWidth={90}>
                        Risk 40–69
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="low" defaultWidth={matrixWidths.low ?? "1fr"} minWidth={80}>
                        Risk &lt;40
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="total" allowsSorting defaultWidth={matrixWidths.total ?? "1fr"} minWidth={80}>
                        {({sortDirection}) => (
                          <><Table.SortableColumnHeader sortDirection={sortDirection}>Total</Table.SortableColumnHeader><Table.ColumnResizer /></>
                        )}
                      </Table.Column>
                    </Table.Header>
                    <Table.Body>
                      {sortedMatrix.map((row: any) => (
                        <Table.Row key={row.os} id={row.os}>
                          <Table.Cell><span className="font-medium">{row.os}</span></Table.Cell>
                          <Table.Cell><span className="mono text-xs">{row.critical}</span></Table.Cell>
                          <Table.Cell><span className="mono text-xs">{row.high}</span></Table.Cell>
                          <Table.Cell><span className="mono text-xs">{row.medium}</span></Table.Cell>
                          <Table.Cell><span className="mono text-xs">{row.low}</span></Table.Cell>
                          <Table.Cell><span className="mono text-xs font-semibold">{matrixTotal(row)}</span></Table.Cell>
                        </Table.Row>
                      ))}
                    </Table.Body>
                  </Table.Content>
                  </Table.ResizableContainer>
              </Table>
            </div>
            {findingsCapped && <div className="mt-2 mono text-2xs text-text-muted">Matrix sums to the capped slice ({matrixSum} of {findingsUncapped} fleet findings) — not the full fleet.</div>}
            </>
          ) : <div className="mono text-xs text-text-muted p-6 text-center">No OS/risk-band data — add hosts to generate distribution</div>}
        </Card>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 space-y-4">
            {/* Compliance table per-report hash */}
            {/* The count is only stated when the read produced a list. On a
                failed read the old caption read "Period 30d • 0 reports",
                which is the FE-014/FE-023 lie in a new place: a window of
                zero presented as a population of zero. */}
            <Card title="Compliance — reports" subtitle={compliance ? `${complianceCaption} • ${complianceRows.length} reports • hash per-report` : `${complianceCaption} • report count unavailable`}>
              {compliance ? (
                <div className="overflow-auto">
                  <Table>
                      <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(COMPLIANCE_COLS_KEY, widths)}>
                      <Table.Content aria-label="Compliance reports" className="min-w-[760px]" sortDescriptor={complianceSort} onSortChange={handleComplianceSortChange}>
                        <Table.Header>
                          <Table.Column isRowHeader id="period" allowsSorting defaultWidth={complianceWidths.period ?? "1fr"} minWidth={100}>
                            {({sortDirection}) => (
                              <><Table.SortableColumnHeader sortDirection={sortDirection}>Period</Table.SortableColumnHeader><Table.ColumnResizer /></>
                            )}
                          </Table.Column>
                          <Table.Column id="cis" defaultWidth={complianceWidths.cis ?? "1fr"} minWidth={70}>
                            CIS
                            <Table.ColumnResizer />
                          </Table.Column>
                          <Table.Column id="sla" defaultWidth={complianceWidths.sla ?? "1fr"} minWidth={70}>
                            SLA
                            <Table.ColumnResizer />
                          </Table.Column>
                          <Table.Column id="hosts" defaultWidth={complianceWidths.hosts ?? "1fr"} minWidth={70}>
                            Hosts
                            <Table.ColumnResizer />
                          </Table.Column>
                          <Table.Column id="findings" defaultWidth={complianceWidths.findings ?? "1fr"} minWidth={80}>
                            Findings
                            <Table.ColumnResizer />
                          </Table.Column>
                          <Table.Column id="fixed" defaultWidth={complianceWidths.fixed ?? "1fr"} minWidth={70}>
                            Fixed
                            <Table.ColumnResizer />
                          </Table.Column>
                          <Table.Column id="hash" defaultWidth={complianceWidths.hash ?? "1fr"} minWidth={110}>
                            Hash
                            <Table.ColumnResizer />
                          </Table.Column>
                          <Table.Column id="generated" allowsSorting defaultWidth={complianceWidths.generated ?? "1fr"} minWidth={140}>
                            {({sortDirection}) => (
                              <><Table.SortableColumnHeader sortDirection={sortDirection}>Generated</Table.SortableColumnHeader><Table.ColumnResizer /></>
                            )}
                          </Table.Column>
                        </Table.Header>
                        <Table.Body renderEmptyState={() => (
                          <div className="text-center py-3 text-text-muted text-xs">No reports yet — verify a remediation to persist ComplianceReport</div>
                        )}>
                          {sortedCompliance.map((r: any) => (
                            <Table.Row key={r.id} id={r.id}>
                              <Table.Cell className="mono"><Chip color="default" variant="soft" size="sm">{r.period}</Chip></Table.Cell>
                              <Table.Cell className="mono">{r.cisScore ?? compliance.cis?.score ?? '—'}</Table.Cell>
                              <Table.Cell className="mono">{r.slaCompliance ?? compliance.sla?.compliance ?? '—'}%</Table.Cell>
                              <Table.Cell>{r.totalDevices}</Table.Cell>
                              <Table.Cell>{r.totalFindings}</Table.Cell>
                              <Table.Cell className="text-accent">{r.fixedCount}</Table.Cell>
                              <Table.Cell className="mono text-2xs">{r.hash?.slice(0,16) || '—'}<span className="text-text-muted">…</span></Table.Cell>
                              <Table.Cell className="mono text-2xs text-text-muted">{r.generatedAt ? new Date(r.generatedAt).toLocaleString() : '—'}</Table.Cell>
                            </Table.Row>
                          ))}
                        </Table.Body>
                      </Table.Content>
                      </Table.ResizableContainer>
                  </Table>
                </div>
              ) : complianceLoading ? <Skeleton className="h-24" />
              : <EmptyState title="Could not load compliance reports" description="The compliance request failed — reports are unavailable, not empty." action={<Button variant="primary" onClick={loadAll}><RotateCcw size={14} className="shrink-0" />Retry</Button>} />}
            </Card>

            {/* CIS benchmarks */}
            <Card title="CIS benchmarks">
              {compliance ? (compliance?.cis?.benchmarks || []).map((b: any) => (
                <div key={b.id} className="flex justify-between items-center py-1.5 border-b border-[var(--border-default)] last:border-0">
                  <span className="mono text-xs text-text-primary">{b.id}</span>
                  <span className={`text-xs font-mono ${b.passed / b.total > 0.8 ? "text-accent" : "text-amber-600 dark:text-amber-400"}`}>{b.passed}/{b.total}</span>
                </div>
              )) : complianceLoading ? <Skeleton />
              : <div className="mono text-xs text-text-muted p-6 text-center">Compliance data unavailable — fix the API and retry</div>}
            </Card>

            {/* Exports + bundle verify */}
            <Card title="Exports & bundle verify">
              <div className="flex flex-wrap gap-2">
                {canExport ? (
                  <Button onClick={handleExportCsv}><Download size={14} className="shrink-0" />Export CSV</Button>
                ) : (
                  /* The control is REPLACED BY ITS REASON, not merely hidden: an
                     Auditor reading this page should learn what the export would
                     do, that the API refuses them, and which role would unlock
                     it — rather than wonder where the button went. The gate
                     itself is CLIENT-side; `requireRole` on the route is the
                     real one.
                     FE-010, and the instance the FE-010 sweep could not see
                     because this is a visible <span> rather than a `reason`
                     passed to `unavailableAction`: the sentence used to be
                     hand-written around `minRoleFor(...)`, naming a role and
                     nothing else. It is now `reasonText` over
                     `capabilityFor` — the SAME composition every other refusal
                     in the console uses — so the action, its consequence, the
                     minimum and the reader all come from the table. */
                  <span className="text-2xs mono text-text-muted self-center">{csvExportRefusal}</span>
                )}
                <Button loading={loadingPdf} onClick={loadPdf}><FileText size={14} className="shrink-0" />Generate compliance PDF</Button>
              </div>
              <div className="mt-3 flex flex-wrap items-end gap-2">
                {/* GET /reports/evidence/bundle.zip answers 400 `deviceId query
                    is required` for every non-SuperAdmin role: an unscoped
                    bundle is every tenant's evidence. Scope the request. */}
                <label className="flex flex-col gap-1">
                  <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">
                    Evidence bundle scope {bundleUnscopedAllowed ? "(optional — blank = all tenants, SuperAdmin only)" : "(required)"}
                  </span>
                  <select
                    aria-label="Evidence bundle device scope"
                    className="mono text-xs border border-[var(--border-default)] rounded bg-[var(--bg-surface)] px-2 py-1"
                    value={bundleDeviceId}
                    disabled={bundleDevicesState !== "ready"}
                    onChange={(e) => setBundleDeviceId(e.target.value)}
                  >
                    <option value="">{bundleUnscopedAllowed ? "All tenants (SuperAdmin)" : "Select a device…"}</option>
                    {bundleDevices.map((d) => (
                      <option key={d.id} value={d.id}>{d.hostname}</option>
                    ))}
                  </select>
                </label>
                {(() => {
                  const req = bundleZipRequest(role, bundleDeviceId, bundleDevices.map((d) => d.id));
                  return (
                    <Button onClick={handleBundleVerify} loading={bundleLoading} disabled={!!req.blocked} title={req.blocked || undefined}>
                      <ShieldCheck size={14} className="shrink-0" />Bundle verify — download + sha256
                    </Button>
                  );
                })()}
              </div>
              {/* A list that could not be read is a FAILURE, not a tenant with
                  no hosts. The button's own `blocked` reason covers the
                  "nothing picked" case, so this explains the third one. */}
              {bundleDevicesState === "unavailable" && (
                <div className="mt-2 text-2xs mono text-danger" role="alert">
                  The host list could not be read, so the evidence-bundle device scope is unavailable — a failed read, not a tenant with no hosts. ({bundleDevicesError}) Retry, or ask an operator with a readable host list.
                </div>
              )}
              {bundleUnscopedAllowed ? null : (
                <div className="mt-2 text-2xs mono text-text-muted">Pick a device — an unscoped bundle crosses tenants and is refused for your role.</div>
              )}
              {exportError && (
                <div className="mt-3"><Alert status="danger" className="flex-col items-center gap-2 py-4 text-center"><Alert.Indicator /><Alert.Content className="flex flex-col items-center text-center"><Alert.Description className="text-xs">{exportError}</Alert.Description></Alert.Content></Alert></div>
              )}
              {bundleError && (
                <div className="mt-3"><Alert status="danger" className="flex-col items-center gap-2 py-4 text-center"><Alert.Indicator /><Alert.Content className="flex flex-col items-center text-center"><Alert.Description className="text-xs">{bundleError}</Alert.Description></Alert.Content></Alert></div>
              )}
              {bundleNotice && (
                <div className="mt-3 text-xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2 text-text-secondary" role="alert">{bundleNotice}</div>
              )}
              {bundleHash && <div className="mt-3 text-xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2 flex items-center justify-between gap-2"><span className="text-text-secondary">sha256(bundle.zip)</span><span className="text-accent break-all">{bundleHash}</span><CopyButton text={bundleHash} label="Copy" /></div>}
              {pdfError && (
                <div className="mt-3"><Alert status="danger"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{pdfError}</Alert.Description></Alert.Content></Alert></div>
              )}
              {pdf && (
                <div className="mt-3"><Alert status="success"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs mono flex items-center justify-between gap-2"><span>{pdf.filename} — sha256 {pdf.hash}</span><span className="flex items-center gap-3"><CopyButton text={pdf.hash || ""} label="Copy hash" /><Link href={`data:application/pdf;base64,${pdf.pdf}`} download={pdf.filename} className="underline hover:no-underline font-medium">Download</Link></span></Alert.Description></Alert.Content></Alert></div>
              )}
              <div className="mt-3 mono text-2xs text-text-muted">Bundle verify downloads <code>bundle.zip</code> and shows <code>sha256(bundle)</code> inline — hash from header <code>X-Bundle-SHA256</code> or client <code>crypto.subtle.digest</code>.</div>
              <div className="mt-1 mono text-2xs text-text-muted">The CSV and the evidence bundle are all-time exports — neither route takes a period, so the period filter does not apply to them and their filenames say <code>all</code>.</div>
            </Card>
          </div>

          {/* Audience views */}
          <Card title="Who uses this" className="self-start">
            <div className="space-y-3 text-xs">
              {[
                ["Security team", "Findings queue KEV-first, risk-sorted. Triage and dismiss false positives."],
                ["IT operations", "Remediation kanban, maintenance windows, rollback with evidence."],
                ["Executives", "Risk burndown, MTTR, SLA compliance, coverage — business language."],
                ["Auditors", "Hash-chained audit, CIS score, evidence bundle, PDF with attestation."],
              ].map(([role, desc]) => (
                <div key={role} className="border-b border-[var(--border-default)] pb-2 last:border-0 last:pb-0">
                  <div className="font-medium text-text-primary">{role}</div>
                  <div className="text-text-secondary mt-0.5">{desc}</div>
                </div>
              ))}
              <div className="text-2xs text-text-muted pt-2 border-t border-[var(--border-default)]">RBAC: Viewer read-only · Auditor audit+reports · Analyst triage · Operator approve · SuperAdmin all</div>
              {summary && <div className="pt-3 border-t border-[var(--border-default)] space-y-1 mono text-2xs">
                <div>Compliance {summary?.compliance?.conformite ?? "—"}% • CIS {summary?.compliance?.cisScore ?? "—"} • SLA {summary?.compliance?.slaCompliance ?? "—"}%</div>
                <div>Highest-risk {summary?.findings?.critical ?? "—"} (open {summary?.findings?.criticalOpen ?? "—"} / fixed {summary?.findings?.criticalFixed ?? "—"})</div>
                <div>Auto rate {summary?.remediation?.autoRate ?? "—"}% • Playbook success {summary?.remediation?.playbookSuccessRate ?? "—"}% • MTTR {summary?.remediation?.mttrHours ?? "—"}h</div>
                <div>Non-compliant {summary?.compliance?.nonConformes ?? "—"} • OS distribution Windows {summary?.distribution?.os?.Windows ?? "—"} / Linux {summary?.distribution?.os?.Linux ?? "—"} • Reappeared {summary?.findings?.reappeared ?? 0}</div>
                <div>Detection to fix {summary?.remediation?.detectionToCorrectionHours ?? summary?.remediation?.mttrHours ?? "—"}h • Post validation {summary?.remediation?.validationRate ?? "—"}%</div>
              </div>}
            </div>
          </Card>
        </div>
      </Content>
    </Shell>
  );
}
