"use client";
import { useEffect, useState, useCallback, useRef } from "react";
import { Send, Workflow } from "lucide-react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, Skeleton, RefreshButton } from "../../components/ui";
import { Alert, Chip, Label, ListBox, Select, Table } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { useRole } from "../../components/rbac";
import { describeApiFailure, fetchApi, fetchRaw, requireArrayField } from "../../components/api";


type Provider = {
  id: string;
  name: string;
  subtitle: string;
  description: string;
  env: string;
  icon: string;
};

const PROVIDERS: Provider[] = [
  { id: "greenbone", name: "Greenbone", subtitle: "OpenVAS / GVM", description: "Greenbone OpenVAS Scanner 23 — OMP XML ingest, Trivy-compatible", env: "GVM_HOST", icon: "M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" },
  { id: "wazuh", name: "Wazuh / SIEM", subtitle: "SIEM • CEF", description: "Wazuh Manager 4.8 — POST /manager/api/v1/events + CEF:0|VMR|", env: "WAZUH_URL", icon: "M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" },
  { id: "ocs", name: "OCS Inventory", subtitle: "Inventory", description: "OCS Inventory NG 2.12 — GET /ocsapi/v1/computers → Device", env: "OCS_URL", icon: "M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01" },
  { id: "glpi", name: "GLPI", subtitle: "Ticketing", description: "GLPI 10 — initSession + POST /apirest.php/Ticket, stub if no env", env: "GLPI_URL", icon: "M15 5v2m0 4v2m0 4v2M5 5a2 2 0 00-2 2v3a2 2 0 110 4v3a2 2 0 002 2h14a2 2 0 002-2v-3a2 2 0 110-4V7a2 2 0 00-2-2H5z" },
  { id: "grafana", name: "Grafana", subtitle: "Dashboards", description: "Grafana 10 — POST /api/dashboards/db burndown, GET /api/health", env: "GRAFANA_URL", icon: "M7 12l3-3 3 3 4-4M8 21l4-4 4 4M3 4h18M4 4h16v12a1 1 0 01-1 1H5a1 1 0 01-1-1V4z" },
  { id: "tactical", name: "Tactical RMM", subtitle: "Endpoint Mgmt", description: "Tactical RMM — mesh scheduling, lab-full profile only", env: "TACTICAL_URL", icon: "M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z" },
];

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const DISPATCH_COLS_KEY = "vmr-cols:integrations:dispatches:v2";
function loadColWidths(): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(DISPATCH_COLS_KEY) : null;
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
    window.localStorage.setItem(DISPATCH_COLS_KEY, JSON.stringify(out));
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

export default function IntegrationsPage() {
  const { can, role } = useRole();
  // Dispatching to external systems is privileged — same bar as remediation approval.
  const canDispatch = can("dispatch");
  const roleLabel = role || "not signed in";
  const [testResults, setTestResults] = useState<Record<string, { loading: boolean; data?: any; error?: string }>>({});
  const [dispatches, setDispatches] = useState<any[]>([]);
  const [dispatchLoading, setDispatchLoading] = useState(true);
  const [dispatchError, setDispatchError] = useState("");
  const [n8nMsg, setN8nMsg] = useState("");
  const [dispatchMsg, setDispatchMsg] = useState("");
  const [openFindings, setOpenFindings] = useState<any[]>([]);
  const [pickedFindingId, setPickedFindingId] = useState<string>("");
  // The picker list is AUXILIARY, and its read state is kept separately from its
  // contents. The old `.catch(() => {})` plus `Array.isArray(d.findings) ? … :
  // []` meant a 500, a proxy HTML page, or a body with no `findings` key all
  // rendered the note "No open findings — Test CEF Dispatch will send a labeled
  // synthetic probe event": a failed read presented as a fleet with nothing
  // open. The CEF action is unaffected either way (that is the point), but the
  // operator must be able to tell WHICH of the two they are looking at.
  const [openFindingsState, setOpenFindingsState] = useState<"loading" | "ready" | "unavailable">("loading");
  const [openFindingsError, setOpenFindingsError] = useState("");
  // `GET /findings` is PAGINATED (vuln/routes.ts: DEFAULT_LIMIT 500, MAX_LIMIT
  // 1000) and its `total` is the pre-pagination count of the FILTERED set. So
  // the number this page states — how many open findings the picker is drawing
  // from — is the real one, and the picker says when it is showing a subset of
  // it. It used to state none, which is how a capped source becomes an
  // invisible one.
  const [openFindingsTotal, setOpenFindingsTotal] = useState<number | null>(null);
  const [colWidths] = useState<Record<string, number>>(loadColWidths);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }

  // P3: generation guard — the 15s poll can overlap a slow fetch; only the
  // latest generation paints (same pattern as dashboard/remediations).
  const dispSeq = useRef(0);
  // The dispatch table is a deliberately small recent-activity window, NOT a
  // paginated log. The server's `total` is `logs.length` (integration routes
  // /dispatches and /logs both answer `total: logs.length`), i.e. the size of
  // the window it just sent — there is no fleet-wide total to show. The label
  // used to read "5 shown • total 5", which reads like "5 of everything" and
  // understates a busy integration.
  const DISPATCH_WINDOW = 5;
  const fetchDispatches = useCallback(async () => {
    const my = ++dispSeq.current;
    const alive = () => my === dispSeq.current;
    setDispatchLoading(true);
    if (alive()) setDispatchError("");
    try {
      const j = await fetchApi(`/integrations/dispatches?limit=${DISPATCH_WINDOW}`);
      // The window is this page's whole content. `j.dispatches || []` turned a
      // `{}` body from a failed transport into "No dispatches", which reads as
      // a working SIEM link that has simply never fired. GET /dispatches always
      // sends `dispatches` (integration/routes.ts: `{ dispatches, total }`).
      if (alive()) setDispatches(requireArrayField(j, "dispatches", "/integrations/dispatches"));
    } catch {
      // fallback to logs endpoint
      try {
        const j2 = await fetchApi(`/integrations/logs?limit=${DISPATCH_WINDOW}`);
        if (alive()) setDispatches(requireArrayField(j2, "logs", "/integrations/logs"));
      } catch (e2) {
        // Both windows unreadable. The old `catch {}` left the page saying
        // "No dispatches — run a Test connection", i.e. pointing the operator
        // at their SIEM config when the API never answered at all.
        if (alive()) setDispatchError(describeApiFailure(e2, "Cannot reach the API to read the dispatch log (is the backend on :3001?)."));
      }
    }
    if (alive()) setDispatchLoading(false);
  }, []);

  useEffect(() => {
    fetchDispatches();
    const iv = setInterval(fetchDispatches, 15000);
    return () => clearInterval(iv);
  }, [fetchDispatches]);

  // Optional finding picker for the CEF dispatch: default to the first open
  // finding from GET /findings; when none exist the backend's labeled
  // synthetic probe is used instead (see handleDispatchAll).
  //
  // Only the PICKER depends on this read. The action does not, and must not:
  // a fleet with nothing open is exactly when you want to smoke-test the SIEM
  // link, and so is a moment when the findings read is failing.
  useEffect(() => {
    let alive = true;
    setOpenFindingsState("loading");
    setOpenFindingsError("");
    fetchApi("/findings?status=open&limit=50")
      .then((d: any) => {
        if (!alive) return;
        // A body with no `findings` list is a FAILED read, not an empty fleet:
        // this is the same `requireArrayField` rule the rest of the console
        // applies, and the one that stops a misrouted 200 from reading as
        // "clean".
        const list = requireArrayField(d, "findings", "/findings?status=open");
        const open = list.filter((f: any) => f.status === "open" || !f.status);
        setOpenFindingsTotal(typeof d.total === "number" && Number.isFinite(d.total) ? d.total : open.length);
        setOpenFindings(open.slice(0, 50));
        setOpenFindingsState("ready");
        if (open.length && !pickedFindingId) setPickedFindingId(open[0].id);
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setOpenFindings([]);
        setOpenFindingsTotal(null);
        setOpenFindingsError(describeApiFailure(e, "Could not read open findings, so the CEF dispatch will send a labeled synthetic probe instead."));
        setOpenFindingsState("unavailable");
      });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function dispatchesFor(providerId: string): any[] {
    // Each card shows only its own provider's dispatches (matched via the
    // provider field or the target URL) — the full list lives in the table below.
    const aliases: Record<string, string[]> = {
      greenbone: ["greenbone", "gvm", "openvas"],
      wazuh: ["wazuh", "siem"],
      ocs: ["ocs"],
      glpi: ["glpi"],
      grafana: ["grafana"],
      tactical: ["tactical", "rmm"],
    };
    const wants = aliases[providerId] || [providerId];
    return dispatches.filter((d: any) => {
      const prov = String(d.provider || "").toLowerCase();
      const url = String(d.url || "").toLowerCase();
      return wants.some(w => prov.includes(w) || url.includes(w));
    });
  }

  async function handleTest(providerId: string) {
    if (!canDispatch) return;
    setTestResults((s) => ({ ...s, [providerId]: { loading: true } }));
    try {
      const j = await fetchApi(`/integrations/${providerId}/test`);
      setTestResults((s) => ({ ...s, [providerId]: { loading: false, data: j } }));
      // refresh dispatches after test (test may trigger a dispatch)
      setTimeout(fetchDispatches, 600);
    } catch (e: any) {
      setTestResults((s) => ({ ...s, [providerId]: { loading: false, error: String(e?.message || e).slice(0, 120) } }));
    }
  }

  async function handleExportN8n() {
    setN8nMsg("");
    try {
      // fetchRaw: workflow downloads as a blob — never save an error page as .json.
      const res = await fetchRaw("/integrations/n8n/workflow");
      if (!res.ok) {
        let detail = "";
        try { detail = (await res.text()).slice(0, 80); } catch {}
        setN8nMsg(`Export failed (${res.status})${detail ? `: ${detail}` : ""}`);
        return;
      }
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "vmr-n8n-workflow.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setN8nMsg("Downloaded vmr-n8n-workflow.json");
      setTimeout(() => setN8nMsg(""), 2500);
    } catch (e: any) {
      setN8nMsg("Export failed: " + String(e).slice(0, 80));
    }
  }

  async function handleDispatchAll() {
    if (!canDispatch) return;
    const picked = openFindings.find((f: any) => f.id === pickedFindingId) || null;
    // Real finding when the picker has one; otherwise a clearly-labeled synthetic
    // probe — the same shape the backend dispatch endpoint already defaults to.
    const payload = picked
      ? { cve: picked.vulnerability?.cveId || picked.cve || "unknown", risk: picked.riskScore ?? null, host: picked.hostname || picked.device?.hostname || picked.deviceId || "unknown", findingId: picked.id }
      : { cve: "CVE-2024-3094", risk: 95, host: "synthetic-probe", test: true, synthetic: true };
    setDispatchMsg(picked ? `Dispatching CEF for ${payload.cve}…` : "Dispatching synthetic probe (no open findings — labeled test event)…");
    try {
      // BE-045: the answer's `delivered` IS the receipt, so the button reads it
      // instead of treating any 2xx as a dispatch. It used to say "Dispatched
      // CEF for <CVE> to SIEM" on every 2xx, including the air-gapped
      // `200 { delivered: false, code: INTEGRATION_NOT_CONFIGURED }` — so the
      // console told the operator an alert reached a SIEM that was never
      // contacted, and cleared the message before anyone checked. A not-delivered
      // answer now says what the receipt said, and the `role="alert"` note carries
      // it.
      const res: any = await fetchApi("/integrations/wazuh/dispatch", {
        method: "POST",
        json: { event: "remediation.dispatched", payload, format: "CEF" },
      });
      const what = picked ? `CEF for ${payload.cve}` : "the synthetic probe CEF";
      if (res?.delivered === true) {
        const at = res?.integration?.providerStatus ? ` (HTTP ${res.integration.providerStatus})` : "";
        setDispatchMsg(`Dispatched ${what} to SIEM${at}`);
      } else {
        const reason = res?.integration?.reason ? ` — ${res.integration.reason}` : "";
        setDispatchMsg(`NOT delivered: ${what}${reason}. ${res?.error || "The SIEM endpoint did not accept the event."}`);
      }
      fetchDispatches();
      setTimeout(() => setDispatchMsg(""), 4000);
    } catch (e: any) {
      setDispatchMsg(e?.status ? `Dispatch failed (${e.status})${e.message ? `: ${String(e.message).slice(0, 80)}` : ""}` : "Dispatch failed — cannot reach API");
    }
  }

  const dispatchSortGetters: Record<string, (d: any) => unknown> = {
    provider: (d: any) => d.provider || d.url || "",
    status: (d: any) => (d.ok ? 1 : 0),
  };
  const dispatchSortGetter = sortDescriptor ? dispatchSortGetters[String(sortDescriptor.column)] : undefined;
  const dispatchSortDir = sortDescriptor?.direction;
  const sortedDispatches = dispatchSortGetter && dispatchSortDir
    ? [...dispatches].sort((a, b) => {
        const c = compareCells(dispatchSortGetter(a), dispatchSortGetter(b));
        return dispatchSortDir === "descending" ? -c : c;
      })
    : dispatches;

  return (
    <Shell active="/integrations">
      <PageHeader
        title="Integrations"
        subtitle="Hub — Greenbone · Wazuh/SIEM (CEF) · OCS · GLPI · Grafana · Tactical RMM — air-gapped stub when --profile lab-full not set"
      />
      <Content>
        <div className="mono text-2xs text-text-muted">Dispatch activity below is global across all providers — per-provider history is shown on each card.</div>
        {/* The action row is NOT gated on having open findings. `handleDispatchAll`
            has a labeled synthetic-probe fallback for a clean fleet (and the
            backend dispatch endpoint defaults the same way), so hiding the
            control behind `openFindings.length > 0` removed the only way to
            smoke-test the SIEM link exactly when you most want to: on a fleet
            with nothing open. Only the finding PICKER is conditional. */}
        <div className="flex items-center gap-2 flex-wrap">
          {openFindings.length > 0 ? (
            <div className="w-full max-w-md">
              <Select value={pickedFindingId} onChange={(v) => { if (v != null) setPickedFindingId(String(v)); }}>
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted">CEF dispatch finding</Label>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    {openFindings.map((f: any) => (
                      <ListBox.Item key={f.id} id={f.id} textValue={`${f.vulnerability?.cveId || f.id} • risk ${f.riskScore ?? "—"} • ${f.hostname || f.device?.hostname || f.deviceId || ""}`}>
                        {f.vulnerability?.cveId || f.id} • risk {f.riskScore ?? "—"} • {f.hostname || f.device?.hostname || f.deviceId || ""}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    ))}
                  </ListBox>
                </Select.Popover>
              </Select>
              {/* The picker draws from a PAGINATED read (`GET /findings`, cap
                  1000), so the count stated here is the pre-pagination `total`
                  and the page says when the list on offer is a subset of it. A
                  picker silently holding 50 of 600 reads as a fleet of 50. */}
              {openFindingsTotal != null && openFindingsTotal > openFindings.length && (
                <div className="mt-1 text-2xs mono text-text-muted">Showing the first {openFindings.length} of {openFindingsTotal} open findings — the CEF event names one of these, not the fleet.</div>
              )}
            </div>
          ) : openFindingsState === "unavailable" ? (
            /* A failed read is NOT an empty fleet. The action below is identical
               either way — that is the whole point of this control — but the
               operator is told which of the two they have, so a green synthetic
               probe is never read as "nothing to report". */
            <span className="text-2xs mono text-danger max-w-md" role="alert">
              Could not read open findings ({openFindingsError || "the request failed"}). Test CEF Dispatch is still available and will send a labeled synthetic probe.
            </span>
          ) : openFindingsState === "loading" ? (
            <span className="text-2xs mono text-text-muted max-w-md">Reading open findings…</span>
          ) : (
            <span className="text-2xs mono text-text-muted max-w-md">
              No open findings — Test CEF Dispatch will send a labeled synthetic probe event.
            </span>
          )}
          <div className="flex items-center gap-2 ml-auto">
            <Button variant="secondary" size="sm" onClick={handleExportN8n}><Workflow size={14} className="shrink-0" />Export n8n workflow</Button>
            <span title={canDispatch ? "Send a CEF test event to the SIEM" : `Requires Operator role — you are ${roleLabel}`}>
              <Button variant="secondary" size="sm" disabled={!canDispatch} onClick={handleDispatchAll}><Send size={14} className="shrink-0" />Test CEF Dispatch</Button>
            </span>
          </div>
        </div>
        {n8nMsg && <div role="status" className="text-xs text-accent bg-accent/10 border border-accent/20 rounded px-3 py-2">{n8nMsg}</div>}
        {/* `role="status"`: the CEF result is a STATUS, not an error, and it now
            has to be readable as one — including the "NOT delivered" answer, which
            is the case an operator most needs announced and least used to get. */}
        {dispatchMsg && <div role="status" className="text-xs text-text-secondary bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2">{dispatchMsg}</div>}

        <div className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2 mono text-2xs text-text-muted">
          <span className="font-semibold text-text-secondary">Lab mode:</span> All adapters stub when env vars not set (<span className="mono">WAZUH_URL</span>,{" "}
          <span className="mono">GLPI_URL+APP_TOKEN+USER_TOKEN</span>, <span className="mono">GRAFANA_URL</span>, <span className="mono">OCS_URL</span>) — Windows-native dev without Docker keeps working. Set vars and run{" "}
          <span className="mono">docker compose --profile lab-full up</span> for real connections.
        </div>

        {/* Grid 2x3 */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {PROVIDERS.map((p) => {
            const tr = testResults[p.id];
            const ok = tr?.data?.ok;
            const latency = tr?.data?.latency;
            // Missing stub flag = unknown — never show green "connected" on ambiguity.
            const stubKnown = tr?.data && typeof tr.data.stub === "boolean" ? tr.data.stub : null;
            const isStub = stubKnown === true;
            const statusBadge = ok === undefined
              ? <Chip color="default" variant="soft" size="sm">idle</Chip>
              : !ok ? <Chip color="danger" variant="soft" size="sm">error</Chip>
              : stubKnown === null ? <Chip color="default" variant="soft" size="sm">unknown</Chip>
              : isStub ? <Chip color="default" variant="soft" size="sm">stub OK</Chip>
              : <Chip color="success" variant="soft" size="sm">connected</Chip>;
            const mine = dispatchesFor(p.id);
            return (
              <Card
                key={p.id}
                title={p.name}
                subtitle={`${p.subtitle} • ${p.env}`}
                className="flex flex-col"
                actions={statusBadge}
              >
                <div className="space-y-3">
                  <div className="flex items-start gap-3">
                    <div className="w-9 h-9 rounded bg-[var(--bg-code)] border border-[var(--border-default)] flex items-center justify-center shrink-0">
                      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className="text-text-secondary">
                        <path strokeLinecap="round" strokeLinejoin="round" d={p.icon} />
                      </svg>
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="text-xs text-text-secondary leading-relaxed">{p.description}</div>
                      <div className="mono text-2xs text-text-muted mt-1">env: {p.env}</div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <span title={canDispatch ? `Test the ${p.name} connection` : `Requires Operator role — you are ${roleLabel}`}>
                      <Button variant="secondary" aria-label="Test connection" loading={!!tr?.loading} disabled={!canDispatch} onClick={() => handleTest(p.id)}>
                        <Send size={14} className="shrink-0" />
                      </Button>
                    </span>
                    {latency !== undefined && (
                      <span className="mono text-xs text-text-secondary">
                        {latency} ms
                      </span>
                    )}
                    {isStub && <Chip color="default" variant="soft" size="sm">stub</Chip>}
                    {ok && !isStub && <Chip color="success" variant="soft" size="sm">{latency} ms</Chip>}
                  </div>

                  {tr?.data && (
                    <div className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 mono text-2xs space-y-1">
                      <div className="flex justify-between">
                        <span className="text-text-muted">Provider</span>
                        <span className="text-text-primary font-medium">{tr.data.provider || p.id}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-text-muted">Status</span>
                        <span className={ok ? "text-accent" : "text-danger"}>{ok ? "ok" : "fail"}</span>
                      </div>
                      {tr.data.url && <div className="truncate text-text-muted">url: {tr.data.url}</div>}
                      {tr.data.error && (
                        <Alert status="danger">
                          <Alert.Indicator />
                          <Alert.Content>
                            <Alert.Description className="text-xs">err: {String(tr.data.error).slice(0, 80)}</Alert.Description>
                          </Alert.Content>
                        </Alert>
                      )}
                    </div>
                  )}
                  {tr?.error && (
                    <Alert status="danger">
                      <Alert.Indicator />
                      <Alert.Content>
                        <Alert.Description className="text-xs">{tr.error}</Alert.Description>
                      </Alert.Content>
                    </Alert>
                  )}

                  <div className="pt-2 border-t border-[var(--border-default)]">
                    <div className="mono text-2xs text-text-muted mb-1">Dispatches — {p.name} only</div>
                    {dispatchLoading ? (
                      <Skeleton className="h-6" />
                    ) : dispatchError ? (
                      <div className="mono text-2xs text-danger">Dispatch history unavailable — see the error below.</div>
                    ) : mine.length === 0 ? (
                      <div className="mono text-2xs text-text-muted">No {p.name} dispatches yet — trigger a test.</div>
                    ) : (
                      <div className="space-y-1">
                        {mine.slice(0, 2).map((d: any, i: number) => (
                          <div key={i} className="flex items-center justify-between mono text-2xs bg-surface border border-[var(--border-default)] rounded px-2 py-1">
                            <span className="truncate text-text-secondary">{d.event || d.provider || "event"}</span>
                            <Chip color={d.ok ? "success" : "danger"} variant="soft" size="sm">{d.ok ? "ok" : "fail"}</Chip>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </Card>
            );
          })}
        </div>

        {/* Last 5 dispatches table */}
        <Card
          title="Recent dispatches"
          subtitle="Last 5 webhook / adapter deliveries — HMAC X-VMR-Signature sha256=HMAC(secret,rawBody), CEF when X-VMR-Format: CEF"
          actions={
            <div className="flex items-center gap-2">
              <RefreshButton loading={dispatchLoading} onClick={fetchDispatches} />
              <Button variant="secondary" onClick={handleExportN8n}><Workflow size={14} className="shrink-0" />n8n workflow export</Button>
            </div>
          }
          padding="p-0"
        >
          {dispatchLoading ? (
            <div className="p-4">
              <Skeleton className="h-8" />
            </div>
          ) : dispatchError ? (
            <div className="p-6 text-center" role="alert">
              <div className="mono text-xs text-danger">{dispatchError}</div>
              <div className="mono text-2xs text-text-muted mt-2">A failed read, not an empty dispatch log. Retry, and check the API.</div>
            </div>
          ) : dispatches.length === 0 ? (
            <div className="p-6 text-center">
              <div className="mono text-xs text-text-muted">No dispatches — run a Test connection or create a finding/remediation to trigger webhooks.</div>
              <div className="mono text-2xs text-text-muted mt-2">Stub URLs: siem.local, jira.local, hook-test, example.com, email — simulated without network (air-gapped).</div>
            </div>
          ) : (
            <Table>
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Recent dispatches" className="min-w-[720px]" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header>
                    <Table.Column isRowHeader id="time" defaultWidth={colWidths.time ?? "1fr"} minWidth={80}>
                      Time
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="event" defaultWidth={colWidths.event ?? "1fr"} minWidth={120}>
                      Event
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="provider" allowsSorting defaultWidth={colWidths.provider ?? "1fr"} minWidth={100}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Provider</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="format" defaultWidth={colWidths.format ?? "1fr"} minWidth={80}>
                      Format
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="target" defaultWidth={colWidths.target ?? "1fr"} minWidth={120}>
                      Target
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="status" allowsSorting defaultWidth={colWidths.status ?? "1fr"} minWidth={90}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="latency" defaultWidth={colWidths.latency ?? "1fr"} minWidth={80}>
                      Latency
                      <Table.ColumnResizer />
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {sortedDispatches.slice(0, 5).map((d: any, i: number) => (
                      <Table.Row key={i} id={i}>
                        <Table.Cell className="mono text-2xs text-text-muted">{d.timestamp ? new Date(d.timestamp).toLocaleTimeString() : "—"}</Table.Cell>
                        <Table.Cell className="mono text-xs text-text-primary">{d.event || "—"}</Table.Cell>
                        <Table.Cell><Chip color="default" variant="soft" size="sm">{d.provider || (d.url?.includes("siem") ? "siem" : d.url?.includes("glpi") ? "glpi" : d.url?.includes("grafana") ? "grafana" : "webhook")}</Chip></Table.Cell>
                        <Table.Cell className="mono text-2xs">{d.format || (d.cef ? "CEF" : "JSON")}</Table.Cell>
                        <Table.Cell><span className="block mono text-2xs text-text-secondary truncate max-w-[180px]">{d.url || "—"}</span></Table.Cell>
                        <Table.Cell>{d.ok ? <Chip color="success" variant="soft" size="sm">ok {d.status || 200}</Chip> : <Chip color="danger" variant="soft" size="sm">fail {d.status || 0}</Chip>}</Table.Cell>
                        <Table.Cell className="mono text-2xs">{d.latencyMs != null ? `${d.latencyMs} ms` : "—"}</Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
                </Table.ResizableContainer>
            </Table>
          )}
          <div className="px-4 py-2 border-t border-[var(--border-default)] mono text-2xs text-text-muted flex items-center justify-between">
            <span>HMAC: X-VMR-Signature = sha256=HMAC(secret,rawBody) • CEF: CEF:0|VMR|Remediation|1.0|...|cs1=CVE</span>
            <span>{dispatches.length} most recent shown{dispatches.length >= DISPATCH_WINDOW ? " — older dispatches are not listed here" : ""}</span>
          </div>
        </Card>

        <div className="mono text-2xs text-text-muted text-center">
          Windows-native dev without Docker keeps working — all adapters stub when env vars are missing (set them and run docker compose --profile lab-full up for real connections).
        </div>
      </Content>
    </Shell>
  );
}
