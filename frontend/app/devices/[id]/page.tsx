"use client";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { Alert, Chip, Input, Label, ListBox, Modal, ScrollShadow, SearchField, Select, Table, TextField, Tooltip } from "@heroui/react";
import { Shell, PageHeader, Content } from "../../../components/shell";
import { Card, Button } from "../../../components/ui";
import { Pager } from "../../../components/pager";
import { EvidenceDiff } from "../../../components/evidence-diff";
import { DeleteDeviceButton } from "../../../components/delete-device";
import { PopupToast } from "../../../components/toast";
import { EolExceptionModal, EolStateBadge, EOL_DATE_STATES, exceptionStateLabel, eolDateFromDaysSince } from "../../../components/eol-exception-modal";
import { humanAction, humanStatus, timeAgo, fmtDateTime, shortHash, prettyOs } from "../../../components/format";
import { authHeaders } from "../../../components/auth";
import { useRole } from "../../../components/rbac";
import { ArrowLeft, Check, FilePlus2, Radar, Undo2, Wrench } from "lucide-react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

const NO_EVIDENCE_MSG = "No evidence recorded yet — run a remediation and verify to generate before/after attestation";

function hasEvidenceContent(ev: any): boolean {
  if (!ev || typeof ev !== "object") return false;
  return Boolean(
    ev.preHash || ev.prePath || ev.preJson || ev.pre ||
    ev.postHash || ev.postPath || ev.postJson || ev.post ||
    ev.attestationSig || ev.attestation
  );
}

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

export default function DevicePage() {
  // Next 15+: route params are read via useParams() (params prop is async)
  const routeParams = useParams();
  const router = useRouter();
  const deviceId = String((routeParams as any)?.id || "");
  const [data, setData] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  const [evidence, setEvidence] = useState<any>(null);
  // Per-finding loading: a single shared boolean made EVERY "View evidence"
  // button spin when one was clicked. Track which finding is loading + shown.
  const [evLoadingId, setEvLoadingId] = useState<string | null>(null);
  const [evFor, setEvFor] = useState<string>("");
  const [evError, setEvError] = useState("");
  const [msg, setMsg] = useState("");
  const { can } = useRole();
  const canApprove = can("approve");
  const canDeleteDevice = can("delete_device");
  const evidenceRef = useRef<HTMLDivElement | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [findingsError, setFindingsError] = useState("");
  const [tasksError, setTasksError] = useState("");
  // Findings card pagination + search (server-side; see fetch above)
  const [findingsPageSize, setFindingsPageSize] = useState(20);
  const FINDINGS_PAGE_SIZE = findingsPageSize;
  const [findingsPage, setFindingsPage] = useState(1);
  const [findingsQ, setFindingsQ] = useState("");
  const [findingsQInput, setFindingsQInput] = useState("");
  const [findingsTotal, setFindingsTotal] = useState(0);
  const [reloadKey, setReloadKey] = useState(0);
  const [remFindingId, setRemFindingId] = useState("");
  const [rollbackOpen, setRollbackOpen] = useState(false);
  const [rollbackReason, setRollbackReason] = useState("operator rollback");
  const [excModalOpen, setExcModalOpen] = useState(false);

  function setStatusMsg(m: string) {
    setMsg(m);
    setTimeout(() => setMsg(""), 6000);
  }

  async function fetchEvidence(f: any, scroll = true) {
    setEvLoadingId(f.id);
    setEvFor(f.vulnerability?.cveId || f.id);
    setEvError("");
    const done = () => {
      setEvLoadingId(null);
      // Always scroll to the Evidence section — success OR "no evidence" — so
      // the click visibly does something. Mount-time prefetch passes
      // scroll=false so the page doesn't jump on load.
      if (scroll) requestAnimationFrame(() => evidenceRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
    };
    try {
      // Server returns 200 + { evidence: null } when nothing was recorded yet
      // (never remediated) — no 404, no legacy fallback (that route never
      // existed; the old fallback fetch was pure console noise).
      const res = await fetch(`${API}/reports/evidence/${deviceId}/${f.id}/diff`, { headers: authHeaders() });
      if (res.ok) {
        const j = await res.json();
        const ev = j.evidence || null;
        if (ev && hasEvidenceContent(ev)) {
          setEvidence(ev);
          done();
          return;
        }
      }
      setEvidence(null);
      setEvError(NO_EVIDENCE_MSG);
      done();
    } catch {
      setEvidence(null);
      setEvError(NO_EVIDENCE_MSG);
      done();
    }
  }

  useEffect(() => {
    setNotFound(false);
    setLoadError("");
    setFindingsError("");
    setTasksError("");
    autoEvidenceTried.current = false;
    fetch(`${API}/devices/${deviceId}`, { headers: authHeaders() })
      .then((r) => {
        if (r.status === 404) { setNotFound(true); return null; }
        if (!r.ok) throw new Error(String(r.status));
        return r.json();
      })
      .then((d) => { if (d) setData(d); })
      .catch(() => { setLoadError("Failed to load device. Check the API and retry."); });
    // Server-side pagination: the device's finding queue can hold thousands of
    // rows — the unpaginated fetch used to cap at the API's 500-row default and
    // the card showed "FINDINGS (500)" while the true count was 4187. limit/
    // offset page the SERVER's filtered set; server `total` is the real count.
    const p = new URLSearchParams({ deviceId, limit: String(FINDINGS_PAGE_SIZE), offset: String((findingsPage - 1) * FINDINGS_PAGE_SIZE) });
    if (findingsQ.trim()) p.set("q", findingsQ.trim());
    fetch(`${API}/findings?${p.toString()}`, { headers: authHeaders() })
      .then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then((d) => {
        const list = d.findings || [];
        setFindings(list);
        setFindingsTotal(typeof d.total === "number" ? d.total : list.length);
        setRemFindingId((cur) => cur || (list[0] ? list[0].id : ""));
        // NOTE: no blind evidence prefetch here (it used to fire a guaranteed
        // 404 on every page load for devices without evidence). See below.
      })
      .catch(() => { setFindingsError("Failed to load findings for this device."); });
    fetch(`${API}/remediations?deviceId=${deviceId}`, { headers: authHeaders() })
      .then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then((d) => setTasks(d.tasks || []))
      .catch(() => { setTasksError("Failed to load remediation tasks."); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deviceId, reloadKey, findingsPage, findingsQ]);

  // Receiving side of findings-page `#evidence` links: scroll the evidence
  // anchor into view when the URL hash is present (runs once data renders).
  useEffect(() => {
    if (!data) return;
    try {
      if (typeof window !== "undefined" && window.location.hash === "#evidence") {
        requestAnimationFrame(() => evidenceRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
      }
    } catch {}
  }, [data]);

  // Mount-time evidence prefetch — ONLY when evidence can exist: the finding
  // must be linked to a task that actually reported a result. Otherwise this
  // fires a guaranteed-404 on every page load (console noise, no value).
  const autoEvidenceTried = useRef(false);
  useEffect(() => {
    if (autoEvidenceTried.current || !findings.length) return;
    if (!tasks.length && !tasksError) return; // tasks still loading — wait
    autoEvidenceTried.current = true;
    const withResult = new Set(
      tasks.filter((t: any) => {
        let r: any = t?.resultJson;
        if (typeof r === "string") { try { r = JSON.parse(r); } catch { return false; } }
        return !!r && typeof (r as any).exitCode === "number";
      }).map((t: any) => t.findingId).filter(Boolean),
    );
    const target = findings.find((f: any) => withResult.has(f.id));
    if (target) fetchEvidence(target, false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [findings, tasks, tasksError]);

  // Esc closes the rollback modal
  useEffect(() => {
    if (!rollbackOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setRollbackOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [rollbackOpen]);

  async function handleRescan() {
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    try {
      const res = await fetch(`${API}/scans/trigger`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({ deviceId: deviceId, full: true }),
      });
      const j = await res.json();
      if (!res.ok) setStatusMsg(`Rescan failed: ${j.error || res.status}`);
      else setStatusMsg(`Rescan triggered: ${j.message || `${j.scans?.length} scan(s)`} — agent will re-collect and correlate`);
      // refresh scans
      setTimeout(() => {
        fetch(`${API}/findings?deviceId=${deviceId}`, { headers: authHeaders() })
          .then((r) => r.json())
          .then((d) => setFindings(d.findings || []))
          .catch(() => { setFindingsError("Failed to load findings for this device."); });
      }, 1500);
    } catch (e: any) {
      setStatusMsg(`Rescan error: ${String(e).slice(0, 80)}`);
    }
  }

  // Remediation target: operator picks which finding (dropdown, default first).
  // Actionable (open, non-OS) findings first; fall back to the full list minus
  // OS findings (a pkg_update task can never fix an OS build).
  const remOptions = findings.filter((f: any) => !["dismissed", "verified", "verified_fixed"].includes(f.status) && !(f?.evidenceJson?.os));
  const remList = remOptions.length ? remOptions : findings.filter((f: any) => !(f?.evidenceJson?.os));
  const remTarget = remList.find((f: any) => f.id === remFindingId) || remList[0];

  async function handleRemediate() {
    if (!remTarget) {
      setStatusMsg("No findings to remediate");
      return;
    }
    const f = remTarget;
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    const isKb = String(f.vulnerability?.fixedVersion || "").startsWith("KB");
    try {
      const res = await fetch(`${API}/remediations`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({
          deviceId: deviceId,
          findingId: f.id,
          action: isKb ? "patch_install" : "pkg_update",
          params: { pkg: f.evidenceJson?.software?.name || f.vulnerability?.cveId || "openssl", targetVersion: f.vulnerability?.fixedVersion || "latest", cve: f.vulnerability?.cveId },
        }),
      });
      const j = await res.json();
      if (!res.ok) setStatusMsg(`Remediate failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error).slice(0, 80)}`);
      else {
        setStatusMsg(`Created ${j.task.id} (${j.task.status})`);
        fetch(`${API}/remediations?deviceId=${deviceId}`, { headers: authHeaders() })
          .then((r) => r.json())
          .then((d) => setTasks(d.tasks || []))
          .catch(() => { setTasksError("Failed to load remediation tasks."); });
      }
    } catch (e: any) {
      setStatusMsg(`Remediate error: ${String(e).slice(0, 80)}`);
    }
  }

  async function confirmRollback() {
    const target = tasks.find((t: any) => t.status === "success") || tasks[0];
    if (!target) {
      setStatusMsg("No remediation to rollback");
      setRollbackOpen(false);
      return;
    }
    const reason = rollbackReason.trim() || "operator rollback";
    setRollbackOpen(false);
    const tok = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    try {
      const res = await fetch(`${API}/remediations/${target.id}/rollback`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
        body: JSON.stringify({ reason }),
      });
      const j = await res.json();
      if (!res.ok) setStatusMsg(`Rollback failed: ${j.error || res.status}`);
      else {
        setStatusMsg(`Rollback dispatched: ${j.rollbackTask?.id || j.task?.id}`);
        fetch(`${API}/remediations?deviceId=${deviceId}`, { headers: authHeaders() })
          .then((r) => r.json())
          .then((d) => setTasks(d.tasks || []))
          .catch(() => { setTasksError("Failed to load remediation tasks."); });
      }
    } catch (e: any) {
      setStatusMsg(`Rollback error: ${String(e).slice(0, 80)}`);
    }
  }

  if (!deviceId || notFound) {
    return (
      <Shell active="/devices">
        <PageHeader title="Device not found" subtitle="No device with this ID" />
        <Content>
          <ErrorState message={`404 — no device found for ID "${deviceId || "?"}"`} onRetry={() => setReloadKey((k) => k + 1)} />
          <div className="mt-3">
            <Link href="/devices" className="mono text-xs text-accent hover:underline">
              <ArrowLeft size={14} className="shrink-0" />← Back to devices
            </Link>
          </div>
        </Content>
      </Shell>
    );
  }

  if (loadError && !data) {
    return (
      <Shell active="/devices">
        <PageHeader title="Device" subtitle={`Loading ${deviceId}…`} />
        <Content>
          <ErrorState message={loadError} onRetry={() => setReloadKey((k) => k + 1)} />
          <div className="mt-3">
            <Link href="/devices" className="mono text-xs text-accent hover:underline">
              <ArrowLeft size={14} className="shrink-0" />← Back to devices
            </Link>
          </div>
        </Content>
      </Shell>
    );
  }

  if (!data) {
    return (
      <Shell active="/devices">
        <PageHeader title="Device" subtitle={`Loading ${deviceId}…`} />
        <Content>
          <div className="mono text-sm text-text-muted p-6">Loading device {deviceId}…</div>
        </Content>
      </Shell>
    );
  }

  const d = data.device || data;
  const sw = data.software || [];

  return (
    <Shell active="/devices">
      <PageHeader
        title={d.hostname}
        subtitle={`${prettyOs(d.os, d.osVersion)} • ${d.arch} • tier ${d.criticality} • group ${d.group}`}
        actions={
          <div className="flex items-center gap-2 flex-wrap">
            {canApprove ? (
              <Button variant="secondary" onClick={handleRescan}>
                <Radar size={14} className="shrink-0" />Rescan
              </Button>
            ) : (
              <Tooltip>
                <Tooltip.Trigger>
                  <span className="inline-flex">
                    <Button variant="secondary" disabled><Radar size={14} className="shrink-0" />Rescan</Button>
                  </span>
                </Tooltip.Trigger>
                <Tooltip.Content>Requires Operator+</Tooltip.Content>
              </Tooltip>
            )}
            {canApprove && remList.length > 0 && (
              <Select
                value={remTarget?.id || ""}
                onChange={v => setRemFindingId(v == null ? "" : String(v))}
                aria-label="Pick which finding to remediate"
                className="max-w-[220px]"
              >
                <Select.Trigger className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2 py-1.5 mono text-xs text-text-primary">
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    {remList.map((f: any) => (
                      <ListBox.Item key={f.id} id={f.id} textValue={(f.vulnerability?.cveId || f.id) + ` · risk ${f.riskScore ?? "—"} · ${f.status || "open"}`}>
                        {(f.vulnerability?.cveId || f.id) + ` · risk ${f.riskScore ?? "—"} · ${f.status || "open"}`}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    ))}
                  </ListBox>
                </Select.Popover>
              </Select>
            )}
            {canApprove ? (
              <Button variant="primary" onClick={handleRemediate} disabled={!remTarget}>
                <Wrench size={14} className="shrink-0" />Remediate
              </Button>
            ) : (
              <Tooltip>
                <Tooltip.Trigger>
                  <span className="inline-flex">
                    <Button variant="primary" disabled><Wrench size={14} className="shrink-0" />Remediate</Button>
                  </span>
                </Tooltip.Trigger>
                <Tooltip.Content>Requires Operator+</Tooltip.Content>
              </Tooltip>
            )}
            {canApprove ? (
              <Button variant="ghost" onClick={() => setRollbackOpen(true)} disabled={!tasks.length}>
                <Undo2 size={14} className="shrink-0" />Rollback
              </Button>
            ) : (
              <Tooltip>
                <Tooltip.Trigger>
                  <span className="inline-flex">
                    <Button variant="ghost" disabled><Undo2 size={14} className="shrink-0" />Rollback</Button>
                  </span>
                </Tooltip.Trigger>
                <Tooltip.Content>Requires Operator+</Tooltip.Content>
              </Tooltip>
            )}
          </div>
        }
      />
      <Content>
        {loadError && <div className="mb-3"><ErrorState message={loadError} onRetry={() => setReloadKey((k) => k + 1)} /></div>}

        <Card>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="display text-xl font-bold">{d.hostname}</span>
            <Chip color="default" variant="soft" size="sm" className="font-mono text-2xs">{d.group}</Chip>
            {d.certFingerprint && <Chip color="success" variant="soft" size="sm" className="font-mono text-2xs">✓ {shortHash(d.certFingerprint)}</Chip>}
          </div>
          <div className="mono text-xs text-text-muted mt-2">
            {prettyOs(d.os, d.osVersion)} • {d.arch} • tier {d.criticality} • lastSeen {fmtDateTime(d.lastSeen)} ({timeAgo(d.lastSeen)})
          </div>
          <div className="mono text-xs text-text-muted mt-1">
            ID {d.id} • IP {d.ip || d.ipAddress || "—"} • cert {d.certFingerprint ? shortHash(d.certFingerprint) : "—"}
          </div>
          <div className="mt-2 flex items-center gap-3 flex-wrap">
            <Link href="/devices" className="mono text-xs text-accent hover:underline">
              <ArrowLeft size={14} className="shrink-0" />← Back to devices
            </Link>
            {canDeleteDevice && (
              <DeleteDeviceButton
                deviceId={String(d.id)}
                hostname={d.hostname || String(d.id)}
                online={d.online}
                findingCount={findingsTotal}
                compact
                onDeleted={() => { router.push("/devices"); }}
              />
            )}
          </div>
        </Card>

        {/* Lifecycle card — vendor support status (payload always carries the
            lifecycle object; `unknown` is the truthful "no data" state) */}
        <Card title="Lifecycle" subtitle="Vendor support status for this host's operating system">
          <div className="flex items-center gap-3 flex-wrap">
            <EolStateBadge state={d.lifecycle?.state} />
            <span className="mono text-xs text-text-secondary">
              {/* The derived date is only meaningful past EOL — supported/approaching
                  rows carry daysSinceEol 0, which would show a false "EOL <today>". */}
              {EOL_DATE_STATES.includes(d.lifecycle?.state) && eolDateFromDaysSince(d.lifecycle?.daysSinceEol)
                ? <>EOL {eolDateFromDaysSince(d.lifecycle?.daysSinceEol)} (approx. from {d.lifecycle?.daysSinceEol} days past)</>
                : d.lifecycle?.state === "approaching_eol"
                  ? "Approaching end of life — see the Lifecycle page horizons for the exact date"
                  : "EOL date unknown"}
            </span>
            <span className="mono text-xs text-text-muted">OS build {d.lifecycle?.osBuild || "—"}</span>
          </div>
          <div className="mt-2 flex items-center gap-3 flex-wrap">
            {d.lifecycle?.exception ? (
              <span className="inline-flex items-center gap-2">
                <Chip color="accent" variant="soft" size="sm" className="font-mono text-2xs">{exceptionStateLabel(d.lifecycle.exception.state)}</Chip>
                <span className="mono text-xs text-text-secondary">
                  exception active • {d.lifecycle.exception.daysLeft}d left (expires {fmtDateTime(d.lifecycle.exception.expiresAt)})
                </span>
              </span>
            ) : (
              <span className="mono text-xs text-text-muted">No active exception</span>
            )}
            {canApprove ? (
              <Button variant="secondary" onClick={() => setExcModalOpen(true)}><FilePlus2 size={14} className="shrink-0" />Request exception</Button>
            ) : (
              <Tooltip>
                <Tooltip.Trigger>
                  <span className="inline-flex">
                    <Button variant="secondary" disabled><FilePlus2 size={14} className="shrink-0" />Request exception</Button>
                  </span>
                </Tooltip.Trigger>
                <Tooltip.Content>Requires Operator+ to request an EOL exception</Tooltip.Content>
              </Tooltip>
            )}
            <Link href={`/eol?state=${encodeURIComponent(d.lifecycle?.state || "unknown")}`} className="mono text-xs text-accent hover:underline">
              View in Lifecycle page →
            </Link>
          </div>
        </Card>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Card title={`INSTALLED SOFTWARE (${sw.length})`}>
            <ScrollShadow className="max-h-[300px] divide-y divide-[var(--border-default)] mono text-xs">
              {sw.map((s: any, i: number) => (
                <div key={i} className="py-1.5 flex justify-between">
                  <span>
                    {s.name} {s.version}
                  </span>
                  <span className="text-text-muted truncate ml-2">
                    {s.cpe || ""}
                  </span>
                </div>
              ))}
              {!sw.length && <div className="text-text-muted">No software inventoried</div>}
            </ScrollShadow>
          </Card>
          <Card title={`FINDINGS (${findingsTotal.toLocaleString()})`}>
            {/* Search + pagination run SERVER-side: the queue can hold
                thousands of rows and the old unpaginated fetch capped at the
                API's 500-row default (card showed the wrong count and only a
                truncated slice). Search hits cveId/description/aliases. */}
            <div className="flex flex-wrap items-end gap-3 mb-2">
              <SearchField
                value={findingsQInput}
                onChange={setFindingsQInput}
                onSubmit={() => { setFindingsQ(findingsQInput); setFindingsPage(1); }}
                name="findings-search"
                aria-label="Search findings"
              >
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search findings (CVE, package, text)</Label>
                <SearchField.Group className="min-w-[260px]">
                  <SearchField.SearchIcon />
                  <SearchField.Input placeholder="e.g. CVE-2023-38545 or curl" className="mono text-xs" />
                  <SearchField.ClearButton />
                </SearchField.Group>
              </SearchField>
            </div>
            <ScrollShadow className="space-y-2 max-h-[300px]">
              {findings.map((f: any) => (
                <div key={f.id} className="border border-[var(--border-default)] rounded p-2 bg-bg-app">
                  <div className="mono text-xs flex gap-2 flex-wrap items-center">
                    <span className="font-semibold">{f.vulnerability?.cveId ?? "—"}</span>
                    {f.vulnerability?.kev && <Chip color="danger" variant="soft" size="sm">KEV</Chip>}
                    <span className="bg-[var(--bg-code)] border border-[var(--border-default)] px-1 rounded">risk {f.riskScore}</span>
                    <span className="border border-[var(--border-default)] px-1 rounded">{f.status}</span>
                  </div>
                  <div className="text-xs mt-1">{f.vulnerability?.description ?? "—"}</div>
                  <div className="mono text-[11px] text-text-muted mt-1">SLA {f.slaDue ? new Date(f.slaDue).toLocaleDateString() : "—"}</div>
                  <div className="mt-2">
                    <Button variant="ghost" onClick={() => fetchEvidence(f)} loading={evLoadingId === f.id}>
                      View evidence
                    </Button>
                  </div>
                </div>
              ))}
              {!findings.length && !findingsError && <div className="mono text-xs text-text-muted">No findings{findingsQ ? " match the search" : ""}</div>}
              {findingsError && !findings.length && (
                <Alert status="danger">
                  <Alert.Indicator />
                  <Alert.Content>
                    <Alert.Description className="mono text-xs">Failed to load findings. <Button variant="ghost" size="sm" className="h-auto px-1 underline" onPress={() => setReloadKey((k) => k + 1)}>Retry</Button></Alert.Description>
                  </Alert.Content>
                </Alert>
              )}
            </ScrollShadow>
            <div className="pt-2 border-t border-[var(--border-default)]">
              <Pager
                page={findingsPage}
                totalPages={Math.max(1, Math.ceil(findingsTotal / FINDINGS_PAGE_SIZE))}
                pageSize={FINDINGS_PAGE_SIZE}
                pageSizes={[20, 50, 100]}
                total={findingsTotal}
                onPage={(p) => setFindingsPage(p)}
                onPageSize={(s) => { setFindingsPageSize(s); setFindingsPage(1); }}
              />
              <div className="mono text-[11px] text-text-muted pt-1">
                Sorted KEV-first, risk desc — <Link href={`/findings?deviceId=${deviceId}`} className="text-accent hover:underline">view all in Findings</Link>
              </div>
            </div>
          </Card>
        </div>

        <Card title={`REMEDIATION TASKS (${tasks.length})`}>
          <div className="overflow-auto">
            <Table variant="secondary">
              <Table.ScrollContainer>
                <Table.Content aria-label="Remediation tasks" className="min-w-[700px]">
                  <Table.Header>
                    <Table.Column isRowHeader>ID</Table.Column>
                    <Table.Column>Action</Table.Column>
                    <Table.Column>Status</Table.Column>
                    <Table.Column>DryRun</Table.Column>
                    <Table.Column>Params</Table.Column>
                  </Table.Header>
                  <Table.Body
                    renderEmptyState={() => (
                      <>
                        {!tasks.length && !tasksError && (
                          <div className="text-center py-3 text-text-muted text-xs">No remediation tasks</div>
                        )}
                        {tasksError && !tasks.length && (
                          <div className="py-3">
                            <Alert status="danger">
                              <Alert.Indicator />
                              <Alert.Content>
                                <Alert.Description className="text-xs">Failed to load remediation tasks. <Button variant="ghost" size="sm" className="h-auto px-1 underline" onPress={() => setReloadKey((k) => k + 1)}>Retry</Button></Alert.Description>
                              </Alert.Content>
                            </Alert>
                          </div>
                        )}
                      </>
                    )}
                  >
                    {tasks.map((t: any) => (
                      <Table.Row key={t.id} id={t.id}>
                        <Table.Cell><span className="mono text-2xs">{t.id}</span></Table.Cell>
                        <Table.Cell>
                          <Tooltip>
                            <Tooltip.Trigger><span>{humanAction(t.action)}</span></Tooltip.Trigger>
                            <Tooltip.Content>{t.action}</Tooltip.Content>
                          </Tooltip>
                        </Table.Cell>
                        <Table.Cell>
                          <Chip color={t.status === "verified" || t.status === "verified_fixed" ? "success" : t.status === "failed" ? "danger" : t.status === "pending_approval" ? "warning" : "default"} variant="soft" size="sm" className="font-mono text-2xs">
                            {humanStatus(t.status)}
                          </Chip>
                        </Table.Cell>
                        <Table.Cell>{String(t.dryRun)}</Table.Cell>
                        <Table.Cell><span className="truncate max-w-[220px] mono text-2xs inline-block">{JSON.stringify(t.paramsJson).slice(0, 80)}</span></Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
              </Table.ScrollContainer>
            </Table>
          </div>
        </Card>

        <div ref={evidenceRef} id="evidence" className="scroll-mt-4">
          <h3 className="text-sm font-semibold mb-2">Evidence{evFor ? <span className="text-text-muted font-normal"> — {evFor}</span> : null}</h3>
          {evLoadingId && <div className="mono text-xs text-text-muted mb-2">Loading evidence…</div>}
          {evError && <div className="mono text-xs text-text-secondary border border-[var(--border-default)] bg-[var(--bg-code)] rounded px-2 py-1.5 mb-2">{evError}</div>}
          <EvidenceDiff
            prePath={evidence?.preHash || evidence?.prePath}
            postPath={evidence?.postHash || evidence?.postPath}
            preJson={evidence?.preJson || evidence?.pre}
            postJson={evidence?.postJson || evidence?.post}
            attestationSig={evidence?.attestationSig || evidence?.attestation}
            hashValid={evidence?.verified ?? evidence?.hashValid}
          />
          {!evidence && !evError && <div className="mono text-xs text-text-muted mt-2">Select a finding “View evidence” or run verify to populate evidence diff. Fetched via GET /reports/evidence/:device/:finding/diff</div>}
        </div>
      </Content>
      {/* Rollback reason modal (audited) */}
      <Modal.Backdrop isOpen={rollbackOpen} onOpenChange={(open) => { if (!open) setRollbackOpen(false); }}>
        <Modal.Container>
          <Modal.Dialog aria-label="Rollback reason" className="sm:max-w-md">
            <Modal.CloseTrigger />
            <Modal.Header>
              <Modal.Heading>Rollback remediation</Modal.Heading>
            </Modal.Header>
            <Modal.Body>
              <div>
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Reason (audited) *</label>
                <TextField value={rollbackReason} onChange={setRollbackReason} className="w-full">
                  <Input
                    placeholder="operator rollback"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
                  />
                </TextField>
              </div>
            </Modal.Body>
            <Modal.Footer>
              <Button variant="secondary" onClick={() => setRollbackOpen(false)}>Cancel</Button>
              <Button variant="primary" onClick={confirmRollback} disabled={!rollbackReason.trim()}><Check size={14} className="shrink-0" />Confirm</Button>
            </Modal.Footer>
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
      {/* EOL exception request modal (shared with the Lifecycle page) */}
      {excModalOpen && (
        <EolExceptionModal
          deviceId={String(d.id)}
          hostname={d.hostname}
          onClose={() => setExcModalOpen(false)}
          onDone={(exception: any) => {
            setExcModalOpen(false);
            if (exception?.active) {
              setStatusMsg(`Exception recorded — it is active until ${exception.expiresAt ? new Date(exception.expiresAt).toLocaleDateString() : "—"}.`);
            } else {
              setStatusMsg("Exception recorded — a second approver must confirm it before it takes effect.");
            }
            setReloadKey((k) => k + 1); // re-fetch device payload to pick up lifecycle.exception
          }}
        />
      )}
      <PopupToast message={msg} onClose={() => setMsg("")} />
    </Shell>
  );
}
