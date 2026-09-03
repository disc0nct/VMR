"use client";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { Shell, PageHeader, Content } from "../../../components/shell";
import { Card, Badge, Button } from "../../../components/ui";
import { EvidenceDiff } from "../../../components/evidence-diff";
import { humanAction, humanStatus, timeAgo, fmtDateTime, shortHash } from "../../../components/format";
import { useRole } from "../../../components/rbac";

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

export default function DevicePage() {
  // Next 15+: route params are read via useParams() (params prop is async)
  const routeParams = useParams();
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
  const evidenceRef = useRef<HTMLDivElement | null>(null);

  function setStatusMsg(m: string) {
    setMsg(m);
    setTimeout(() => setMsg(""), 4000);
  }

  async function fetchEvidence(f: any, scroll = true) {
    setEvLoadingId(f.id);
    setEvFor(f.vulnerability?.cveId || f.id);
    setEvError("");
    const done = () => {
      setEvLoadingId(null);
      // Always scroll to the Evidence section — success OR "no evidence" — so
      // the click visibly does something (previously the answer sat off-screen
      // at the bottom and the button just spun). Mount-time prefetch passes
      // scroll=false so the page doesn't jump on load.
      if (scroll) requestAnimationFrame(() => evidenceRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
    };
    try {
      const res = await fetch(`${API}/reports/evidence/${deviceId}/${f.id}/diff`);
      if (res.ok) {
        const j = await res.json();
        const ev = j.evidence || j;
        if (hasEvidenceContent(ev)) {
          setEvidence(ev);
          done();
          return;
        }
      } else if (res.status !== 404) {
        // non-404 error on primary: still try legacy fallback below
      }
      // fallback direct evidence path (legacy)
      const r2 = await fetch(`${API}/evidence/${deviceId}/${f.id}/diff`);
      if (r2.ok) {
        const j2 = await r2.json();
        const ev2 = j2.evidence || j2;
        if (hasEvidenceContent(ev2)) {
          setEvidence(ev2);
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
    fetch(`${API}/devices/${deviceId}`)
      .then((r) => r.json())
      .then(setData)
      .catch(() => {});
    fetch(`${API}/findings?deviceId=${deviceId}`)
      .then((r) => r.json())
      .then((d) => {
        const list = d.findings || [];
        setFindings(list);
        if (list[0]) fetchEvidence(list[0], false);
      })
      .catch(() => {});
    fetch(`${API}/remediations?deviceId=${deviceId}`)
      .then((r) => r.json())
      .then((d) => setTasks(d.tasks || []))
      .catch(() => {});
  }, [deviceId]);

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
        fetch(`${API}/findings?deviceId=${deviceId}`)
          .then((r) => r.json())
          .then((d) => setFindings(d.findings || []))
          .catch(() => {});
      }, 1500);
    } catch (e: any) {
      setStatusMsg(`Rescan error: ${String(e).slice(0, 80)}`);
    }
  }

  async function handleRemediate() {
    if (!findings.length) {
      setStatusMsg("No findings to remediate");
      return;
    }
    const f = findings[0];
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
        fetch(`${API}/remediations?deviceId=${deviceId}`)
          .then((r) => r.json())
          .then((d) => setTasks(d.tasks || []))
          .catch(() => {});
      }
    } catch (e: any) {
      setStatusMsg(`Remediate error: ${String(e).slice(0, 80)}`);
    }
  }

  async function handleRollback() {
    const target = tasks.find((t: any) => t.status === "success") || tasks[0];
    if (!target) {
      setStatusMsg("No remediation to rollback");
      return;
    }
    const tok = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    try {
      const res = await fetch(`${API}/remediations/${target.id}/rollback`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
        body: JSON.stringify({ reason: "operator rollback from device page" }),
      });
      const j = await res.json();
      if (!res.ok) setStatusMsg(`Rollback failed: ${j.error || res.status}`);
      else {
        setStatusMsg(`Rollback dispatched: ${j.rollbackTask?.id || j.task?.id}`);
        fetch(`${API}/remediations?deviceId=${deviceId}`)
          .then((r) => r.json())
          .then((d) => setTasks(d.tasks || []))
          .catch(() => {});
      }
    } catch (e: any) {
      setStatusMsg(`Rollback error: ${String(e).slice(0, 80)}`);
    }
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
        subtitle={`${d.os} ${d.osVersion} • ${d.arch} • tier ${d.criticality} • group ${d.group}`}
        actions={
          <div className="flex items-center gap-2 flex-wrap">
            <Button variant="secondary" onClick={handleRescan}>
              Rescan
            </Button>
            <Button variant="primary" onClick={handleRemediate} disabled={!canApprove || !findings.length}>
              Remediate
            </Button>
            <Button variant="ghost" onClick={handleRollback} disabled={!tasks.length}>
              Rollback
            </Button>
          </div>
        }
      />
      <Content>
        {msg && <div className="border border-accent/30 bg-accent/10 rounded p-2 mono text-xs text-accent">{msg}</div>}

        <Card>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="display text-xl font-bold">{d.hostname}</span>
            <Badge variant="neutral">{d.group}</Badge>
            {d.certFingerprint && <Badge variant="success">✓ {shortHash(d.certFingerprint)}</Badge>}
          </div>
          <div className="mono text-xs text-text-muted mt-2" title={d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "—"}>
            {d.os} {d.osVersion} • {d.arch} • tier {d.criticality} • lastSeen {fmtDateTime(d.lastSeen)} ({timeAgo(d.lastSeen)})
          </div>
          <div className="mono text-xs text-text-muted mt-1">
            ID {d.id} • IP {d.ip || d.ipAddress || "—"} • cert {d.certFingerprint ? shortHash(d.certFingerprint) : "—"}
          </div>
          <div className="mt-2">
            <Link href="/devices" className="mono text-xs text-accent hover:underline">
              ← Back to devices
            </Link>
          </div>
        </Card>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Card title={`INSTALLED SOFTWARE (${sw.length})`}>
            <div className="max-h-[300px] overflow-auto divide-y divide-[var(--border-default)] mono text-xs">
              {sw.map((s: any, i: number) => (
                <div key={i} className="py-1.5 flex justify-between">
                  <span>
                    {s.name} {s.version}
                  </span>
                  <span className="text-text-muted truncate ml-2" title={s.cpe || ""}>
                    {s.cpe || ""}
                  </span>
                </div>
              ))}
              {!sw.length && <div className="text-text-muted">No software inventoried</div>}
            </div>
          </Card>
          <Card title={`FINDINGS (${findings.length})`}>
            <div className="space-y-2 max-h-[300px] overflow-auto">
              {/* Cap at 20: rendering all 4k+ finding cards made the page
              ~15k px tall — "View evidence" scrolled into a DOM so heavy it
              felt dead. Full list lives in the Findings tab (filtered). */}
              {findings.slice(0, 20).map((f: any) => (
                <div key={f.id} className="border border-[var(--border-default)] rounded p-2 bg-bg-app">
                  <div className="mono text-xs flex gap-2 flex-wrap">
                    <span className="font-semibold">{f.vulnerability?.cveId ?? "—"}</span>
                    {f.vulnerability?.kev && <span className="bg-vermilion text-white px-1 rounded">KEV</span>}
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
              {!findings.length && <div className="mono text-xs text-text-muted">No findings</div>}
              {findings.length > 20 && (
                <div className="mono text-[11px] text-text-muted pt-1 border-t border-[var(--border-default)]">
                  Showing top 20 of {findings.length} (KEV/risk order) — <Link href={`/findings?deviceId=${deviceId}`} className="text-accent hover:underline">view all in Findings</Link>
                </div>
              )}
            </div>
          </Card>
        </div>

        <Card title={`REMEDIATION TASKS (${tasks.length})`}>
          <div className="overflow-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Action</th>
                  <th>Status</th>
                  <th>DryRun</th>
                  <th>Params</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((t: any) => (
                  <tr key={t.id}>
                    <td className="mono text-2xs">{t.id}</td>
                    <td title={t.action}>{humanAction(t.action)}</td>
                    <td>
                      <Badge variant={t.status === "verified" || t.status === "verified_fixed" ? "success" : t.status === "failed" ? "danger" : t.status === "pending_approval" ? "warning" : "neutral"}>
                        {humanStatus(t.status)}
                      </Badge>
                    </td>
                    <td>{String(t.dryRun)}</td>
                    <td className="truncate max-w-[220px] mono text-2xs">{JSON.stringify(t.paramsJson).slice(0, 80)}</td>
                  </tr>
                ))}
                {!tasks.length && (
                  <tr>
                    <td colSpan={5} className="text-center py-3 text-text-muted text-xs">
                      No remediation tasks
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>

        <div ref={evidenceRef} id="evidence" className="scroll-mt-4">
          <h3 className="text-sm font-semibold mb-2">Evidence{evFor ? <span className="text-text-muted font-normal"> — {evFor}</span> : null}</h3>
          {evLoadingId && <div className="mono text-xs text-text-muted mb-2">Loading evidence…</div>}
          {evError && <div className="mono text-xs text-vermilion mb-2">{evError}</div>}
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
    </Shell>
  );
}
