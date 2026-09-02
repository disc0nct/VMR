"use client";
import { useEffect, useState } from "react";
import { ThemeToggle } from "../../components/theme-toggle";
const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function ReportsPage() {
  const [summary, setSummary] = useState<any>(null);
  const [compliance, setCompliance] = useState<any>(null);
  const [pdf, setPdf] = useState<any>(null);
  useEffect(() => {
    fetch(`${API}/reports/summary`).then(r=>r.json()).then(setSummary).catch(()=>{});
    fetch(`${API}/reports/compliance?period=30d`).then(r=>r.json()).then(setCompliance).catch(()=>{});
  }, []);
  async function loadPdf() {
    const r = await fetch(`${API}/reports/compliance/pdf`).then(x=>x.json());
    setPdf(r);
  }
  return (
    <div className="min-h-screen bg-slate0 text-stone0 p-4 lg:p-6 space-y-4">
      <div className="flex justify-between items-center"><a href="/" className="mono text-xs text-teal0 hover:underline">← Back</a><ThemeToggle /></div>
      <div className="display text-xl font-bold">COMPLIANCE & REPORTING</div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 border border-slate2 rounded-lg bg-slate1 p-4 space-y-3">
          <div className="text-sm font-semibold">EXECUTIVE SUMMARY</div>
          {summary ? (
            <div className="grid grid-cols-3 gap-2 mono text-xs">
              <div className="bg-slate0 border border-slate2 rounded p-2"><div className="text-white/40">RISK SCORE</div><div className="display text-2xl">{summary.riskScore}</div></div>
              <div className="bg-slate0 border border-slate2 rounded p-2"><div className="text-white/40">MTTR</div><div className="display text-2xl">{summary.remediation.mttrHours}h</div></div>
              <div className="bg-slate0 border border-slate2 rounded p-2"><div className="text-white/40">SLA COMPLIANCE</div><div className="display text-2xl text-teal0">{summary.compliance.slaCompliance}%</div></div>
              <div className="bg-slate0 border border-slate2 rounded p-2"><div className="text-white/40">DEVICES</div><div>{summary.devices.total} total • {summary.devices.coverage}% coverage</div></div>
              <div className="bg-slate0 border border-slate2 rounded p-2"><div className="text-white/40">FINDINGS</div><div>{summary.findings.total} • KEV {summary.findings.kev} • Overdue {summary.findings.overdue}</div></div>
              <div className="bg-slate0 border border-slate2 rounded p-2"><div className="text-white/40">CIS SCORE</div><div className="text-teal0 font-bold">{summary.compliance.cisScore}</div></div>
            </div>
          ) : <div className="mono text-xs text-white/40">Loading…</div>}

          <div className="border border-slate2 rounded bg-slate0 p-3 mono text-xs">
            <div className="font-semibold">CIS BENCHMARKS</div>
            {compliance ? compliance.cis.benchmarks.map((b:any)=>(<div key={b.id} className="flex justify-between mt-1"><span>{b.id}</span><span className={b.passed/b.total>0.8?'text-teal0':'text-amber0'}>{b.passed}/{b.total} passed</span></div>)) : <div className="text-white/40">Loading…</div>}
          </div>

          <div className="flex gap-2 mono text-xs">
            <a href={`${API}/reports/export/csv`} className="bg-teal0 text-slate0 px-3 py-1.5 rounded font-semibold">Export CSV</a>
            <a href={`${API}/reports/evidence/bundle.zip`} className="border border-slate2 px-3 py-1.5 rounded">Evidence Bundle ZIP</a>
            <button onClick={loadPdf} className="border border-slate2 px-3 py-1.5 rounded hover:bg-slate2 focus-visible:ring-2 focus-visible:ring-teal0">Generate Compliance PDF</button>
          </div>
          {pdf && <div className="bg-slate0 border border-teal0/20 rounded p-2 mono text-xs"><div className="text-teal0">✓ {pdf.filename} — sha256 {pdf.hash}</div><a href={`data:application/pdf;base64,${pdf.pdf}`} download={pdf.filename} className="text-teal0 hover:underline mt-1 inline-block">Download PDF</a></div>}
        </div>

        <div className="border border-slate2 rounded-lg bg-slate1 p-4 space-y-3">
          <div className="text-sm font-semibold">AUDIENCE VIEWS</div>
          <div className="mono text-xs space-y-2">
            <div className="border border-slate2 rounded p-2 bg-slate0"><div className="font-semibold">Security Team</div><div className="text-white/50">Findings queue KEV-first, risk desc, SLA due — triage & dismiss.</div></div>
            <div className="border border-slate2 rounded p-2 bg-slate0"><div className="font-semibold">IT Operations</div><div className="text-white/50">Remediation kanban (pending→scheduled→dispatched→verified), maintenance windows, rollback.</div></div>
            <div className="border border-slate2 rounded p-2 bg-slate0"><div className="font-semibold">Executives</div><div className="text-white/50">Burndown, MTTR, SLA compliance, coverage — what’s exposed, what’s next.</div></div>
            <div className="border border-slate2 rounded p-2 bg-slate0"><div className="font-semibold">Auditors</div><div className="text-white/50">Hash-chained audit, CIS, evidence bundle, PDF with attestation.</div></div>
          </div>
          <div className="mono text-xs text-white/30">RBAC: Viewer sees reports only, Auditor sees audit chain, Analyst triages, Operator approves, SuperAdmin all.</div>
        </div>
      </div>
    </div>
  );
}
