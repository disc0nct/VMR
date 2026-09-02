"use client";
import { useEffect, useState } from "react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton } from "../../components/ui";
import { ThemeToggle } from "../../components/theme-toggle";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function ReportsPage() {
  const [summary, setSummary] = useState<any>(null);
  const [compliance, setCompliance] = useState<any>(null);
  const [pdf, setPdf] = useState<any>(null);
  const [loadingPdf, setLoadingPdf] = useState(false);
  useEffect(() => {
    fetch(`${API}/reports/summary`).then(r => r.json()).then(setSummary).catch(() => { });
    fetch(`${API}/reports/compliance?period=30d`).then(r => r.json()).then(setCompliance).catch(() => { });
  }, []);
  async function loadPdf() {
    setLoadingPdf(true);
    const r = await fetch(`${API}/reports/compliance/pdf`, { headers: { Authorization: `Bearer ${localStorage.getItem("vmr_token")}` } }).then(x => x.json());
    setPdf(r); setLoadingPdf(false);
  }

  return (
    <Shell active="/reports">
      <PageHeader title="Reports & Compliance" subtitle="Executive summaries, CIS benchmarks, SLA compliance, exports"
        actions={<ThemeToggle />} />
      <Content>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 space-y-4">
            {/* Summary */}
            <Card title="Executive summary" subtitle="Current posture from live data">
              {summary ? (
                <div className="grid grid-cols-3 gap-3">
                  {[
                    ["Risk score", summary.riskScore, "display text-xl font-bold"],
                    ["MTTR", `${summary.remediation.mttrHours}h`, "display text-xl font-bold"],
                    ["SLA", `${summary.compliance.slaCompliance}%`, "display text-xl font-bold text-accent"],
                    ["Hosts", summary.devices.total, "text-sm"],
                    ["Findings", summary.findings.total, "text-sm"],
                    ["CIS", summary.compliance.cisScore, "text-sm text-accent font-bold"],
                  ].map(([label, value, cls]) => (
                    <div key={label as string} className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded-md p-2.5">
                      <div className="text-2xs font-mono uppercase text-text-muted">{label}</div>
                      <div className={cls as string}>{value as string}</div>
                    </div>
                  ))}
                </div>
              ) : <Skeleton className="h-24" />}
            </Card>

            {/* CIS */}
            <Card title="CIS benchmarks">
              {compliance ? compliance.cis.benchmarks.map((b: any) => (
                <div key={b.id} className="flex justify-between items-center py-1.5 border-b border-[var(--border-default)] last:border-0">
                  <span className="mono text-xs text-text-primary">{b.id}</span>
                  <span className={`text-xs font-mono ${b.passed / b.total > 0.8 ? "text-accent" : "text-amber-600 dark:text-amber-400"}`}>{b.passed}/{b.total}</span>
                </div>
              )) : <Skeleton />}
            </Card>

            {/* Exports */}
            <Card title="Exports">
              <div className="flex flex-wrap gap-2">
                <Button onClick={() => window.open(`${API}/reports/export/csv`)}>Export CSV</Button>
                <Button onClick={() => window.open(`${API}/reports/evidence/bundle.zip`)}>Evidence bundle</Button>
                <Button loading={loadingPdf} onClick={loadPdf}>Generate compliance PDF</Button>
              </div>
              {pdf && <div className="mt-3 text-xs text-accent bg-accent/10 border border-accent/20 rounded px-3 py-2 flex items-center justify-between">
                <span className="mono">{pdf.filename} · sha256 {pdf.hash}</span>
                <a href={`data:application/pdf;base64,${pdf.pdf}`} download={pdf.filename} className="underline hover:no-underline font-medium">Download</a>
              </div>}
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
            </div>
          </Card>
        </div>
      </Content>
    </Shell>
  );
}
