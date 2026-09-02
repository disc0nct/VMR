"use client";
import { useEffect, useState } from "react";
import { ThemeToggle } from "../../../components/theme-toggle";
import { useRole } from "../../../components/rbac";
const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function DevicePage({ params }: { params: { id: string } }) {
  const [data, setData] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  const { can } = useRole();
  const canApprove = can("approve");
  useEffect(() => {
    fetch(`${API}/devices/${params.id}`).then(r=>r.json()).then(setData).catch(()=>{});
    fetch(`${API}/findings?deviceId=${params.id}`).then(r=>r.json()).then(d=>setFindings(d.findings||[])).catch(()=>{});
    fetch(`${API}/remediations?deviceId=${params.id}`).then(r=>r.json()).then(d=>setTasks(d.tasks||[])).catch(()=>{});
  }, [params.id]);
  if (!data) return <div className="p-6 mono text-sm text-white/50">Loading device {params.id}…</div>;
  const d = data.device || data;
  const sw = data.software || [];
  return (
    <div className="min-h-screen bg-slate0 text-stone0 p-4 lg:p-6 space-y-4">
      <div className="flex justify-between items-center"><a href="/devices" className="mono text-xs text-teal0 hover:underline">← Back to devices</a><ThemeToggle /></div>
      <div className="border border-slate2 rounded-lg bg-slate1 p-4">
        <div className="display text-xl font-bold">{d.hostname} <span className="mono text-xs bg-slate2 px-1.5 py-0.5 rounded">{d.group}</span></div>
        <div className="mono text-xs text-white/50 mt-1">{d.os} {d.osVersion} • {d.arch} • tier {d.criticality} • lastSeen {new Date(d.lastSeen).toLocaleString()}</div>
        <div className="mono text-xs text-white/30 mt-1">ID {d.id} • IP {d.ip || d.ipAddress || '—'} • cert {d.certFingerprint ? `${d.certFingerprint.slice(0,16)}…` : '—'}</div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="border border-slate2 rounded-lg bg-slate1 p-4">
          <div className="text-sm font-semibold">INSTALLED SOFTWARE ({sw.length})</div>
          <div className="mt-2 max-h-[300px] overflow-auto divide-y divide-slate2 mono text-xs">
            {sw.map((s:any,i:number)=>(<div key={i} className="py-1.5 flex justify-between"><span>{s.name} {s.version}</span><span className="text-white/40 truncate ml-2" title={s.cpe || ''}>{s.cpe || ''}</span></div>))}
            {!sw.length && <div className="text-white/30">No software inventoried</div>}
          </div>
        </div>
        <div className="border border-slate2 rounded-lg bg-slate1 p-4">
          <div className="text-sm font-semibold">FINDINGS ({findings.length})</div>
          <div className="mt-2 space-y-2 max-h-[300px] overflow-auto">
            {findings.map((f:any)=>(<div key={f.id} className="border border-slate2 rounded p-2 bg-slate0">
              <div className="mono text-xs flex gap-2 flex-wrap"><span className="font-semibold">{f.vulnerability.cveId}</span>{f.vulnerability.kev&&<span className="bg-vermilion text-white px-1 rounded">KEV</span>}<span className="bg-slate2 px-1 rounded">risk {f.riskScore}</span><span className="border border-slate2 px-1 rounded">{f.status}</span></div>
              <div className="text-xs mt-1">{f.vulnerability.description}</div>
              <div className="mono text-[11px] text-white/40 mt-1">SLA {new Date(f.slaDue).toLocaleDateString()}</div>
            </div>))}
            {!findings.length && <div className="mono text-xs text-white/30">No findings</div>}
          </div>
        </div>
      </div>

      <div className="border border-slate2 rounded-lg bg-slate1 p-4">
        <div className="text-sm font-semibold">REMEDIATION TASKS ({tasks.length})</div>
        <div className="mt-2 overflow-auto">
          <table className="w-full mono text-xs">
            <thead className="text-white/40"><tr><th className="text-left">ID</th><th className="text-left">Action</th><th className="text-left">Status</th><th className="text-left">DryRun</th><th className="text-left">Params</th></tr></thead>
            <tbody>
              {tasks.map((t:any)=>(<tr key={t.id} className="border-t border-slate2"><td>{t.id}</td><td>{t.action}</td><td><span className={`px-1 rounded ${t.status==='verified'?'bg-teal0 text-slate0':t.status==='failed'?'bg-vermilion text-white':'bg-slate2'}`}>{t.status}</span></td><td>{String(t.dryRun)}</td><td className="truncate max-w-[200px]">{JSON.stringify(t.paramsJson).slice(0,60)}</td></tr>))}
              {!tasks.length && <tr><td colSpan={5} className="text-center py-3 text-white/30">No remediation tasks</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
