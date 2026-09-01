"use client";
import { useEffect, useState } from "react";
import { ThemeToggle } from "../../components/theme-toggle";
const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function AuditPage() {
  const [events, setEvents] = useState<any[]>([]);
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [filter, setFilter] = useState<string>("");
  useEffect(() => {
    const url = filter ? `${API}/audit?` + new URLSearchParams({ action: filter }) : `${API}/audit`;
    fetch(url).then(r=>r.json()).then(d=>{ setEvents(d.events||[]); setChainValid(d.chainValid); }).catch(()=>{});
  }, [filter]);

  return (
    <div className="min-h-screen bg-slate0 text-stone0 p-4 lg:p-6 space-y-4">
      <div className="flex justify-between items-center"><a href="/" className="mono text-xs text-teal0 hover:underline">← Back</a><ThemeToggle /></div>
      <div className="border border-slate2 rounded-lg bg-slate1 p-4 flex flex-wrap gap-3 items-center">
        <div className="display text-lg font-bold">AUDIT CHAIN <span className="mono text-xs bg-slate2 px-1.5 py-0.5 rounded">{events.length} events</span></div>
        <span className={`mono text-xs px-2 py-1 rounded ${chainValid?'bg-teal0 text-slate0':'bg-vermilion text-white'}`}>{chainValid ? 'CHAIN VALID ✓' : 'CHAIN BROKEN ✗'}</span>
        <span className="mono text-xs text-white/40">{'hash-chained: h_n = sha256(h_{n-1} || event)'}</span>
        <div className="ml-auto flex gap-2 mono text-xs">
          <button onClick={()=>setFilter("")} className={`px-2 py-1 rounded border ${!filter?'bg-teal0 text-slate0':'border-slate2'}`}>All</button>
          <button onClick={()=>setFilter("remediation.approved")} className={`px-2 py-1 rounded border ${filter==='remediation.approved'?'bg-teal0 text-slate0':'border-slate2'}`}>Approvals</button>
          <button onClick={()=>setFilter("device.enrolled")} className={`px-2 py-1 rounded border ${filter==='device.enrolled'?'bg-teal0 text-slate0':'border-slate2'}`}>Enroll</button>
        </div>
      </div>

      <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
        <div className="overflow-auto max-h-[70vh]">
          <table className="w-full mono text-xs">
            <thead className="sticky top-0 bg-slate1 text-white/40"><tr><th className="text-left px-3 py-2">Time</th><th className="text-left">Action</th><th className="text-left">Target</th><th className="text-left">Actor</th><th className="text-left">Hash</th></tr></thead>
            <tbody>
              {events.map((e:any)=>(<tr key={e.id} className="border-t border-slate2 hover:bg-slate2/40">
                <td className="px-3 py-2 whitespace-nowrap">{new Date(e.createdAt).toLocaleString()}</td>
                <td><span className="bg-slate2 px-1.5 py-0.5 rounded">{e.action}</span></td>
                <td>{e.targetType}/{e.targetId}</td>
                <td className="text-white/50">{e.actorId}</td>
                <td className="truncate max-w-[140px]" title={e.hashChain}>{e.hashChain.slice(0,16)}… <span className="text-white/30">prev {e.prevHash?.slice(0,8)}…</span></td>
              </tr>))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="mono text-xs text-white/30">Immutable, append-only. Every remediation transition emits audit with before/after JSON. Export via <span className="text-white">/api/v1/audit</span> for SIEM.</div>
    </div>
  );
}
