"use client";
import { useEffect, useState } from "react";
import { ThemeToggle } from "../../components/theme-toggle";
import { useRole } from "../../components/rbac";
const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function PoliciesPage() {
  const [policies, setPolicies] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  const [type, setType] = useState("maintenance_window");
  const [name, setName] = useState("");
  const [config, setConfig] = useState('{\n  "group": "servers",\n  "cron": "0 2 * * 6",\n  "timezone": "UTC",\n  "durationHours": 4\n}');
  const [scans, setScans] = useState<any[]>([]);
  const [creating, setCreating] = useState(false);
  const [configError, setConfigError] = useState<string | null>(null);
  const { can } = useRole();
  const canCreate = can("create_policy");
  const canDelete = can("delete_policy");

  function load() {
    fetch(`${API}/policies`).then(r=>r.json()).then(d=>setPolicies(d.policies||[])).catch(()=>setMsg("Cannot reach API — is backend on :3001? Run run-windows.ps1"));
    fetch(`${API}/scans`).then(r=>r.json()).then(d=>setScans((d.scans||[]).slice(0,10))).catch(()=>{});
  }
  useEffect(load, []);

  // Live JSON validation on change
  useEffect(() => {
    try { JSON.parse(config); setConfigError(null); } catch (e: any) { setConfigError(e.message); }
  }, [config]);

  async function create(e: React.FormEvent) {
    e.preventDefault(); setMsg("");
    if (!canCreate) { setMsg("Requires Operator — you are Viewer/Auditor"); return; }
    let cfg: any; try { cfg = JSON.parse(config); } catch (e: any) { setMsg(`Config JSON invalid: ${e.message}`); return; }
    setCreating(true);
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/policies`, { method:"POST", headers:{ "Content-Type":"application/json", ...(t?{Authorization:`Bearer ${t}`}:{}) }, body: JSON.stringify({type,name,configJson:cfg}) });
    const j = await r.json();
    if (r.ok) { setMsg(`Created ${j.policy.name} (${j.policy.id})`); setName(""); load(); }
    else if (r.status === 401) setMsg(`Failed: Not signed in — go to /login`);
    else if (r.status === 403) setMsg(`Failed: Requires ${j.error} — login as Operator/SuperAdmin`);
    else setMsg(`Failed: ${JSON.stringify(j.error).slice(0,140)}`);
    setCreating(false);
  }
  async function toggle(p: any) {
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/policies/${p.id}`, { method:"PATCH", headers:{ "Content-Type":"application/json", ...(t?{Authorization:`Bearer ${t}`}:{}) }, body: JSON.stringify({ enabled: !p.enabled }) });
    if (r.ok) load(); else setMsg("Toggle failed");
  }
  async function del(id: string, name: string) {
    if (!confirm(`Delete policy "${name}"? This cannot be undone.`)) return;
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/policies/${id}`, { method:"DELETE", headers: t?{Authorization:`Bearer ${t}`}:{} });
    if (r.ok) { setMsg(`Deleted policy "${name}"`); load(); } else setMsg("Delete failed — requires SuperAdmin. Login as admin@vmr.local");
  }
  async function triggerScan(deviceId: string) {
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/scans/trigger`, { method:"POST", headers:{ "Content-Type":"application/json", ...(t?{Authorization:`Bearer ${t}`}:{}) }, body: JSON.stringify({deviceId}) });
    const j = await r.json(); setMsg(r.ok ? j.message : `Scan failed: ${JSON.stringify(j.error).slice(0,120)}`);
    if (r.ok) load();
  }

  return (
    <div className="min-h-screen bg-slate0 text-stone0 p-4 lg:p-6 space-y-4">
      <div className="flex justify-between items-center"><a href="/" className="mono text-xs text-teal0 hover:underline">← Back to console</a><ThemeToggle /></div>
      <div className="display text-xl font-bold">POLICIES & SCANS <span className="mono text-xs bg-slate2 px-1.5 py-0.5 rounded">{policies.length}</span></div>
      {msg && <div className="mono text-xs bg-slate1 border border-slate2 rounded px-3 py-2">{msg}</div>}

      <form onSubmit={create} className="border border-slate2 rounded-lg bg-slate1 p-4 space-y-2">
        <div className="text-sm font-semibold">Create policy (real — drives scan/SLA/window/auto-remediation behavior)</div>
        <div className="flex flex-wrap gap-2 items-end">
          <div className="flex flex-col gap-1"><label className="mono text-[11px] text-white/40">TYPE</label>
            <select value={type} onChange={e=>{setType(e.target.value); if(e.target.value==="auto_remediate") setConfig('{\n  "riskThreshold": 90,\n  "allowActions": ["pkg_update"],\n  "requireApproval": true\n}'); else if(e.target.value==="scan_freq") setConfig('{\n  "group": "servers",\n  "cron": "0 2 * * *"\n}'); else if(e.target.value==="sla") setConfig('{\n  "kev": "24h", "critical": "7d", "high": "14d"\n}'); else setConfig('{\n  "group": "servers",\n  "cron": "0 2 * * 6",\n  "timezone": "UTC",\n  "durationHours": 4\n}');}} className="bg-slate0 border border-slate2 rounded px-3 py-1.5 mono text-sm">
              {["scan_freq","sla","auto_remediate","maintenance_window","exclusion"].map(t=><option key={t}>{t}</option>)}
            </select></div>
          <div className="flex flex-col gap-1"><label className="mono text-[11px] text-white/40">NAME</label>
            <input value={name} onChange={e=>setName(e.target.value)} required className="bg-slate0 border border-slate2 rounded px-3 py-1.5 mono text-sm w-56" /></div>
        </div>
        <textarea value={config} onChange={e=>setConfig(e.target.value)} rows={6} className={`w-full bg-slate0 border rounded px-3 py-2 mono text-xs focus:border-teal0 outline-none ${configError ? "border-vermilion" : "border-slate2"}`} />
        {configError && <div className="mono text-xs text-vermilion">Config JSON invalid: {configError}</div>}
        <button disabled={!canCreate || !!configError || creating} title={!canCreate ? "Requires Operator" : configError ? "Fix JSON first" : ""} className={`px-4 py-1.5 rounded mono text-sm font-semibold ${!canCreate || !!configError || creating ? "bg-slate2 text-white/40 cursor-not-allowed" : "bg-teal0 text-slate0 hover:bg-teal0/90"}`}>{creating ? "Creating…" : "Create policy"}</button>
        {!canCreate && <span className="mono text-xs text-white/40">Requires Operator — you are Viewer/Auditor</span>}
      </form>

      <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
        <table className="w-full text-sm">
          <thead className="mono text-xs text-white/50"><tr><th className="text-left px-4 py-2">Type</th><th className="text-left">Name</th><th className="text-left">Config</th><th className="text-left">Enabled</th><th></th></tr></thead>
          <tbody>
            {policies.map((p:any)=>(
              <tr key={p.id} className="border-t border-slate2">
                <td className="px-4 py-2 mono text-xs">{p.type}</td>
                <td className="mono text-xs">{p.name}</td>
                <td className="mono text-xs text-white/50 max-w-[280px] truncate" title={JSON.stringify(p.configJson)}>{JSON.stringify(p.configJson)}</td>
                <td>{canCreate ? <button onClick={()=>toggle(p)} className={`mono text-xs px-2 py-1 rounded focus-visible:ring-2 focus-visible:ring-teal0 ${p.enabled?'bg-teal0 text-slate0':'bg-slate2 text-white/50'}`}>{p.enabled?'ON':'OFF'}</button> : <span title="Requires Operator" className="mono text-xs bg-slate2 text-white/30 px-2 py-1 rounded cursor-not-allowed">OFF</span>}</td>
                <td>{canDelete ? <button onClick={()=>del(p.id, p.name)} className="mono text-xs border border-vermilion/40 text-vermilion px-2 py-1 rounded hover:bg-vermilion/10 focus-visible:ring-2 focus-visible:ring-vermilion">Del</button> : <span title="Requires SuperAdmin" className="mono text-xs text-white/30">—</span>}</td>
              </tr>
            ))}
            {!policies.length && <tr><td colSpan={5} className="px-4 py-6 text-center mono text-sm text-white/40">{msg || "No policies — create above"}</td></tr>}
          </tbody>
        </table>
      </div>

      <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
        <div className="px-4 py-3 border-b border-slate2 text-sm font-semibold">SCAN HISTORY (real — agent marks completed on next heartbeat)</div>
        <table className="w-full mono text-xs">
          <thead className="text-white/40"><tr><th className="text-left px-4 py-2">ID</th><th>Device</th><th>Status</th><th>Report hash</th><th>Started</th></tr></thead>
          <tbody>
            {scans.map((s:any)=>(
              <tr key={s.id} className="border-t border-slate2">
                <td className="px-4 py-1.5">{s.id.slice(-8)}</td>
                <td>{s.deviceId.slice(-8)}</td>
                <td><span className={`px-1.5 rounded ${s.status==='completed'?'bg-teal0 text-slate0':s.status==='requested'?'bg-amber0 text-slate0':'bg-slate2'}`}>{s.status}</span></td>
                <td className="text-white/40">{s.reportHash ? s.reportHash.slice(0,16)+'…' : '—'}</td>
                <td className="text-white/40">{new Date(s.startedAt).toLocaleString()}</td>
              </tr>
            ))}
            {!scans.length && <tr><td colSpan={5} className="px-4 py-4 text-center text-white/40">No scans yet</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
