"use client";
import { useEffect, useState } from "react";
import { ThemeToggle } from "../../components/theme-toggle";
const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function DevicesPage() {
  const [devices, setDevices] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    fetch(`${API}/devices`).then(r=>r.json()).then(d=>{setDevices(d.devices||[]);setLoading(false);}).catch(()=>setLoading(false));
  }, []);
  return (
    <div className="min-h-screen bg-slate0 text-stone0 p-4 lg:p-6 space-y-4">
      <div className="flex justify-between items-center"><a href="/" className="mono text-xs text-teal0 hover:underline">← Back to console</a><ThemeToggle /></div>
      <div className="display text-xl font-bold">DEVICES <span className="mono text-xs bg-slate2 px-1.5 py-0.5 rounded">{devices.length}</span></div>
      {loading ? <div className="mono text-sm text-white/40">Loading…</div> : (
        <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
          <div className="overflow-auto">
            <table className="w-full text-sm">
              <thead className="mono text-xs text-white/50"><tr><th className="text-left px-4 py-2">Hostname</th><th className="text-left">OS</th><th className="text-left">Group</th><th className="text-left">Tier</th><th className="text-left">Cert</th><th className="text-left">Last seen</th></tr></thead>
              <tbody>
                {devices.length ? devices.map((d:any)=>(
                  <tr key={d.id} className="border-t border-slate2 hover:bg-slate2/50">
                    <td className="px-4 py-2 mono"><a href={`/devices/${d.id}`} className="hover:text-teal0 hover:underline">{d.hostname}</a></td>
                    <td>{d.os} {d.osVersion}</td>
                    <td><span className="bg-slate2 px-1.5 py-0.5 rounded text-xs mono">{d.group}</span></td>
                    <td><span className={`px-1.5 py-0.5 rounded text-xs ${d.criticality>=4?'bg-vermilion text-white':'bg-slate2'}`}>tier {d.criticality}</span></td>
                    <td className="mono text-xs">{d.certFingerprint ? <span className="text-teal0">✓ {String(d.certFingerprint).slice(0,12)}…</span> : <span className="text-white/30">none</span>}</td>
                    <td className="mono text-xs text-white/60">{new Date(d.lastSeen).toLocaleString()}</td>
                  </tr>
                )) : (
                  <tr><td colSpan={6} className="px-4 py-8 text-center mono text-sm text-white/40">No hosts yet — <a href="/" className="text-teal0 hover:underline">add hosts from the console</a></td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
