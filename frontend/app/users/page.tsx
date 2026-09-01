"use client";
import { useEffect, useState } from "react";
import { ThemeToggle } from "../../components/theme-toggle";
const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";
const ROLES = ["SuperAdmin","TenantAdmin","Analyst","Operator","Auditor","Viewer"];

export default function UsersPage() {
  const [users, setUsers] = useState<any[]>([]);
  const [roles, setRoles] = useState<string[]>(ROLES);
  const [msg, setMsg] = useState("");
  const [email, setEmail] = useState(""); const [password, setPassword] = useState(""); const [role, setRole] = useState("Viewer");
  const [me, setMe] = useState<any>(null);

  function load() {
    const t = localStorage.getItem("vmr_token");
    fetch(`${API}/users`, { headers: t ? { Authorization: `Bearer ${t}` } : {} }).then(r=>r.json()).then(d=>{
      if (d.error) { setMsg(d.error); } else { setUsers(d.users||[]); setRoles(d.roles||ROLES); }
    }).catch(()=>setMsg("Cannot reach API — is backend on :3001?"));
    fetch(`${API}/auth/me`, { headers: t ? { Authorization: `Bearer ${t}` } : {} }).then(r=>r.json()).then(setMe).catch(()=>{});
  }
  useEffect(load, []);

  async function createUser(e: React.FormEvent) {
    e.preventDefault(); setMsg("");
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/users`, { method:"POST", headers:{ "Content-Type":"application/json", ...(t?{Authorization:`Bearer ${t}`}:{}) }, body: JSON.stringify({email,password,role}) });
    const j = await r.json();
    if (!r.ok) setMsg(`Create failed: ${JSON.stringify(j.error).slice(0,120)}`);
    else { setMsg(`Created ${j.user.email} (${j.user.role})`); setEmail(""); setPassword(""); load(); }
  }
  async function patch(id: string, body: any) {
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/users/${id}`, { method:"PATCH", headers:{ "Content-Type":"application/json", ...(t?{Authorization:`Bearer ${t}`}:{}) }, body: JSON.stringify(body) });
    const j = await r.json(); setMsg(r.ok ? `Updated ${j.user.email}` : `Failed: ${JSON.stringify(j.error).slice(0,120)}`);
    if (r.ok) load();
  }
  async function del(id: string, email: string) {
    if (!confirm(`Delete ${email}?`)) return;
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/users/${id}`, { method:"DELETE", headers: t?{Authorization:`Bearer ${t}`}:{} });
    const j = await r.json(); setMsg(r.ok ? `Deleted ${email}` : `Failed: ${JSON.stringify(j.error).slice(0,120)}`);
    if (r.ok) load();
  }

  return (
    <div className="min-h-screen bg-slate0 text-stone0 p-4 lg:p-6 space-y-4">
      <div className="flex justify-between items-center"><a href="/" className="mono text-xs text-teal0 hover:underline">← Back to console</a><ThemeToggle /></div>
      <div className="display text-xl font-bold">USERS & RBAC <span className="mono text-xs bg-slate2 px-1.5 py-0.5 rounded">{users.length}</span> <span className="mono text-xs text-white/40">SuperAdmin only</span></div>
      {msg && <div className="mono text-xs bg-slate1 border border-slate2 rounded px-3 py-2">{msg}</div>}
      {me?.role !== "SuperAdmin" && <div className="mono text-xs bg-amber0/10 border border-amber0/30 rounded px-3 py-2 text-amber0">You are {me?.role||"not logged in"} — create/update/delete requires SuperAdmin. Login at <a href="/login" className="underline">/login</a> as admin@vmr.local.</div>}

      <form onSubmit={createUser} className="border border-slate2 rounded-lg bg-slate1 p-4 flex flex-wrap gap-2 items-end">
        <div className="flex flex-col gap-1"><label className="mono text-[11px] text-white/40">EMAIL</label>
          <input value={email} onChange={e=>setEmail(e.target.value)} required type="email" className="bg-slate0 border border-slate2 rounded px-3 py-1.5 mono text-sm w-64" /></div>
        <div className="flex flex-col gap-1"><label className="mono text-[11px] text-white/40">PASSWORD (min 8)</label>
          <input value={password} onChange={e=>setPassword(e.target.value)} required minLength={8} type="password" className="bg-slate0 border border-slate2 rounded px-3 py-1.5 mono text-sm w-48" /></div>
        <div className="flex flex-col gap-1"><label className="mono text-[11px] text-white/40">ROLE</label>
          <select value={role} onChange={e=>setRole(e.target.value)} className="bg-slate0 border border-slate2 rounded px-3 py-1.5 mono text-sm">{roles.map(r=><option key={r}>{r}</option>)}</select></div>
        <button className="bg-teal0 text-slate0 px-4 py-1.5 rounded mono text-sm font-semibold">Create user</button>
      </form>

      <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
        <table className="w-full text-sm">
          <thead className="mono text-xs text-white/50"><tr><th className="text-left px-4 py-2">Email</th><th className="text-left">Role</th><th className="text-left">MFA</th><th className="text-left">Actions</th></tr></thead>
          <tbody>
            {users.map((u:any)=>(
              <tr key={u.id} className="border-t border-slate2">
                <td className="px-4 py-2 mono">{u.email}</td>
                <td><select defaultValue={u.role} onChange={e=>patch(u.id,{role:e.target.value})} className="bg-slate0 border border-slate2 rounded px-2 py-1 mono text-xs">{roles.map(r=><option key={r}>{r}</option>)}</select></td>
                <td className="mono text-xs">{u.mfaEnabled ? <span className="text-teal0">✓ enabled</span> : <span className="text-white/30">—</span>}</td>
                <td className="flex gap-1 py-1.5">
                  <button onClick={()=>patch(u.id,{disabled:true})} className="mono text-xs border border-slate2 px-2 py-1 rounded hover:bg-slate2">Disable</button>
                  <button onClick={()=>patch(u.id,{disabled:false})} className="mono text-xs border border-slate2 px-2 py-1 rounded hover:bg-slate2">Enable</button>
                  <button onClick={()=>del(u.id,u.email)} className="mono text-xs border border-vermilion/40 text-vermilion px-2 py-1 rounded hover:bg-vermilion/10">Delete</button>
                </td>
              </tr>
            ))}
            {!users.length && <tr><td colSpan={4} className="px-4 py-6 text-center mono text-sm text-white/40">{msg || "No users (login as SuperAdmin to manage)"}</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
