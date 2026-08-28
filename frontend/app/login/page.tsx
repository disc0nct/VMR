"use client";
import { useState } from "react";
export default function Login() {
  const [email, setEmail] = useState("admin@vmr.local");
  const [password, setPassword] = useState("Admin123!");
  const [msg, setMsg] = useState("");
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const r = await fetch((process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1") + "/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
    const j = await r.json();
    setMsg(r.ok ? `Token: ${j.token.slice(0,24)}… role=${j.user.role}` : `Error: ${JSON.stringify(j)}`);
    if (r.ok) localStorage.setItem("vmr_token", j.token);
  }
  return (
    <div className="min-h-screen flex items-center justify-center bg-slate0 p-4">
      <form onSubmit={submit} className="w-full max-w-sm border border-slate2 bg-slate1 rounded-lg p-6 space-y-4">
        <div className="display text-xl font-bold">VMR Sign in <span className="text-teal0">on-prem</span></div>
        <div className="mono text-xs text-white/50">RBAC: SuperAdmin / Analyst / Operator / Auditor / Viewer + MFA</div>
        <input value={email} onChange={e=>setEmail(e.target.value)} placeholder="email" className="w-full bg-slate0 border border-slate2 rounded px-3 py-2 mono text-sm" />
        <input value={password} type="password" onChange={e=>setPassword(e.target.value)} placeholder="password" className="w-full bg-slate0 border border-slate2 rounded px-3 py-2 mono text-sm" />
        <button className="w-full bg-teal0 text-slate0 py-2 rounded font-semibold">Sign in</button>
        <div className="mono text-xs text-white/60 break-all">{msg}</div>
        <div className="mono text-xs text-white/30">Demo: admin@vmr.local / Admin123! ; analyst@vmr.local / Analyst123! ; operator@vmr.local / Operator123!</div>
      </form>
    </div>
  );
}
