"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { ThemeToggle } from "../../components/theme-toggle";
export default function Login() {
  const router = useRouter();
  const [email, setEmail] = useState("admin@vmr.local");
  const [password, setPassword] = useState("Admin123!");
  const [totpCode, setTotpCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [msg, setMsg] = useState("");
  const [loading, setLoading] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true); setMsg("");
    const api = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");
    try {
      const r = await fetch(`${api}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, ...(mfaRequired && totpCode ? { totpCode } : {}) }),
        credentials: "include",
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) {
        if (j.mfaRequired) { setMfaRequired(true); setMsg("MFA required — enter the 6-digit code from your authenticator app"); return; }
        const err = j.error ? (typeof j.error === "string" ? j.error : JSON.stringify(j.error)) : `HTTP ${r.status}`;
        setMsg(r.status === 401 ? `Login failed: ${err}` : `Error: ${err}`);
        if (!r.status) setMsg(`Cannot reach API at ${api} — is backend running on :3001? Run run-windows.bat`);
        return;
      }
      localStorage.setItem("vmr_token", j.token);
      localStorage.setItem("vmr_user", JSON.stringify(j.user));
      document.cookie = `vmr_token=${j.token}; path=/; max-age=28800`;
      setMsg(`Welcome ${j.user.role} ${j.user.email} — redirecting...`);
      setTimeout(() => router.push("/"), 600);
    } catch (err: any) {
      setMsg(`Network error: ${String(err).slice(0,120)} — is backend on :3001?`);
    } finally { setLoading(false); }
  }
  return (
    <div className="min-h-screen bg-slate0 p-4">
      <div className="max-w-sm mx-auto flex justify-end mb-2"><ThemeToggle /></div>
      <div className="flex items-center justify-center">
      <form onSubmit={submit} className="w-full max-w-sm border border-slate2 bg-slate1 rounded-lg p-6 space-y-4">
        <div className="display text-xl font-bold">VMR Sign in <span className="text-teal0">on-prem</span></div>
        <div className="mono text-xs text-white/50">RBAC: SuperAdmin / Analyst / Operator / Auditor / Viewer + MFA</div>
        <div className="mono text-[11px] text-amber0 bg-amber0/10 border border-amber0/20 rounded px-2 py-1">Real DB auth — no hardcoded bypass. Seeded users are in SQLite at backend/prisma/dev.db</div>
        <input value={email} onChange={e=>setEmail(e.target.value)} placeholder="email" autoComplete="email" required className="w-full bg-slate0 border border-slate2 rounded px-3 py-2 mono text-sm focus:border-teal0 outline-none" />
        <input value={password} type="password" onChange={e=>setPassword(e.target.value)} placeholder="password" autoComplete="current-password" required className="w-full bg-slate0 border border-slate2 rounded px-3 py-2 mono text-sm focus:border-teal0 outline-none" />
        {mfaRequired && <input value={totpCode} onChange={e=>setTotpCode(e.target.value)} placeholder="6-digit MFA code" inputMode="numeric" maxLength={6} className="w-full bg-slate0 border border-amber0/40 rounded px-3 py-2 mono text-sm focus:border-teal0 outline-none tracking-[0.3em] text-center" />}
        <button disabled={loading} className={`w-full py-2 rounded font-semibold transition ${loading ? "bg-slate2 text-white/50 cursor-not-allowed" : "bg-teal0 text-slate0 hover:bg-teal0/90"}`}>{loading ? "Signing in…" : "Sign in"}</button>
        {msg && <div className={`mono text-xs break-all px-2 py-1 rounded border ${msg.includes("Welcome") ? "bg-teal0/10 border-teal0/30 text-teal0" : "bg-vermilion/10 border-vermilion/30 text-vermilion"}`}>{msg}</div>}
        <div className="mono text-xs text-white/30 leading-relaxed">Real logins (from DB):<br/>admin@vmr.local / Admin123! (SuperAdmin)<br/>analyst@vmr.local / Analyst123! • operator@vmr.local / Operator123!<br/>auditor@vmr.local / Auditor123! • viewer@vmr.local / Viewer123!<br/><span className="text-white/20">If login fails, run: Set-Location backend; npx tsx src/seed.ts</span></div>
        <a href="/" className="mono text-xs text-teal0 hover:underline block text-center">← Back to console (guest view)</a>
      </form>
      </div>
    </div>
  );
}
