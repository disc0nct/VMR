"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { useAuth, authHeaders } from "../../components/auth";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";
const ROLES = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"];

export default function UsersPage() {
  const auth = useAuth();
  const [users, setUsers] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  const [email, setEmail] = useState(""); const [password, setPassword] = useState(""); const [role, setRole] = useState("Viewer");

  useEffect(() => { auth.load(); load(); }, []);

  function load() {
    fetch(`${API}/users`, { headers: authHeaders() }).then(r => r.json()).then(d => {
      if (d.error) setMsg(d.error); else setUsers(d.users || []);
    }).catch(() => setMsg("Cannot reach API — is backend on :3001?"));
  }

  async function createUser(e: React.FormEvent) {
    e.preventDefault(); setMsg("");
    const r = await fetch(`${API}/users`, { method: "POST", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({ email, password, role }) });
    const j = await r.json();
    if (!r.ok) setMsg(`Failed: ${JSON.stringify(j.error).slice(0, 100)}`);
    else { setMsg(`Created ${j.user.email} (${j.user.role})`); setEmail(""); setPassword(""); load(); }
  }
  async function patch(id: string, body: any) {
    const r = await fetch(`${API}/users/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify(body) });
    if (r.ok) load(); else setMsg("Update failed — requires SuperAdmin");
  }
  async function del(id: string, email: string) {
    if (!confirm(`Delete ${email}?`)) return;
    const r = await fetch(`${API}/users/${id}`, { method: "DELETE", headers: authHeaders() });
    if (r.ok) { setMsg(`Deleted ${email}`); load(); }
  }

  return (
    <Shell active="/users">
      <PageHeader title="Users & RBAC" subtitle="Manage access — SuperAdmin only" />
      <Content>
        {auth.isSuperAdmin && (
          <Card title="Create user">
            <form onSubmit={createUser} className="flex flex-wrap gap-3 items-end">
              <div><label className="block text-2xs font-mono uppercase text-text-muted mb-1">Email</label>
                <input value={email} onChange={e => setEmail(e.target.value)} required type="email" className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs w-56 text-text-primary" /></div>
              <div><label className="block text-2xs font-mono uppercase text-text-muted mb-1">Password</label>
                <input value={password} onChange={e => setPassword(e.target.value)} required minLength={8} type="password" className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs w-40 text-text-primary" /></div>
              <div><label className="block text-2xs font-mono uppercase text-text-muted mb-1">Role</label>
                <select value={role} onChange={e => setRole(e.target.value)} className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary">{ROLES.map(r => <option key={r}>{r}</option>)}</select></div>
              <Button variant="primary" type="submit">Create</Button>
            </form>
          </Card>
        )}

        <Card title="Users" subtitle={`${users.length} accounts`} padding="p-0">
          {users.length === 0 ? <EmptyState title="No users loaded" description="Login as SuperAdmin to manage users." action={<Link href="/login"><Button variant="primary">Sign in</Button></Link>} />
          : (
            <div className="overflow-auto">
              <table className="data-table">
                <thead><tr><th>Email</th><th>Role</th><th>MFA</th><th>Actions</th></tr></thead>
                <tbody>
                  {users.map((u: any) => (
                    <tr key={u.id}>
                      <td className="mono text-text-primary">{u.email}</td>
                      <td>{auth.isSuperAdmin ? <select defaultValue={u.role} onChange={e => patch(u.id, { role: e.target.value })} className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded px-1.5 py-0.5 text-2xs mono text-text-primary">{ROLES.map(r => <option key={r}>{r}</option>)}</select> : <Badge variant="neutral">{u.role}</Badge>}</td>
                      <td>{u.mfaEnabled ? <Badge variant="success">MFA ON</Badge> : <span className="text-text-muted text-2xs">—</span>}</td>
                      <td className="flex gap-1">
                        {auth.isSuperAdmin && <>
                          <Button variant="ghost" onClick={() => patch(u.id, { disabled: true })} className="!text-2xs">Disable</Button>
                          <Button variant="ghost" onClick={() => patch(u.id, { disabled: false })} className="!text-2xs">Enable</Button>
                          <Button variant="ghost" onClick={() => del(u.id, u.email)} className="!text-danger !text-2xs">Delete</Button>
                        </>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </Content>
    </Shell>
  );
}
