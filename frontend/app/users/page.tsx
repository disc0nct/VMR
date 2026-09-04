"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { useAuth, authHeaders } from "../../components/auth";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";
const ROLES = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"];

export default function UsersPage() {
  const auth = useAuth();
  const router = useRouter();
  const [users, setUsers] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadDenied, setLoadDenied] = useState(false);
  const [msg, setMsg] = useState("");
  const [email, setEmail] = useState(""); const [password, setPassword] = useState(""); const [role, setRole] = useState("Viewer");
  const [pendingAction, setPendingAction] = useState<null | { kind: "disable" | "delete"; id: string; email: string }>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Whole page is SuperAdmin-only: anyone else is sent back to / with a message.
  const pageDenied = auth.loaded && !auth.isSuperAdmin;
  useEffect(() => {
    if (!pageDenied) return;
    try { sessionStorage.setItem("vmr_notice", "Users & RBAC requires SuperAdmin — you were sent back to the dashboard."); } catch {}
    const t = setTimeout(() => router.replace("/"), 1500);
    return () => clearTimeout(t);
  }, [pageDenied, router]);

  useEffect(() => { auth.load(); load(); }, []);

  function load() {
    setLoading(true);
    setLoadDenied(false);
    fetch(`${API}/users`, { headers: authHeaders() }).then(async r => {
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        if (r.status === 401 || r.status === 403) { setLoadDenied(true); setUsers([]); }
        else setMsg(typeof d.error === "string" ? d.error : `Load failed (${r.status})`);
      }
      else if (d.error) { setMsg(typeof d.error === "string" ? d.error : JSON.stringify(d.error).slice(0, 120)); }
      else setUsers(d.users || []);
    }).catch(() => setMsg("Network error — cannot reach API (is backend on :3001?)")).finally(() => setLoading(false));
  }

  async function createUser(e: React.FormEvent) {
    e.preventDefault(); setMsg("");
    try {
      const r = await fetch(`${API}/users`, { method: "POST", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({ email, password, role }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) setMsg(describeFailure(r, j));
      else { setMsg(`Created ${j.user.email} (${j.user.role})`); setEmail(""); setPassword(""); load(); }
    } catch {
      setMsg(describeFailure(null, null));
    }
  }
  function describeFailure(r: Response | null, body: any): string {
    if (!r) return "Network error — cannot reach API (is backend on :3001?)";
    if (r.status === 401 || r.status === 403) return `Permission denied (${r.status}) — requires SuperAdmin`;
    const err = body?.error;
    return `Failed (${r.status})${typeof err === "string" ? `: ${err}` : err ? `: ${JSON.stringify(err).slice(0, 100)}` : ""}`;
  }

  async function patch(id: string, body: any) {
    let r: Response | null = null;
    let j: any = {};
    try {
      r = await fetch(`${API}/users/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify(body) });
      j = await r.json().catch(() => ({}));
    } catch { r = null; }
    if (r && r.ok) load(); else setMsg(describeFailure(r, j));
  }
  async function confirmPending() {
    if (!pendingAction) return;
    setActionBusy(true);
    const { kind, id, email } = pendingAction;
    let r: Response | null = null;
    let j: any = {};
    try {
      if (kind === "disable") {
        r = await fetch(`${API}/users/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({ disabled: true }) });
        j = await r.json().catch(() => ({}));
        if (r.ok) setMsg(`Disabled ${email}`);
      } else {
        r = await fetch(`${API}/users/${id}`, { method: "DELETE", headers: authHeaders() });
        j = await (r as Response).json().catch(() => ({}));
        if ((r as Response).ok) setMsg(`Deleted ${email}`);
      }
      if (r && !r.ok) setMsg(describeFailure(r, j));
      if (!r) setMsg(describeFailure(null, null));
      if (r && r.ok) load();
    } catch {
      setMsg(describeFailure(null, null));
    }
    setActionBusy(false);
    setPendingAction(null);
  }

  if (pageDenied) {
    return (
      <Shell active="/users">
        <PageHeader title="Users & RBAC" subtitle="Manage access — SuperAdmin only" />
        <Content>
          <Card title="Not authorized">
            <div className="text-xs text-text-secondary">Users &amp; RBAC requires the SuperAdmin role — redirecting to the dashboard…</div>
            <div className="mt-3"><Link href="/"><Button variant="secondary">Back to dashboard now</Button></Link></div>
          </Card>
        </Content>
      </Shell>
    );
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
          {loading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} />)}</div>
          : loadDenied ? <EmptyState title="No permission" description="Listing users requires SuperAdmin — sign in with an admin account." action={<Link href="/login"><Button variant="primary">Sign in</Button></Link>} />
          : users.length === 0 ? <EmptyState title="No users found" description="No user accounts exist yet — create the first one above." />
          : (
            <div className="overflow-auto">
              <table className="data-table">
                <thead><tr><th>Email</th><th>Role</th><th>MFA</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>
                  {users.map((u: any) => (
                    <tr key={u.id}>
                      <td className="mono text-text-primary">{u.email}</td>
                      <td>{auth.isSuperAdmin ? <select defaultValue={u.role} onChange={e => patch(u.id, { role: e.target.value })} className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded px-1.5 py-0.5 text-2xs mono text-text-primary">{ROLES.map(r => <option key={r}>{r}</option>)}</select> : <Badge variant="neutral">{u.role}</Badge>}</td>
                      <td>{u.mfaEnabled ? <Badge variant="success">MFA ON</Badge> : <span className="text-text-muted text-2xs">—</span>}</td>
                      <td>{u.disabled ? <Badge variant="danger">disabled</Badge> : <Badge variant="success">active</Badge>}</td>
                      <td className="flex gap-1">
                        {auth.isSuperAdmin && <>
                          {u.disabled
                            ? <Button variant="ghost" onClick={() => patch(u.id, { disabled: false })} className="!text-2xs">Enable</Button>
                            : <Button variant="ghost" onClick={() => setPendingAction({ kind: "disable", id: u.id, email: u.email })} className="!text-2xs">Disable</Button>}
                          <Button variant="ghost" onClick={() => setPendingAction({ kind: "delete", id: u.id, email: u.email })} className="!text-danger !text-2xs">Delete</Button>
                        </>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        {msg && <div className="text-xs text-text-secondary bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2 mono">{msg}</div>}
        {/* Inline confirmation for Disable and Delete (no native confirm()) */}
        {pendingAction && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" role="dialog" aria-modal="true">
            <div className="bg-surface border border-[var(--border-default)] rounded-lg max-w-sm w-full">
              <div className="px-4 py-3 border-b border-[var(--border-default)]">
                <div className="text-sm font-semibold text-text-primary">{pendingAction.kind === "disable" ? "Disable user?" : "Delete user?"}</div>
              </div>
              <div className="p-4 space-y-3">
                <div className="text-xs text-text-secondary">
                  {pendingAction.kind === "disable"
                    ? <>Disable <span className="mono text-text-primary">{pendingAction.email}</span>? They will no longer be able to sign in. You can re-enable them later.</>
                    : <>Delete <span className="mono text-text-primary">{pendingAction.email}</span>? This cannot be undone.</>}
                </div>
                <div className="flex items-center justify-end gap-2">
                  <Button variant="secondary" onClick={() => setPendingAction(null)}>Cancel</Button>
                  <Button variant="danger" loading={actionBusy} onClick={confirmPending}>{pendingAction.kind === "disable" ? "Disable" : "Delete"}</Button>
                </div>
              </div>
            </div>
          </div>
        )}
      </Content>
    </Shell>
  );
}
