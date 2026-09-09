"use client";
import { useEffect, useState } from "react";
import { Ban, Check, Trash2, UserPlus } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, EmptyState } from "../../components/ui";
import { PopupToast } from "../../components/toast";
import { useAuth, authHeaders } from "../../components/auth";
import {
  AlertDialog,
  Chip,
  Input,
  Label,
  ListBox,
  Select,
  Skeleton,
  Table,
  TextField,
} from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";
const ROLES = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"];

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const USERS_COLS_KEY = "vmr-cols:users:list";
function loadColWidths(): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(USERS_COLS_KEY) : null;
    if (raw) {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const out: Record<string, number> = {};
      for (const k of Object.keys(parsed)) {
        const v = parsed[k];
        if (typeof v === "number" && Number.isFinite(v)) out[k] = v;
      }
      return out;
    }
  } catch {}
  return {};
}
function saveColWidths(widths: ReadonlyMap<unknown, unknown>) {
  try {
    const out: Record<string, number> = {};
    widths.forEach((v, k) => {
      const n = typeof v === "number" ? v : Number(v);
      if (Number.isFinite(n)) out[String(k)] = n;
    });
    window.localStorage.setItem(USERS_COLS_KEY, JSON.stringify(out));
  } catch {}
}

// Numeric/date-aware cell comparator: numbers numerically, ISO dates by time,
// everything else with localeCompare.
function compareCells(a: unknown, b: unknown): number {
  if (a == null && b == null) return 0;
  if (a == null) return -1;
  if (b == null) return 1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  const sa = String(a);
  const sb = String(b);
  const ta = Date.parse(sa);
  const tb = Date.parse(sb);
  if (!Number.isNaN(ta) && !Number.isNaN(tb)) return ta - tb;
  return sa.localeCompare(sb);
}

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
  const [colWidths] = useState<Record<string, number>>(loadColWidths);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }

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

  const userSortGetters: Record<string, (u: any) => unknown> = {
    email: (u: any) => u.email,
    role: (u: any) => u.role,
  };
  const userSortGetter = sortDescriptor ? userSortGetters[String(sortDescriptor.column)] : undefined;
  const userSortDir = sortDescriptor?.direction;
  const sortedUsers = userSortGetter && userSortDir
    ? [...users].sort((a, b) => {
        const c = compareCells(userSortGetter(a), userSortGetter(b));
        return userSortDir === "descending" ? -c : c;
      })
    : users;

  return (
    <Shell active="/users">
      <PageHeader title="Users & RBAC" subtitle="Manage access — SuperAdmin only" />
      <Content>
        {auth.isSuperAdmin && (
          <Card title="Create user">
            <form onSubmit={createUser} className="flex flex-wrap gap-3 items-end">
              <TextField value={email} onChange={setEmail} type="email" isRequired className="w-56">
                <Label className="block text-2xs font-mono uppercase text-text-muted mb-1">Email</Label>
                <Input className="mono text-xs w-full" />
              </TextField>
              <TextField value={password} onChange={setPassword} type="password" isRequired minLength={8} className="w-40">
                <Label className="block text-2xs font-mono uppercase text-text-muted mb-1">Password</Label>
                <Input className="mono text-xs w-full" />
              </TextField>
              <div className="min-w-[140px]">
                <Select value={role} onChange={(v) => setRole(v == null ? "Viewer" : String(v))}>
                  <Label className="block text-2xs font-mono uppercase text-text-muted mb-1">Role</Label>
                  <Select.Trigger>
                    <Select.Value />
                    <Select.Indicator />
                  </Select.Trigger>
                  <Select.Popover>
                    <ListBox>
                      {ROLES.map(r => (
                        <ListBox.Item key={r} id={r} textValue={r}>{r}<ListBox.ItemIndicator /></ListBox.Item>
                      ))}
                    </ListBox>
                  </Select.Popover>
                </Select>
              </div>
              <Button variant="primary" type="submit"><UserPlus size={14} className="shrink-0" />Create</Button>
            </form>
          </Card>
        )}

        <Card title="Users" subtitle={`${users.length} accounts`} padding="p-0">
          {loading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          : loadDenied ? <EmptyState title="No permission" description="Listing users requires SuperAdmin — sign in with an admin account." action={<Link href="/login"><Button variant="primary">Sign in</Button></Link>} />
          : users.length === 0 ? <EmptyState title="No users found" description="No user accounts exist yet — create the first one above." />
          : (
            <Table>
              <Table.ScrollContainer className="overflow-auto">
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Users" className="min-w-[640px]" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header className="sticky top-0 z-10 bg-surface">
                    <Table.Column isRowHeader id="email" allowsSorting defaultWidth={colWidths.email ?? 220} minWidth={150}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Email</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="role" allowsSorting defaultWidth={colWidths.role ?? 150} minWidth={110}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Role</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="mfa" defaultWidth={colWidths.mfa ?? 110} minWidth={80}>
                      MFA
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="status" defaultWidth={colWidths.status ?? 110} minWidth={80}>
                      Status
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column>Actions</Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {sortedUsers.map((u: any) => (
                      <Table.Row key={u.id} id={u.id} className="hover:bg-surface-hover">
                        <Table.Cell className="mono text-text-primary">{u.email}</Table.Cell>
                        <Table.Cell>
                          {auth.isSuperAdmin ? (
                            <Select defaultValue={u.role} onChange={(v) => { if (v != null) patch(u.id, { role: String(v) }); }} className="w-32">
                              <Select.Trigger>
                                <Select.Value className="mono text-2xs" />
                                <Select.Indicator />
                              </Select.Trigger>
                              <Select.Popover>
                                <ListBox>
                                  {ROLES.map(r => (
                                    <ListBox.Item key={r} id={r} textValue={r}>{r}<ListBox.ItemIndicator /></ListBox.Item>
                                  ))}
                                </ListBox>
                              </Select.Popover>
                            </Select>
                          ) : (
                            <Chip color="default" variant="soft" size="sm" className="font-mono text-2xs">{u.role}</Chip>
                          )}
                        </Table.Cell>
                        <Table.Cell>{u.mfaEnabled ? <Chip color="success" variant="soft" size="sm" className="font-mono text-2xs">MFA ON</Chip> : <span className="text-text-muted text-2xs">—</span>}</Table.Cell>
                        <Table.Cell>{u.disabled ? <Chip color="danger" variant="soft" size="sm" className="font-mono text-2xs">Disabled</Chip> : <Chip color="success" variant="soft" size="sm" className="font-mono text-2xs">Active</Chip>}</Table.Cell>
                        <Table.Cell>
                          <div className="flex gap-1">
                            {auth.isSuperAdmin && <>
                              {u.disabled
                                ? <Button variant="ghost" aria-label="Enable" onClick={() => patch(u.id, { disabled: false })} className="!text-2xs"><Check size={14} className="shrink-0" /></Button>
                                : <Button variant="ghost" aria-label="Disable" onClick={() => setPendingAction({ kind: "disable", id: u.id, email: u.email })} className="!text-2xs"><Ban size={14} className="shrink-0" /></Button>}
                              <Button variant="ghost" aria-label="Delete" onClick={() => setPendingAction({ kind: "delete", id: u.id, email: u.email })} className="!text-danger !text-2xs"><Trash2 size={14} className="shrink-0" /></Button>
                            </>}
                          </div>
                        </Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
                </Table.ResizableContainer>
              </Table.ScrollContainer>
            </Table>
          )}
        </Card>
        <PopupToast message={msg} onClose={() => setMsg("")} />
        {/* Inline confirmation for Disable and Delete (no native confirm()) */}
        <AlertDialog.Backdrop isOpen={!!pendingAction} onOpenChange={(open) => { if (!open) setPendingAction(null); }} isDismissable={false}>
          <AlertDialog.Container>
            <AlertDialog.Dialog aria-label="Confirm user action" className="sm:max-w-sm">
              <AlertDialog.Header>
                <AlertDialog.Icon status="danger" />
                <AlertDialog.Heading>{pendingAction ? (pendingAction.kind === "disable" ? "Disable user?" : "Delete user?") : ""}</AlertDialog.Heading>
              </AlertDialog.Header>
              <AlertDialog.Body>
                {pendingAction && (
                  <div className="text-xs text-text-secondary">
                    {pendingAction.kind === "disable"
                      ? <>Disable <span className="mono text-text-primary">{pendingAction.email}</span>? They will no longer be able to sign in. You can re-enable them later.</>
                      : <>Delete <span className="mono text-text-primary">{pendingAction.email}</span>? This cannot be undone.</>}
                  </div>
                )}
              </AlertDialog.Body>
              <AlertDialog.Footer>
                <Button variant="secondary" onPress={() => setPendingAction(null)}>Cancel</Button>
                <Button variant="danger" loading={actionBusy} onPress={confirmPending}>{pendingAction ? (<>{pendingAction.kind === "disable" ? <Ban size={14} className="shrink-0" /> : <Trash2 size={14} className="shrink-0" />}{pendingAction.kind === "disable" ? "Disable" : "Delete"}</>) : ""}</Button>
              </AlertDialog.Footer>
            </AlertDialog.Dialog>
          </AlertDialog.Container>
        </AlertDialog.Backdrop>
      </Content>
    </Shell>
  );
}
