"use client";
import { useEffect, useState } from "react";
import { Ban, Check, Trash2, UserPlus } from "lucide-react";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, EmptyState } from "../../components/ui";
import { PopupToast } from "../../components/toast";
import { useAuth } from "../../components/auth";
import { useCapability } from "../../components/rbac";
import {
  AlertDialog,
  Chip,
  Form,
  Input,
  Label,
  ListBox,
  Select,
  Skeleton,
  Table,
  TextField,
} from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { fetchApi, isApiContractError, requireArrayField } from "../../components/api";
import { useLatestRequest } from "../../lib/latest-request";

const ROLES = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"];

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const USERS_COLS_KEY = "vmr-cols:users:list:v2";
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
  // Roster reads are versioned: one instance per refreshable resource, disposed
  // on unmount. See lib/latest-request.ts for why the "is this still the
  // newest?" check lives at the state write and not in fetchApi.
  const latest = useLatestRequest();
  const [users, setUsers] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadDenied, setLoadDenied] = useState(false);
  // A failed roster read is not an empty roster: "No users found / create the
  // first one above" is a claim about the whole directory, and printing it
  // after a transport failure invites an operator to seed a duplicate admin.
  const [rosterUnreadable, setRosterUnreadable] = useState(false);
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

  // P0 / BE-052: every gate on this page is ONE row of the shared permission
  // table. It used to ask `auth.isSuperAdmin` — a hand-written
  // `user?.role === "SuperAdmin"` literal in components/auth.tsx — in FOUR
  // places (the page gate, the Create card, the per-row role select, the
  // per-row actions), and then restated the minimum role in five more
  // hand-written strings. Meanwhile PERM_MAP's own `create_user` entry sat
  // there consulted by NOTHING: the restated-expression defect from the other
  // direction, an UNUSED rule, which is harder to notice than a copy because a
  // grep for the rule finds it.
  //
  // The server is the authority — modules/users/routes.ts applies ONE
  // `requireRole('SuperAdmin')` to the whole router — and these are that rule
  // asked through the single entry point, so the gate, the notice and the
  // "Requires X" copy are three readings of one answer. `reason` is EMPTY when
  // the role is allowed, so a refusal can never be drawn beside a control that
  // works — that invariant is why the copy below is safe to interpolate.
  const manageUsers = useCapability("manage_users");
  const createAccount = useCapability("create_user");
  const canManageUsers = manageUsers.allowed;

  // Whole page is SuperAdmin-only: anyone else is sent back to / with a message.
  const pageDenied = auth.loaded && !canManageUsers;
  useEffect(() => {
    if (!pageDenied) return;
    try { sessionStorage.setItem("vmr_notice", `Users & RBAC — ${manageUsers.reason}. You were sent back to the dashboard.`); } catch {}
    const t = setTimeout(() => router.replace("/"), 1500);
    return () => clearTimeout(t);
  }, [pageDenied, manageUsers.reason, router]);

  useEffect(() => { auth.load(); load(); }, []);

  function load() {
    // Every roster read is a VERSION. `begin()` cancels the read still in
    // flight, and `isCurrent(ticket)` is what decides whether THIS answer is
    // allowed to write — otherwise a slow mount read that lands after the
    // post-create read restores a pre-create roster while the strip still says
    // "Created …". Both mechanisms, because they are not substitutes: the
    // version prevents the WRONG ANSWER, the abort only the wasted work.
    const { ticket, signal } = latest.begin();
    setLoading(true);
    setLoadDenied(false);
    setRosterUnreadable(false);
    fetchApi("/users", { signal }).then(d => {
      if (!latest.isCurrent(ticket)) return;
      if (d.error) setMsg(typeof d.error === "string" ? d.error : JSON.stringify(d.error).slice(0, 120));
      // The roster IS this page, so `d.users || []` was the defect: a `{}` body
      // from a broken transport (an HTML 200 from a reverse proxy) rendered
      // "No users found" — a CLAIM that every account is gone, next to a
      // working Create form. GET /users always sends `users` (users/routes.ts:
      // `res.json({ users, total, roles, source })`), so a missing key is drift.
      else setUsers(requireArrayField(d, "users", "/users"));
    }).catch((e: any) => {
      // A superseded or unmounted read reports nothing at all: its failure is
      // not this page's current state, and painting one would blame a working
      // API for a request the operator replaced.
      if (!latest.isCurrent(ticket)) return;
      if (isApiContractError(e)) { setRosterUnreadable(true); setMsg(describeFailure(e)); }
      else if (e?.status === 401 || e?.status === 403) { setLoadDenied(true); setUsers([]); }
      else if (e?.status) setMsg(e.message || `Load failed (${e.status})`);
      else setMsg("Network error — cannot reach API (is backend on :3001?)");
    }).finally(() => {
      latest.settle(ticket);
      // Guarded like the handlers above: a superseded read clearing `loading`
      // would pull the spinner down while the newer read is still outstanding.
      if (latest.isCurrent(ticket)) setLoading(false);
    });
  }

  async function createUser(e: React.FormEvent) {
    e.preventDefault(); setMsg("");
    try {
      const j = await fetchApi("/users", { method: "POST", json: { email, password, role } });
      setMsg(`Created ${j.user.email} (${j.user.role})`); setEmail(""); setPassword(""); load();
    } catch (err) {
      setMsg(describeFailure(err));
    }
  }
  function describeFailure(e: any): string {
    // A malformed 2xx is neither a refusal nor a transport outage, and neither
    // existing branch is honest about it: "Failed (200)" reads like a server
    // error and the network message blames an API that did answer.
    if (isApiContractError(e)) return String(e.message);
    if (!e || e.status == null) return "Network error — cannot reach API (is backend on :3001?)";
    if (e.status === 401 || e.status === 403) return `Permission denied (${e.status}) — ${manageUsers.reason}`;
    return `Failed (${e.status})${e.message ? `: ${String(e.message).slice(0, 100)}` : ""}`;
  }

  async function patch(id: string, body: any) {
    try {
      await fetchApi(`/users/${id}`, { method: "PATCH", json: body });
      load();
    } catch (e: any) {
      setMsg(describeFailure(e));
    }
  }
  async function confirmPending() {
    if (!pendingAction) return;
    setActionBusy(true);
    const { kind, id, email } = pendingAction;
    try {
      if (kind === "disable") {
        await fetchApi(`/users/${id}`, { method: "PATCH", json: { disabled: true } });
        setMsg(`Disabled ${email}`);
      } else {
        await fetchApi(`/users/${id}`, { method: "DELETE" });
        setMsg(`Deleted ${email}`);
      }
      load();
    } catch (e: any) {
      setMsg(describeFailure(e));
    }
    setActionBusy(false);
    setPendingAction(null);
  }

  if (pageDenied) {
    return (
      <Shell active="/users">
        <PageHeader title="Users & RBAC" subtitle={`Manage access — ${manageUsers.needs} only`} />
        <Content>
          <Card title="Not authorized">
            {/* The table's own sentence, not a restated "requires the SuperAdmin
                role": `reason` is derived from PERM_MAP and is EMPTY for a role
                the page would let through, so this branch cannot print a refusal
                beside a working console. */}
            <div className="text-xs text-text-secondary">{`Users & RBAC — ${manageUsers.reason}. Redirecting to the dashboard…`}</div>
            <div className="mt-3"><Button variant="secondary" onPress={() => router.push("/")}>Back to dashboard now</Button></div>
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
      <PageHeader title="Users & RBAC" subtitle={`Manage access — ${manageUsers.needs} only`} />
      <Content>
        {createAccount.allowed && (
          <Card title="Create user">
            <Form onSubmit={createUser} className="flex flex-wrap gap-3 items-end">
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
            </Form>
          </Card>
        )}

        <Card title="Users" subtitle={`${users.length} accounts`} padding="p-0">
          {loading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          : loadDenied ? <EmptyState title="No permission" description={`Listing users requires ${manageUsers.needs} — sign in with an admin account.`} action={<Button variant="primary" onPress={() => router.push("/login")}>Sign in</Button>} />
          : users.length === 0 ? (rosterUnreadable ? null : <EmptyState title="No users found" description="No user accounts exist yet — create the first one above." />)
          : (
            <Table>
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Users" className="min-w-[640px]" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header className="sticky top-0 z-10">
                    <Table.Column isRowHeader id="email" allowsSorting defaultWidth={colWidths.email ?? "2fr"} minWidth={150}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Email</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="role" allowsSorting defaultWidth={colWidths.role ?? "1fr"} minWidth={110}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Role</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="mfa" defaultWidth={colWidths.mfa ?? "1fr"} minWidth={80}>
                      MFA
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="status" defaultWidth={colWidths.status ?? "1fr"} minWidth={80}>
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
                          {canManageUsers ? (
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
                            {canManageUsers && <>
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
            </Table>
          )}
        </Card>
        <PopupToast message={msg} onClose={() => setMsg("")} />
        {/* Inline confirmation for Disable and Delete (no native confirm()) */}
        <AlertDialog.Backdrop isOpen={!!pendingAction} onOpenChange={(open) => { if (!open) setPendingAction(null); }} isDismissable={false}>
          <AlertDialog.Container>
            <AlertDialog.Dialog aria-label="Confirm user action" className="sm:max-w-sm">
              <AlertDialog.Header className="items-center text-center">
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
