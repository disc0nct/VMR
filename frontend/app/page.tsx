"use client";
import { useEffect, useState, useCallback, useRef } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../components/shell";
import { Button, Card, Chip, ScrollShadow, Skeleton, Spinner, Table, Tooltip } from "@heroui/react";
import { EmptyState, ErrorState, Meter, RefreshButton, Segments, riskColor } from "../components/ui";
import { RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff, SeverityMix, OsMix, EolPosture } from "../components/widgets";
import { EnrollWizard } from "../components/enroll-wizard";
import { humanAction, humanStatus, statusChipColor, timeAgo, prettyOs } from "../components/format";
import { useAuth } from "../components/auth";
import { ArrowUpCircle, Check, ChevronLeft, ChevronRight, Package, Plus, RotateCcw, Settings2, Wrench, X } from "lucide-react";
import { fetchApi } from "../components/api";
import { submitRemediationTask } from "../components/remediation-actions";
import { RemediateKbModal } from "../components/remediate-kb-modal";
import { pkgCell } from "../lib/finding-package";
import { canCreateRemediationForFinding, remediationTaskSource, type RemediationTaskSource } from "../lib/remediation-eligibility";
import { unavailableAction } from "../lib/unavailable-action";

/* ── FE-010 vocabulary for this page's row actions ────────────────────────────
 *
 * One name per row action, and one refusal per row action, so the control's
 * accessible name and the sentence that explains it cannot describe different
 * things. The dashboard's two Remediate buttons used to announce "Remediate
 * KB…", "OS upgrade" and "Remediate" for what is the same click, and refused
 * with "Requires Operator+" — a ROLE, while the gate beside it is
 * `can("approve")`, which PERM_MAP puts at ANALYST+. The copy was not merely
 * uninformative, it was wrong about who the button was for.
 *
 * MERGED WITH FE-038 (eligibility): the gate is no longer this page's business
 * — `remediationActionCell` below asks `canCreateRemediationForFinding`, which
 * also knows the finding's own state and the live task state. What survives
 * from this file's vocabulary is the *subject* (which row a control acts on)
 * and the *consequence clause* each row would carry if the reader were allowed:
 * the build it would install, the host it would patch. Those are the two facts
 * the shared ACTION_DOES table cannot know, and they are passed to the
 * predicate as `does`, so the refusal sentence is still composed in exactly one
 * place — `refusalSentence` in components/rbac.tsx.
 */
function hostName(f: any): string {
  return f?.hostname || f?.device?.hostname || String(f?.deviceId || "the host");
}
function cveOf(f: any): string {
  return f?.vulnerability?.cveId || "this finding";
}
/** What the row action acts on — the queue is 60 rows of the same icon. */
function actionSubject(f: any): string {
  return `${cveOf(f)} on ${hostName(f)}`;
}
/** The consequence clause for an OS row: the build it would install, here. */
function kbConsequence(f: any): string {
  return `installs Windows build ${f?.evidenceJson?.os?.fixedBuild} on ${hostName(f)}, fixing ${cveOf(f)}`;
}
/** The consequence clause for a package row: the task it would queue, here. */
function packageConsequence(f: any): string {
  return `dispatches a ${humanAction(f?.evidenceKind || "package_update")} task to ${hostName(f)} so its agent applies the fix for ${cveOf(f)}`;
}

// Trial toolchain note: @heroui/react 3.2.4 derives Button/Table prop types
// from react-aria-components via ComponentPropsWithRef; under the repo's
// TS 5.9.3 those resolve without `children` (the same failure already exists
// in app/findings/page.tsx, out of scope). These narrow `any` adapters keep
// genuine HeroUI runtime rendering while keeping `tsc` green. No behavior change.
const HButton = Button;
const HTable = Table;


function pkgOf(f: any): string {
  return pkgCell(f, f?.device ? { os: f.device.os, osBuild: f.device.osBuild } : undefined);
}

/* ── Widget layout: persisted per user in localStorage. Layout = 2-col grid, each
   widget knows its col span + collapsed state. Adjustable + dynamic. ───────── */
type WidgetKey = "burndown" | "kev" | "kanban" | "evidence" | "findings" | "remediation" | "topvulns" | "hosts" | "deviceStatus" | "severityMix" | "osMix" | "eol";
type WidgetCfg = { order: WidgetKey[]; hidden: WidgetKey[] };
const DEFAULT_LAYOUT: WidgetCfg = {
  order: ["findings", "deviceStatus", "burndown", "kev", "severityMix", "osMix", "eol", "kanban", "remediation", "topvulns", "hosts", "evidence"],
  hidden: [],
};
function loadLayout(): WidgetCfg {
  try {
    const raw = localStorage.getItem("vmr-dash-layout");
    if (raw) return { ...DEFAULT_LAYOUT, ...JSON.parse(raw) };
  } catch {}
  return DEFAULT_LAYOUT;
}

/* ── Compact device status strip (moved to top per feedback) ─────────────────── */
function DeviceStatusStrip({ devices, loading }: { devices: any[]; loading: boolean }) {
  const online = devices.filter((d: any) => d.online);
  const offline = devices.filter((d: any) => !d.online);
  return (
    <Card>
      <Card.Header>
        <div>
          <Card.Title className="text-xs font-semibold uppercase tracking-wide">Device status</Card.Title>
          <Card.Description className="text-2xs">{loading ? "…" : `${online.length} online · ${offline.length} offline`}</Card.Description>
        </div>
      </Card.Header>
      <Card.Content className="p-3 pt-0">
        {loading ? (
          <div className="flex flex-wrap gap-2">
            <Skeleton className="h-7 w-28 rounded-full" />
            <Skeleton className="h-7 w-28 rounded-full" />
            <Skeleton className="h-7 w-28 rounded-full" />
          </div>
        ) : devices.length === 0 ? (
          <div className="text-xs text-text-muted mono">No agents enrolled yet — see enrollment below</div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {online.map((d: any) => {
              const tip = `${d.os} ${d.osVersion} · hb ${d.heartbeatAgeSeconds ?? "?"}s ago`;
              return (
                <Tooltip key={d.id} delay={0}>
                  <Link href={`/devices/${d.id}`} title={tip}
                    className="inline-flex items-center gap-1.5 border border-accent/40 bg-accent/10 rounded-full pl-2 pr-2.5 py-1 hover:border-accent transition-colors">
                    <span className="w-1.5 h-1.5 rounded-full bg-accent animate-pulse" />
                    <span className="mono text-2xs font-medium text-text-primary">{d.hostname}</span>
                  </Link>
                  <Tooltip.Content>
                    <p>{tip}</p>
                  </Tooltip.Content>
                </Tooltip>
              );
            })}
            {offline.map((d: any) => {
              const tip = `${d.os} ${d.osVersion} · last seen ${d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "?"}`;
              return (
                <Tooltip key={d.id} delay={0}>
                  <Link href={`/devices/${d.id}`} title={tip}
                    className="inline-flex items-center gap-1.5 border border-[var(--border-default)] bg-[var(--bg-code)] rounded-full pl-2 pr-2.5 py-1 opacity-80 hover:opacity-100 transition-opacity">
                    <span className="w-1.5 h-1.5 rounded-full bg-danger" />
                    <span className="mono text-2xs text-text-muted">{d.hostname}</span>
                  </Link>
                  <Tooltip.Content>
                    <p>{tip}</p>
                  </Tooltip.Content>
                </Tooltip>
              );
            })}
          </div>
        )}
      </Card.Content>
    </Card>
  );
}

export default function Dashboard() {
  const auth = useAuth();
  const router = useRouter();
  const [summary, setSummary] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  // The SERVER's own count for the task list, kept beside the rows on purpose.
  // `GET /remediations` is paginated (default limit 500) and this page asks for
  // no limit, so on a busy queue the rows it holds are a PAGE of the scope.
  // Eligibility needs to know which of the two it is holding - see
  // lib/remediation-eligibility.ts - and `d.total` is the only number that
  // says. Dropping it (as this page did) makes "no open task in these rows"
  // indistinguishable from "no open task", which is the defect being closed.
  const [taskTotal, setTaskTotal] = useState<number | null>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [trends, setTrends] = useState<any>(null);
  const [evidence, setEvidence] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [remMsg, setRemMsg] = useState("");
  const [loadError, setLoadError] = useState("");
  const [remPendingId, setRemPendingId] = useState<string | null>(null);
  // OS finding KB prompt — the shared modal (same as the findings queue).
  const [kbPrompt, setKbPrompt] = useState<any | null>(null);
  const [layout, setLayout] = useState<WidgetCfg>(DEFAULT_LAYOUT);
  const [customize, setCustomize] = useState(false);

  // load persisted layout client-side only (no hydration mismatch)
  useEffect(() => { setLayout(loadLayout()); }, []);

  // gate: middleware already redirects, this is client fallback to avoid flicker/data fetch for anon
  useEffect(() => {
    if (auth.loaded && !auth.user) router.replace("/login?next=%2F");
  }, [auth.loaded, auth.user, router]);

  // P2: generation guard — the 30s poller fires loadAll() without an
  // AbortSignal, so a slow tick resolving after a newer one would paint stale
  // state over fresh. Only the latest generation may write.
  const loadSeq = useRef(0);
  const loadAll = useCallback((signal?: AbortSignal) => {
    if (auth.loaded && !auth.user) return;
    const my = ++loadSeq.current;
    const alive = () => my === loadSeq.current && !signal?.aborted;
    setLoadError("");
    let done = 0;
    const finish = () => { done++; if (done >= 5 && alive()) setLoading(false); };
    const markFail = (e: any) => { if (!alive() || e?.name === "AbortError") return; setLoadError("Failed to load dashboard data. Check the API and retry."); };
    const opt = signal ? { signal } : undefined;
    fetchApi("/reports/summary", opt).then(d => { if (alive()) setSummary(d); }).catch(markFail).finally(finish);
    fetchApi("/reports/trends", opt).then(d => { if (alive()) setTrends(d); }).catch(markFail).finally(finish);
    fetchApi("/findings", opt).then(d => { if (alive()) setFindings(d.findings || []); }).catch(markFail).finally(finish);
    fetchApi("/remediations", opt).then(d => { if (alive()) { setTasks(d.tasks || []); setTaskTotal(typeof d.total === "number" ? d.total : null); } }).catch(markFail).finally(finish);
    fetchApi("/devices", opt).then(d => { if (alive()) setDevices(d.devices || []); }).catch(markFail).finally(finish);
  }, [auth.loaded, auth.user]);

  // AbortController + sig.aborted (posture-page pattern): unmount aborts the
  // five in-flight loads so none settles state on a dead component; the 30s
  // poller reuses loadAll without a signal (each tick is fire-and-forget).
  useEffect(() => {
    if (!auth.loaded) return;
    if (!auth.user) return;
    const ctrl = new AbortController();
    const sig = ctrl.signal;
    loadAll(sig);
    const iv = setInterval(() => loadAll(), 30000);
    return () => { ctrl.abort(); clearInterval(iv); };
  }, [auth.loaded, auth.user, loadAll]);

  // Fetch evidence diff for first finding once findings loaded
  useEffect(() => {
    if (findings.length && !evidence) {
      const f = findings[0];
      const ctrl = new AbortController();
      const sig = ctrl.signal;
      fetchApi(`/reports/evidence/${f.deviceId}/${f.id}/diff`, { signal: sig })
        .then(d => { if (!sig.aborted) setEvidence(d.evidence || null); })
        .catch((e: any) => { if (!sig.aborted && e?.name !== "AbortError") setEvidence(null); });
      return () => ctrl.abort();
    }
  }, [findings, evidence]);

  async function handleRemediate(f: any) {
    if (remPendingId) return;
    setRemPendingId(f.id);
    try {
      // Single routing contract shared with the findings queue
      // (components/remediation-actions.ts) — KB/OS/lang handling lives there.
      setRemMsg(await submitRemediationTask(f)); loadAll();
    } catch (e: any) {
      setRemMsg(`Failed: ${String(e?.message || e).slice(0, 120)}`);
    } finally {
      setRemPendingId(null);
    }
    setTimeout(() => setRemMsg(""), 6000);
  }

  // The one gate every Remediate control on this page reads.
  //
  // `taskSource` is rebuilt per render from the response shape rather than
  // stored, so it can never disagree with the rows it describes: a list that
  // lost its `total` yields `null`, which the predicate reports as
  // `openTask: "unknown"` - NOT as "no open task". That is the difference
  // between a clearance the console read and one it assumed.
  const taskSource: RemediationTaskSource | null = remediationTaskSource(
    taskTotal === null ? null : { tasks, total: taskTotal },
  );
  // MERGED (FE-038 eligibility x FE-010 derived refusals): the gate and the
  // sentence are now ONE call, not two. `elig` decides WHETHER the control is
  // dead and WHY; `does` supplies the only fact the shared ACTION_DOES table
  // cannot know — which build, on which host — and the predicate folds it into
  // the one composed sentence. So the role half is still DERIVED on this page
  // (there is no literal refusal string anywhere below), and it names the row.
  const eligibilityFor = (f: any, does?: string) =>
    canCreateRemediationForFinding(f, auth.user?.role ?? null, taskSource, does);

  // One renderer for the cell, so the three branches (OS+patchable, OS+EOL,
  // package) cannot each grow their own gate - which is how the same page
  // ended up offering Remediate on one shape of row and refusing it on another.
  const remediationActionCell = (f: any, elig: ReturnType<typeof eligibilityFor>) => {
    // Side B's vocabulary (hostName/cveOf/actionSubject above) is the ONE
    // subject answer for this page: Side A had a second, near-identical
    // `subjectOf` here that fell back to "this host" where the module-level one
    // says "the host", so two rows could announce different names for the same
    // host. One answer, from the module-level one.
    const subject = actionSubject(f);
    const osRow = !!f?.evidenceJson?.os;
    const osPatchable = !!(f?.evidenceJson?.os?.fixedBuild && f?.evidenceJson?.os?.fixedBuild !== "*");
    // An unpatchable OS is not remediable by a Windows update at all - that is
    // a property of the CVE's fix, not of the finding's state, and it is
    // stated ahead of the eligibility gate so the operator hears the useful
    // reason rather than a permission sentence.
    if (osRow && !osPatchable) {
      return unavailableAction({
        label: "OS upgrade for",
        subject,
        // Side B's sentence, kept verbatim in substance: it names the ACTION
        // first (the control is "OS upgrade for …", and a refusal that shares
        // no word with its own control's name explains nothing), then the CVE,
        // then the host's build, then what to do instead. Side A's version said
        // only "this OS is end of life" and named neither the CVE nor the
        // action, which is the FE-010 defect in a different costume.
        reason: `OS upgrade: no patch exists for ${cveOf(f)} — this host runs ${f?.device?.os || "an OS"} build ${f?.device?.osBuild || "?"}, which is end of life, so Windows Update cannot deliver the fix. Replace the OS or apply a compensating control.`,
        variant: "ghost",
        iconOnly: true,
        icon: <ArrowUpCircle size={14} className="shrink-0" />,
      });
    }
    if (!elig.allowed) {
      return unavailableAction({
        label: osRow ? "Remediate knowledge base for" : "Remediate",
        subject,
        reason: elig.reason,
        variant: "ghost",
        iconOnly: true,
        icon: osRow ? <Package size={14} className="shrink-0" /> : <Wrench size={14} className="shrink-0" />,
      });
    }
    if (osRow) {
      return (
        <Tooltip delay={0}>
          <HButton isIconOnly variant="ghost" size="sm" aria-label={`Remediate knowledge base for ${subject}`} onPress={() => setKbPrompt(f)}>
            <Package size={14} className="shrink-0" />
          </HButton>
          <Tooltip.Content>
            {/* FE-010: an ENABLED action explains itself too. "Remediate KB…" is
                the same three words on all 60 rows and names nothing; the build
                and the host are what the operator needs before pressing it. */}
            <p>{`Installs Windows build ${f?.evidenceJson?.os?.fixedBuild} on ${hostName(f)}, fixing ${cveOf(f)}.`}</p>
          </Tooltip.Content>
        </Tooltip>
      );
    }
    return (
      <Tooltip delay={0}>
        <HButton isIconOnly variant="ghost" size="sm" aria-label={`Remediate ${subject}`} onPress={() => { void handleRemediate(f); }} isPending={remPendingId === f.id} isDisabled={remPendingId !== null}>
          {({ isPending }: any) => (
            isPending ? <Spinner color="current" size="sm" /> : <Wrench size={14} className="shrink-0" />
          )}
        </HButton>
        <Tooltip.Content>
          <p>{`Dispatches a ${humanAction(f?.evidenceKind || "package_update")} task to ${hostName(f)} so its agent applies the fix for ${cveOf(f)}.`}</p>
        </Tooltip.Content>
      </Tooltip>
    );
  };

  // ── layout persistence helpers ────────────────────────────────────────────
  function saveLayout(next: WidgetCfg) { setLayout(next); try { localStorage.setItem("vmr-dash-layout", JSON.stringify(next)); } catch {} }
  function toggleHidden(k: WidgetKey) {
    const hidden = layout.hidden.includes(k) ? layout.hidden.filter(x => x !== k) : [...layout.hidden, k];
    saveLayout({ ...layout, hidden });
  }
  function move(k: WidgetKey, dir: -1 | 1) {
    const order = [...layout.order];
    const i = order.indexOf(k);
    const j = i + dir;
    if (i < 0 || j < 0 || j >= order.length) return;
    [order[i], order[j]] = [order[j], order[i]];
    saveLayout({ ...layout, order });
  }

  const fleet = summary?.findings?.fleet;
  const kev = fleet?.kev ?? summary?.findings?.kev ?? 0;
  const critical = fleet?.critical ?? summary?.findings?.critical ?? 0;
  const total = fleet?.total ?? summary?.findings?.total ?? 0;
  const overdue = fleet?.overdue ?? summary?.findings?.overdue ?? 0;
  // Empty fleet: hide the device strip (nothing to show) and put enrollment first.
  const fleetEmpty = !loading && devices.length === 0;

  // hostname map for task rows
  const hostById: Record<string, string> = {};
  for (const d of devices) hostById[d.id] = d.hostname;

  /* widget render registry — order/hidden come from layout state */
  const widgets: Record<string, { title: string; span2?: boolean; render: () => React.ReactNode }> = {
    deviceStatus: { title: "Device status", render: () => <DeviceStatusStrip devices={devices} loading={loading} /> },
    burndown: {
      title: "Risk burndown", span2: true,
      render: () => <RiskBurndown trends={trends} burndown={summary?.burndown || trends?.burndown} loading={loading} />,
    },
    findings: {
      title: "Findings", span2: true,
      render: () => {
        const top = [...findings].sort((a: any, b: any) => (Number(b.vulnerability?.kev) - Number(a.vulnerability?.kev)) || (b.riskScore - a.riskScore)).slice(0, 8);
        return (
          <Card>
            <Card.Header className="flex flex-row items-start justify-between gap-3">
              <div>
                <Card.Title className="text-xs font-semibold uppercase tracking-wide">Findings</Card.Title>
                <Card.Description className="text-2xs">{`${total} total · ${kev} KEV · ${critical} highest-risk`}</Card.Description>
              </div>
              <Link href="/findings" className="text-xs text-accent hover:underline">View all →</Link>
            </Card.Header>
            <Card.Content className="p-0">
              {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
              : findings.length === 0 ? (
                loadError ? <div className="p-4"><ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /></div> : (
                <EmptyState icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                  title="No findings" description="Install an agent on a host. It scans every 6h and findings appear here automatically." />
                )
              ) : (
                <ScrollShadow className="max-h-[420px]">
                <HTable>
                  <HTable.ScrollContainer className="overflow-auto">
                    <HTable.Content aria-label="Findings" className="min-w-[880px]">
                      <HTable.Header className="sticky top-0 z-10">
                        <HTable.Column>Risk band</HTable.Column>
                        <HTable.Column isRowHeader>CVE</HTable.Column>
                        <HTable.Column>Package</HTable.Column>
                        <HTable.Column>Description</HTable.Column>
                        <HTable.Column>Risk</HTable.Column>
                        <HTable.Column>Status</HTable.Column>
                        <HTable.Column>Hostname</HTable.Column>
                        <HTable.Column aria-label="Actions"><span className="sr-only">Actions</span></HTable.Column>
                      </HTable.Header>
                      <HTable.Body>
                        {top.map((f: any) => {
                          const sev = f.vulnerability?.kev
                            ? <Chip color="danger" size="sm" variant="soft">KEV</Chip>
                            : f.riskScore >= 80
                              ? <Chip color="warning" size="sm" variant="soft">HIGH</Chip>
                              : <Chip color="default" size="sm" variant="soft">{f.riskScore >= 50 ? "MED" : "LOW"}</Chip>;
                          const statusColor = statusChipColor(f.status);
                          const riskClass = f.riskScore >= 90 ? "text-danger" : f.riskScore >= 70 ? "text-warning" : "text-text-muted";
                          const elig = eligibilityFor(
                            f,
                            f?.evidenceJson?.os ? kbConsequence(f) : packageConsequence(f),
                          );
                          return (
                            <HTable.Row key={f.id}>
                              <HTable.Cell>{sev}</HTable.Cell>
                              <HTable.Cell><span className="mono font-medium whitespace-nowrap">{f.vulnerability?.cveId ?? "—"}</span></HTable.Cell>
                              <HTable.Cell>
                                <span className="mono text-2xs text-text-secondary max-w-[160px]">
                                  <span className="block truncate" title={pkgOf(f)}>{pkgOf(f)}</span>
                                </span>
                              </HTable.Cell>
                              <HTable.Cell>
                                <span className="text-text-secondary text-2xs max-w-[320px] truncate block" title={f.vulnerability?.description || f.description || ""}>
                                  {f.description || f.vulnerability?.description?.slice(0, 90) || "—"}
                                </span>
                              </HTable.Cell>
                              <HTable.Cell>
                                <Tooltip delay={0}>
                                  <Tooltip.Trigger aria-label={`Risk score ${f.riskScore}`}>
                                    <span className={`mono text-xs font-bold ${riskClass}`}>{f.riskScore}</span>
                                  </Tooltip.Trigger>
                                  <Tooltip.Content>
                                    <p>Risk score {f.riskScore}</p>
                                  </Tooltip.Content>
                                </Tooltip>
                              </HTable.Cell>
                              <HTable.Cell>
                                <Tooltip delay={0}>
                                  <Tooltip.Trigger aria-label={f.status}>
                                    <Chip color={statusColor} size="sm" variant="soft"><span title={f.status}>{humanStatus(f.status || "")}</span></Chip>
                                  </Tooltip.Trigger>
                                  <Tooltip.Content>
                                    <p>{f.status}</p>
                                  </Tooltip.Content>
                                </Tooltip>
                              </HTable.Cell>
                              <HTable.Cell><Link href={`/devices/${f.deviceId}`} className="mono text-xs text-accent hover:underline whitespace-nowrap">{f.hostname || f.device?.hostname || hostById[f.deviceId] || (f.deviceId && f.deviceId.slice(-8)) || "—"}</Link></HTable.Cell>
                              <HTable.Cell>
                                {/* Same row-action contract as the findings queue:
                                    OS rows remediate via KB (or are unpatchable
                                    EOL), package rows remediate directly.

                                    The GATE is eligibility, not the role. This
                                    used to ask `auth.can("approve")` and nothing
                                    else, so the dashboard offered a live
                                    one-click Remediate on a `verified_fixed` or
                                    `in_progress` finding - both of which
                                    `GET /findings` returns by default (only the
                                    three operator-closed statuses are hidden) and
                                    both of which the server refuses by name with
                                    FINDING_NOT_REMEDIABLE. The predicate reads
                                    the finding's own status plus the live task
                                    state, and says which one it is refusing for;
                                    see lib/remediation-eligibility.ts. The
                                    REFUSAL SENTENCE that predicate composes is
                                    the FE-010 one: derived from PERM_MAP plus
                                    this row's own consequence, never a literal. */}
                                {remediationActionCell(f, elig)}
                              </HTable.Cell>
                            </HTable.Row>
                          );
                        })}
                      </HTable.Body>
                    </HTable.Content>
                  </HTable.ScrollContainer>
                </HTable>
                </ScrollShadow>
              )}
            </Card.Content>
          </Card>
        );
      },
    },
    kev: { title: "KEV countdown", render: () => <KevCountdown findings={findings} hostById={hostById} nextKev={fleet?.nextKev} /> },
    severityMix: { title: "Risk mix", render: () => <SeverityMix findings={findings} total={fleet?.total} severity={fleet?.severity} loading={loading} /> },
    osMix: { title: "OS mix", render: () => <OsMix devices={devices} loading={loading} /> },
    eol: { title: "OS Lifecycle", render: () => <EolPosture /> },
    kanban: { title: "Remediation kanban", render: () => <RemediationKanban tasks={tasks} hostById={hostById} loading={loading} /> },
    remediation: {
      title: "Recent remediations",
      render: () => (
        <Card>
          <Card.Header>
            <Card.Title className="text-xs font-semibold uppercase tracking-wide">Remediation</Card.Title>
          </Card.Header>
          <Card.Content>
            {loading ? <Skeleton className="h-4 w-full" /> : tasks.length === 0 ? (
              loadError ? <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /> :
              <EmptyState icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" title="No remediations" description="Create from a finding above." />
            ) : (
              <div className="space-y-1.5">
                {tasks.slice(0, 5).map((t: any) => (
                  <div key={t.id} className="flex items-center justify-between gap-2 text-xs py-1.5 border-b border-[var(--border-default)] last:border-0">
                    <div className="min-w-0">
                      <div className="mono text-text-primary truncate" title={t.action}>{humanAction(t.action || "")}</div>
                      <div className="text-2xs text-text-muted" title={t.status}>{hostById[t.deviceId] || (t.deviceId && t.deviceId.slice(-8)) || "—"} · {humanStatus(t.status || "")}{(t.createdAt || t.updatedAt) ? ` · ${timeAgo(t.updatedAt || t.createdAt)}` : ""}</div>
                    </div>
                    <Chip color={statusChipColor(t.status)} size="sm" variant="soft">{humanStatus(t.status || "")}</Chip>
                  </div>
                ))}
              </div>
            )}
          </Card.Content>
        </Card>
      ),
    },
    topvulns: {
      title: "Top vulnerabilities",
      render: () => (
        <Card>
          <Card.Header>
            <Card.Title className="text-xs font-semibold uppercase tracking-wide">Top vulnerabilities</Card.Title>
          </Card.Header>
          <Card.Content>
            {loading ? <div className="space-y-2">{[...Array(3)].map((_, i) => <Skeleton key={i} className="h-10 w-full rounded-md" />)}</div> : findings.length === 0 ? <div className="text-xs text-text-muted p-2">No data</div> : (
              <div className="space-y-2">
                {findings.slice(0, 5).map((f: any) => {
                  const pkg = pkgOf(f);
                  const desc = f.description || f.vulnerability?.description?.slice(0, 60) || "—";
                  return (
                  <div key={f.id} className="text-xs">
                    <div className="flex items-center justify-between">
                      <span className="mono text-text-primary font-medium">{f.vulnerability?.cveId ?? "—"}</span>
                      <span className={`mono font-bold ${f.riskScore >= 80 ? "text-danger" : f.riskScore >= 50 ? "text-warning" : "text-text-muted"}`}>{f.riskScore}</span>
                    </div>
                    <div className="text-2xs text-text-muted truncate">{pkg && pkg !== "—" ? <><span className="mono text-accent">{pkg}</span>{" · "}</> : ""}{desc}</div>
                  </div>
                  );
                })}
              </div>
            )}
          </Card.Content>
        </Card>
      ),
    },
    hosts: {
      title: "Hosts", span2: true,
      render: () => (
        <Card>
          <Card.Header className="flex flex-row items-start justify-between gap-3">
            <div>
              <Card.Title className="text-xs font-semibold uppercase tracking-wide">Hosts</Card.Title>
              <Card.Description className="text-2xs">{`${devices.length} managed`}</Card.Description>
            </div>
            <Link href="/devices" className="text-xs text-accent hover:underline">Manage</Link>
          </Card.Header>
          <Card.Content className="p-0">
            {loading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-6 w-full" />)}</div> : devices.length === 0 ? (
              loadError ? <div className="p-4"><ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /></div> :
              <EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
                title="No hosts" description="Add your first host using the enrollment wizard below." />
            ) : (
              <HTable>
                <HTable.ScrollContainer className="overflow-auto">
                  <HTable.Content aria-label="Hosts" className="min-w-[720px]">
                    <HTable.Header className="sticky top-0 z-10">
                        <HTable.Column>Status</HTable.Column>
                        <HTable.Column isRowHeader>Hostname</HTable.Column>
                        <HTable.Column>OS</HTable.Column>
                      <HTable.Column>Group</HTable.Column>
                      <HTable.Column>Tier</HTable.Column>
                      <HTable.Column>Last heartbeat</HTable.Column>
                    </HTable.Header>
                    <HTable.Body>
                      {devices.slice(0, 10).map((d: any) => {
                        const hb = d.lastHeartbeat || d.lastSeen;
                        const hbTitle = hb ? timeAgo(hb) : "—";
                        return (
                          <HTable.Row key={d.id}>
                            <HTable.Cell>{d.online ? <Chip color="success" size="sm" variant="soft">Online</Chip> : <Chip color="danger" size="sm" variant="soft">Offline</Chip>}</HTable.Cell>
                            <HTable.Cell><Link href={`/devices/${d.id}`} className="text-accent hover:underline mono whitespace-nowrap">{d.hostname}</Link></HTable.Cell>
                            <HTable.Cell><span className="text-text-secondary">{prettyOs(d.os, d.osVersion)}</span></HTable.Cell>
                            <HTable.Cell>{d.group && d.group !== "default" ? <Chip color="default" size="sm" variant="soft">{d.group}</Chip> : <span className="mono text-2xs text-text-muted">{d.group || "-"}</span>}</HTable.Cell>
                            <HTable.Cell>{d.criticality >= 4 ? <Chip color="danger" size="sm" variant="soft">T{d.criticality}</Chip> : <Chip color="default" size="sm" variant="soft">T{d.criticality}</Chip>}</HTable.Cell>
                            <HTable.Cell>
                              <Tooltip delay={0}>
                                <Tooltip.Trigger aria-label={hb ? `Last heartbeat ${hbTitle}` : "No heartbeat"}>
                                  <span className="text-text-muted text-2xs whitespace-nowrap" title={hb ? hbTitle : "—"}>{d.lastHeartbeat ? new Date(d.lastHeartbeat).toLocaleString() : d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "—"}{hb ? ` (${timeAgo(hb)})` : ""}</span>
                                </Tooltip.Trigger>
                                <Tooltip.Content>
                                  <p>{hb ? hbTitle : "No heartbeat yet"}</p>
                                </Tooltip.Content>
                              </Tooltip>
                            </HTable.Cell>
                          </HTable.Row>
                        );
                      })}
                    </HTable.Body>
                  </HTable.Content>
                </HTable.ScrollContainer>
              </HTable>
            )}
          </Card.Content>
        </Card>
      ),
    },
    evidence: {
      title: "Evidence", span2: true,
      render: () => <EvidenceDiff evidence={evidence} hostname={devices.find((d: any) => d.id === (evidence?.deviceId || evidence?.device))?.hostname} />,
    },
  };

  return (
    <Shell active="/">
      <PageHeader title="Dashboard" subtitle="Security posture overview — what's exposed, what's next, prove it's fixed"
        actions={
          <div className="flex items-center gap-2">
            <RefreshButton onClick={() => loadAll()} />
            <HButton variant="outline" size="sm" onPress={() => setCustomize(c => !c)}>{customize ? <><Check size={14} className="shrink-0" />Done</> : <><Settings2 size={14} className="shrink-0" />Customize</>}</HButton>
          </div>
        } />
      <Content>
        {loadError && !loading && (
          <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} />
        )}
        {/* Empty fleet → enrollment first so no scrolling is needed */}
        {fleetEmpty && (
          <Card>
            <Card.Header>
              <div>
                <Card.Title className="text-xs font-semibold uppercase tracking-wide">Get started</Card.Title>
                <Card.Description className="text-2xs">Install the VMR agent on your first host</Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <EnrollWizard />
            </Card.Content>
          </Card>
        )}

        {/* Stats row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {loading ? (<><Skeleton className="h-[76px] w-full" /><Skeleton className="h-[76px] w-full" /><Skeleton className="h-[76px] w-full" /><Skeleton className="h-[76px] w-full" /></>) : (
            <>
              {(() => {
                const score = Number(summary?.riskScore);
                const hasScore = Number.isFinite(score);
                const rc = hasScore ? riskColor(score) : undefined;
                const sev = fleet?.severity ?? (() => {
                  const s = { critical: 0, high: 0, medium: 0, low: 0 };
                  for (const f of findings || []) {
                    const r = Number((f as any)?.riskScore ?? 0);
                    if (r >= 90) s.critical++;
                    else if (r >= 70) s.high++;
                    else if (r >= 40) s.medium++;
                    else s.low++;
                  }
                  return s;
                })();
                const nowTs = Date.now();
                const kevOverdue = (findings || []).filter((f: any) => f?.vulnerability?.kev && f?.slaDue && new Date(f.slaDue).getTime() < nowTs).length;
                const onlineCount = (devices || []).filter((d: any) => d?.online).length;
                const offlineCount = (devices || []).length - onlineCount;
                return (<>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Risk Score</div>
                  <div className="display text-2xl font-bold mt-1" style={rc ? { color: rc } : undefined}>
                    <span>{summary?.riskScore ?? "—"}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{`source: ${summary?.source || "—"}`}</div>
                  {hasScore ? <div className="mt-auto pt-2"><Meter pct={score} color={rc as string} label={`Risk score ${score} of 100`} /></div> : undefined}
                </Card.Content>
              </Card>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Findings</div>
                  <div className="display text-2xl font-bold mt-1">
                    <span className={total > 0 ? "text-warning" : "text-accent"}>{total}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{`${critical} highest-risk · ${overdue} overdue`}</div>
                  {total > 0 ? (
                    <div className="mt-auto pt-2">
                      <div className="space-y-1">
                        <Segments label={`${sev.critical} highest-risk, ${sev.high} high-risk, ${sev.medium} medium-risk, ${sev.low} low-risk`} parts={[
                          { name: "Risk ≥90", value: sev.critical, color: "var(--danger)" },
                          { name: "Risk 70–89", value: sev.high, color: "var(--warning)" },
                          { name: "Risk 40–69", value: sev.medium, color: "var(--accent)" },
                          { name: "Risk <40", value: sev.low, color: "var(--text-muted)" },
                        ]} />
                        <div className="flex gap-2 text-2xs font-mono text-text-muted">
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--danger)" }} />{sev.critical}</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--warning)" }} />{sev.high}</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--accent)" }} />{sev.medium}</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--text-muted)" }} />{sev.low}</span>
                        </div>
                      </div>
                    </div>
                  ) : undefined}
                </Card.Content>
              </Card>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">KEV Exposure</div>
                  <div className="display text-2xl font-bold mt-1">
                    <span className={kev > 0 ? "text-danger" : "text-accent"}>{kev}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{kev > 0 ? `${kevOverdue} of ${kev} past SLA` : "clear — no known-exploited CVEs"}</div>
                  <div className="mt-auto pt-2">
                    {kev > 0
                      ? <Meter pct={(kevOverdue / kev) * 100} color="var(--danger)" trackColor="color-mix(in srgb, var(--warning) 25%, transparent)" label={`${kevOverdue} of ${kev} KEV findings past SLA`} />
                      : <Meter pct={100} color="var(--accent)" label="No KEV exposure" />}
                  </div>
                </Card.Content>
              </Card>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Hosts</div>
                  <div className="display text-2xl font-bold mt-1">
                    <span className="text-text-primary">{devices.length}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{summary?.devices?.coverage != null ? `${summary.devices.coverage}% coverage` : `${onlineCount} online · ${offlineCount} offline`}</div>
                  {devices.length > 0 ? (
                    <div className="mt-auto pt-2">
                      <div className="space-y-1">
                        <Segments label={`${onlineCount} online, ${offlineCount} offline`} parts={[
                          { name: "Online", value: onlineCount, color: "var(--accent)" },
                          { name: "Offline", value: offlineCount, color: "var(--danger)" },
                        ]} />
                        <div className="flex gap-2 text-2xs font-mono text-text-muted">
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--accent)" }} />{onlineCount} online</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--danger)" }} />{offlineCount} offline</span>
                        </div>
                      </div>
                    </div>
                  ) : undefined}
                </Card.Content>
              </Card>
                </>);
              })()}
            </>
          )}
        </div>

        {/* Customize bar */}
        {customize && (
          <Card>
            <Card.Header>
              <div>
                <Card.Title className="text-xs font-semibold uppercase tracking-wide">Customize dashboard</Card.Title>
                <Card.Description className="text-2xs">Reorder (◀ ▶), show/hide widgets. Saved per browser.</Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <div className="flex flex-wrap gap-2">
                {layout.order.map((k: any, i: number) => (
                  <div key={k} className="inline-flex items-center gap-1 border border-[var(--border-default)] rounded px-2 py-1 mono text-2xs">
                    <span className={layout.hidden.includes(k) ? "text-text-muted line-through" : "text-text-primary"}>{(widgets[k as any]?.title || k) as string}</span>
                    <HButton isIconOnly variant="ghost" size="sm" onPress={() => move(k, -1)} isDisabled={i === 0} aria-label="Move earlier"><ChevronLeft size={14} className="shrink-0" /></HButton>
                    <HButton isIconOnly variant="ghost" size="sm" onPress={() => move(k, 1)} isDisabled={i === layout.order.length - 1} aria-label="Move later"><ChevronRight size={14} className="shrink-0" /></HButton>
                    <HButton isIconOnly variant="ghost" size="sm" onPress={() => toggleHidden(k)} aria-label={layout.hidden.includes(k) ? "Show" : "Hide"}>{layout.hidden.includes(k) ? <Plus size={14} className="shrink-0" /> : <X size={14} className="shrink-0" />}</HButton>
                  </div>
                ))}
                <HButton variant="ghost" size="sm" onPress={() => saveLayout(DEFAULT_LAYOUT)}><RotateCcw size={14} className="shrink-0" />Reset</HButton>
              </div>
            </Card.Content>
          </Card>
        )}

        {/* Widget grid — two columns, wide widgets span both.
            Device status and the EOL posture are hidden while the fleet is
            empty (nothing to show). */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
          {layout.order.filter((k: any) => !layout.hidden.includes(k) && !(k === "deviceStatus" && fleetEmpty) && !(k === "eol" && fleetEmpty)).map((k: any) => {
            const w = widgets[k as any];
            if (!w) return null;
            const cls = (w as any).span2 ? "lg:col-span-2" : "";
            return <div key={k} className={`${cls} h-full [&>div]:h-full`}>{(w as any).render()}</div>;
          })}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono pt-2 pb-4">
          <span>VMR on-prem · signed artifacts · hash-chained audit</span>
          <span>{summary?.source && `source: ${summary.source}`}</span>
        </div>
      </Content>
      {remMsg && (
        <div className={`fixed bottom-4 right-4 z-50 max-w-sm px-4 py-2.5 rounded-lg border shadow-xl mono text-xs ${remMsg.startsWith("Failed") ? "bg-vermilion text-white border-vermilion" : "bg-surface border-[var(--border-default)] text-text-primary"}`}>
          {remMsg}
        </div>
      )}
      {/* Shared KB modal (components/remediate-kb-modal.tsx) — the same flow
          the findings queue opens, so OS rows behave identically here. */}
      <RemediateKbModal
        finding={kbPrompt}
        canAct={auth.can("approve")}
        onClose={() => setKbPrompt(null)}
        onCreated={(msg, ms) => { setRemMsg(msg); loadAll(); setTimeout(() => setRemMsg(""), ms); }}
      />
    </Shell>
  );
}
