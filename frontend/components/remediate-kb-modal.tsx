"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Chip,
  Input,
  Link as HeroUILink,
  Modal,
  ProgressBar,
  Spinner,
  TextField,
} from "@heroui/react";
import { Check, Package } from "lucide-react";
import { fetchApi } from "./api";
import { submitRemediationTask } from "./remediation-actions";

// Dry-run info for a KB article: size / expected offline time ONLY from
// fields the kb-lookup API actually sent — never invented. Returns null when
// the article carries no size info (the caller renders "size unknown").
// sizeBytes comes from the on-disk cached MSU (msuSizeForKb) for catalogued
// KBs — real bytes, so the operator sees actual download size before
// dispatching. Offline estimate is deliberately NOT invented: a size-only
// line renders without any "~N min" claim when no measured field exists.
function kbSizeLine(art: any): string | null {
  if (!art || typeof art !== "object") return null;
  const parts: string[] = [];
  const bytes = art.sizeBytes ?? art.downloadBytes ?? null;
  if (typeof bytes === "number" && Number.isFinite(bytes) && bytes > 0) {
    parts.push(bytes >= 1048576 ? `${(bytes / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`);
  } else {
    const size = art.size ?? art.sizeMb ?? art.downloadSize ?? null;
    if (typeof size === "number" && Number.isFinite(size) && size > 0) parts.push(`${size} MB`);
    else if (typeof size === "string" && size.trim()) parts.push(size.trim());
  }
  const mins = art.offlineMinutes ?? art.expectedOfflineMinutes ?? art.installMinutes ?? art.estimatedMinutes ?? null;
  if (typeof mins === "number" && Number.isFinite(mins) && mins > 0) parts.push(`~${mins} min offline`);
  else if (typeof mins === "string" && String(mins).trim()) parts.push(String(mins).trim());
  return parts.length ? parts.join(" · ") : null;
}

/**
 * Shared "Remediate OS CVE via KB" modal (findings queue + dashboard).
 *
 * Previously owned by the findings page while the dashboard improvised its
 * own remediate path — OS findings from the dashboard posted pkg_update with
 * the CVE id as `pkg` (server 400 INVALID_PKG), and the two surfaces showed
 * different buttons for the same rows. One modal, one submit helper, same
 * buttons everywhere.
 *
 * Props: the target finding (null = closed), whether the operator may act
 * (Operator+ — callers gate opening), onClose, and onCreated(msg, clearMs)
 * fired with the result toast message for the caller to display.
 */
export function RemediateKbModal({
  finding,
  canAct,
  onClose,
  onCreated,
}: {
  finding: any | null;
  canAct: boolean;
  onClose: () => void;
  onCreated: (msg: string, clearMs: number) => void;
}) {
  const [kbInput, setKbInput] = useState("");
  const [kbLookup, setKbLookup] = useState<{ loading: boolean; kbs: string[]; catalogued: string[]; source: string; articles?: any[]; bestKb?: string | null }>({ loading: false, kbs: [], catalogued: [], source: "" });
  // Multi-select of KB articles in the Remediate-KB prompt: one task per
  // selected KB (a CVE fix can span a monthly rollup + a servicing-stack
  // prerequisite). Empty set = create nothing.
  const [kbSelected, setKbSelected] = useState<Set<string>>(new Set());
  // Compatible-only default: the server ranks every article
  // (match best|family|other); the list shows best+family unless the
  // operator toggles "show all". Unranked articles (no match info — NVD
  // source or no-device context) count as compatible.
  const [kbShowAll, setKbShowAll] = useState(false);
  const kbMatchOf = (k: string) => (kbLookup.articles || []).find((a: any) => a.kb === k)?.match;
  const kbIsCompatible = (k: string) => { const m = kbMatchOf(k); return !m || m === "best" || m === "family"; };
  const kbVisibleKbs = kbShowAll ? kbLookup.kbs : kbLookup.kbs.filter(kbIsCompatible);
  const kbHiddenCount = kbLookup.kbs.length - kbVisibleKbs.length;
  // MSU auto-fetch state (per-KB job snapshot, upload toggle + messages,
  // poller handles). Beside kbLookup: the modal owns the whole flow.
  type KbFetchState = { status: string; percent: number | null; bytes: number; error: string | null };
  const [kbFetch, setKbFetch] = useState<Record<string, KbFetchState>>({});
  const [kbShowUpload, setKbShowUpload] = useState<Record<string, boolean>>({});
  const [kbUploadMsg, setKbUploadMsg] = useState<Record<string, string | null>>({});
  const [kbDragOver, setKbDragOver] = useState<Record<string, boolean>>({});
  // Paste-a-link flow: the operator copies the direct .msu file link from
  // the catalog download dialog (which has no machine endpoint to drive).
  // A verified paste is LEARNED server-side, so the next Fetch is one-click.
  const [kbShowPaste, setKbShowPaste] = useState<Record<string, boolean>>({});
  const [kbPasteUrl, setKbPasteUrl] = useState<Record<string, string>>({});
  const [kbPasteUsed, setKbPasteUsed] = useState<Record<string, boolean>>({});
  const [creating, setCreating] = useState(false);
  const kbPollers = useRef<Record<string, ReturnType<typeof setInterval>>>({});

  // Auto-lookup the KB for the CVE the moment the prompt opens — the
  // operator should never have to type a KB number manually. deviceId ranks
  // KBs against the device's OS/arch server-side (MSRC lists one KB per
  // affected product). Extracted as refreshKbLookup (same body the effect
  // always ran) so the MSU fetch poller can re-run it on `ready` — wired,
  // not cloned: catalogued flips and the modal goes deployable by itself.
  const refreshKbLookup = useCallback(async () => {
    const cve = finding?.vulnerability?.cveId;
    if (!cve) return;
    setKbLookup({ loading: true, kbs: [], catalogued: [], source: "" });
    setKbSelected(new Set());
    setKbShowAll(false);
    setKbInput("");
    try {
      const j = await fetchApi(`/lifecycle/kb-lookup/${encodeURIComponent(cve)}?deviceId=${encodeURIComponent(finding.deviceId || "")}`);
      setKbLookup({ loading: false, kbs: j.kbs || [], catalogued: j.catalogued || [], source: j.source || "", articles: j.articles || [], bestKb: j.bestKb || null });
      // Pre-select the KB ranked best for this host (operator can add more).
      if (j.bestKb) setKbSelected(new Set([j.bestKb]));
    } catch {
      setKbLookup({ loading: false, kbs: [], catalogued: [], articles: [], source: "error" });
    }
  }, [finding]);
  useEffect(() => {
    // Modal closed or switched finding: never poll a stale KB behind it.
    Object.values(kbPollers.current).forEach(clearInterval);
    kbPollers.current = {};
    if (!finding?.vulnerability?.cveId) return;
    setKbFetch({});
    setKbShowUpload({});
    setKbUploadMsg({});
    setKbDragOver({});
    setKbShowPaste({});
    setKbPasteUrl({});
    setKbPasteUsed({});
    setCreating(false);
    refreshKbLookup();
  }, [finding, refreshKbLookup]);

  // MSU auto-fetch: per-KB job status polled at 1s. On `ready` the shared
  // refreshKbLookup above re-runs (new catalogued KB); on `error` the honest
  // server message renders with the air-gap upload toggle.
  //
  // `queued` is a non-terminal state like any other (P2 Task 4 / BE-034: the
  // POST now answers 202 with an accepted snapshot the instant the job is
  // durable, and the transfer runs in the background). Polling only on
  // downloading/verifying would leave a queued acceptance on screen forever
  // with no poller, so the console silently stopped tracking its own fetch.
  //
  // `isTerminalKbFetch` is the ONE definition of settled, and both the poller
  // and every affordance below are NEGATIVE tests against it, so they cannot
  // disagree: anything the poller still watches is, by construction, a state
  // the row presents as work in progress.
  const isTerminalKbFetch = (status: string | undefined): boolean => status === "ready" || status === "error";
  // "A transfer is genuinely running" - the one derivation the whole row asks.
  // Deliberately NOT an allow-list of today's states: an allow-list here left
  // any state the server invents tomorrow (`retrying`, `queued-2`) polling
  // CORRECTLY and rendering a DEAD ROW - no bar, no Fetch, no upload, no drop
  // zone - while a transfer really ran. The single exclusion is the server's
  // own `idle`, which is its answer for a KB with no job and nothing in the
  // catalog (lib/msu-fetch.ts getFetchStatus, the poll route's last case), so
  // it means exactly what no fetch state at all means. Absent state is not
  // busy either: the operator has not started anything.
  const isBusyKbFetch = (st?: KbFetchState): boolean => !!st && st.status !== "idle" && !isTerminalKbFetch(st.status);
  // "The operator may act on this KB": start a transfer, paste a link, drop a
  // file. The complement of busy minus `ready` (nothing left to fetch), so the
  // upload/paste/drop affordances can never be offered beside a live bar - and
  // none of them has to re-ask what busy means.
  const canStartKbFetch = (st?: KbFetchState): boolean => !isBusyKbFetch(st) && st?.status !== "ready";
  // The one-click Fetch is offered only while no transfer has ever been
  // recorded for this KB; a failed one renders the server's own message and
  // the air-gap ways out instead.
  const isUnstartedKbFetch = (st?: KbFetchState): boolean => st == null || st.status === "idle";
  const stopPollKb = useCallback((kb: string) => {
    const t = kbPollers.current[kb];
    if (t) { clearInterval(t); delete kbPollers.current[kb]; }
  }, []);
  const pollKb = useCallback((kb: string) => {
    stopPollKb(kb);
    kbPollers.current[kb] = setInterval(async () => {
      try {
        const j = await fetchApi(`/lifecycle/kb-fetch/${encodeURIComponent(kb)}`);
        setKbFetch((m) => ({ ...m, [kb]: { status: j.status, percent: j.percent ?? null, bytes: j.bytes ?? 0, error: j.error ?? null } }));
        if (j.status === "ready" || j.status === "error") {
          stopPollKb(kb);
          if (j.status === "ready") refreshKbLookup();
        }
      } catch { stopPollKb(kb); }
    }, 1000);
  }, [stopPollKb, refreshKbLookup]);
  // Never leak intervals past modal close/unmount.
  useEffect(() => () => { Object.values(kbPollers.current).forEach(clearInterval); }, []);

  const startKbFetch = useCallback(async (kb: string, downloadUrl?: string) => {
    const cve = finding?.vulnerability?.cveId || "";
    const pasted = (downloadUrl || "").trim();
    if (pasted) setKbPasteUsed((m) => ({ ...m, [kb]: true }));
    setKbFetch((m) => ({ ...m, [kb]: { status: "downloading", percent: null, bytes: 0, error: null } }));
    try {
      const j = await fetchApi(`/lifecycle/kb-fetch/${encodeURIComponent(kb)}`, {
        method: "POST",
        json: { cveId: cve || undefined, downloadUrl: pasted || undefined },
      });
      setKbFetch((m) => ({ ...m, [kb]: { status: j.status || "downloading", percent: j.percent ?? null, bytes: j.bytes ?? 0, error: j.error ?? null } }));
      if (j.status === "ready") refreshKbLookup();
      else if (!isTerminalKbFetch(j.status)) pollKb(kb);
    } catch (e: any) {
      setKbFetch((m) => ({ ...m, [kb]: { status: "error", percent: null, bytes: 0, error: e?.status ? (e.message || `Fetch failed (error ${e.status})`) : "Network error — couldn't reach the API (is backend on :3001?)" } }));
    }
  }, [finding, pollKb, refreshKbLookup]);

  const uploadKbMsu = useCallback(async (kb: string, file: File) => {
    if (file.size > 2 * 1024 * 1024 * 1024) {
      setKbUploadMsg((m) => ({ ...m, [kb]: "File exceeds the 2 GB upload cap." }));
      return;
    }
    setKbFetch((m) => ({ ...m, [kb]: { status: "uploading", percent: null, bytes: file.size, error: null } }));
    setKbUploadMsg((m) => ({ ...m, [kb]: null }));
    try {
      const fd = new FormData();
      fd.append("msu", file);
      fd.append("kb", kb);
      await fetchApi("/lifecycle/msu-upload", {
        method: "POST",
        body: fd,
      });
      setKbFetch((m) => ({ ...m, [kb]: { status: "ready", percent: 100, bytes: file.size, error: null } }));
      refreshKbLookup();
    } catch (e: any) {
      // 413/422: the server message renders verbatim.
      setKbFetch((m) => ({ ...m, [kb]: { status: "error", percent: null, bytes: 0, error: null } }));
      setKbUploadMsg((m) => ({ ...m, [kb]: e?.status ? (e.message || `Upload failed (error ${e.status})`) : "Network error — couldn't reach the API (is backend on :3001?)" }));
    }
  }, [refreshKbLookup]);

  // Single manual-KB create (typed KB number): same shared submit as every
  // other remediate path, reported through onCreated for the caller to toast.
  async function createSingle(kb: string) {
    if (creating || !finding) return;
    setCreating(true);
    try {
      onCreated(await submitRemediationTask(finding, kb), 6000);
    } catch (e: any) {
      onCreated(
        e?.status
          ? `Couldn't create the remediation task: ${String(e.message || `error ${e.status}`).slice(0, 80)}.`
          : String(e?.message || "Network error — couldn't reach the API (is backend on :3001?)").slice(0, 140),
        6000
      );
    } finally {
      setCreating(false);
    }
    onClose();
  }

  // Multi-KB remediation: one patch_install task per selected KB (sequential
  // in the queue). Each POST gets its own Idempotency-Key. Summarizes ok/failed.
  async function createMulti(kbs: string[]) {
    if (creating || !finding) return;
    setCreating(true);
    try {
      const { derivePackageForAction } = await import("../lib/finding-package");
      const ok: string[] = [];
      const failed: string[] = [];
      for (const kb of kbs) {
        try {
          const idem = (typeof crypto !== "undefined" && "randomUUID" in crypto) ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
          await fetchApi("/remediations", {
            method: "POST",
            headers: { "Idempotency-Key": idem },
            json: {
              deviceId: finding.deviceId, findingId: finding.id, action: "patch_install",
              params: { kb, pkg: derivePackageForAction(finding.evidenceJson) || finding.vulnerability?.cveId, targetVersion: finding.vulnerability?.fixedVersion || "latest", cve: finding.vulnerability?.cveId },
            },
          });
          ok.push(`KB${kb}`);
        } catch (e: any) {
          failed.push(`KB${kb}: ${e?.status ? String(e.message || e.status).slice(0, 40) : "network"}`);
        }
      }
      if (failed.length) onCreated(`Created ${ok.length} task${ok.length === 1 ? "" : "s"}${ok.length ? ` (${ok.join(", ")})` : ""} — ${failed.length} failed: ${failed.join("; ")}.`, 8000);
      else onCreated(`Created ${ok.length} task${ok.length === 1 ? "" : "s"}${ok.length ? ` (${ok.join(", ")})` : ""} — approve them in the Remediations queue.`, 8000);
    } finally {
      setCreating(false);
    }
    onClose();
  }

  return (
    <Modal.Backdrop isOpen={!!finding} onOpenChange={(open) => { if (!open) onClose(); }}>
      <Modal.Container>
        <Modal.Dialog aria-label="Remediate OS CVE via KB" className="sm:max-w-md">
          <Modal.CloseTrigger />
          <Modal.Header>
            <Modal.Heading>Remediate {finding?.vulnerability?.cveId} via KB update</Modal.Heading>
          </Modal.Header>
          <Modal.Body>
          <div className="text-2xs text-text-secondary">
            Installed build: {finding?.evidenceJson?.os?.fullBuild || "?"} · fixed in: {finding?.evidenceJson?.os?.fixedBuild || "?"}
          </div>
          <div>
            <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">KB article number(s) *</span>
            {kbLookup.loading ? (
              <div className="mono text-xs text-text-muted py-1.5 flex items-center gap-2"><Spinner size="sm" />Looking up the KB for {finding?.vulnerability?.cveId}…</div>
            ) : kbLookup.kbs.length > 0 ? (
              <div className="space-y-1">
                {/* Ranked list: the KB matching THIS host's OS/arch first.
                    Checkboxes enable multi-select (e.g. rollup + SSU); the
                    best match is pre-selected. */}
                <div className="flex items-center justify-between gap-2 text-2xs mono text-text-muted">
                  <span>{kbShowAll ? `${kbLookup.kbs.length} KB(s) published for this CVE` : `${kbVisibleKbs.length} of ${kbLookup.kbs.length} compatible — ranked for this host`}</span>
                  <span className="flex shrink-0 gap-1.5">
                    {kbHiddenCount > 0 && (
                      <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbShowAll(v => !v)}>{kbShowAll ? "compatible only" : `show all ${kbLookup.kbs.length}`}</Button>
                    )}
                    <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbSelected(new Set())}>clear</Button>
                  </span>
                </div>
                {/* Deployability at a glance (live E2E: operators created tasks
                    for KBs that could never dispatch — the gate refused them
                    409 after review). Cached = on this server, ready to go. */}
                {(() => {
                  const mapped = kbLookup.catalogued.filter((k: string) => kbLookup.kbs.includes(k));
                  return mapped.length ? (
                    <Alert status="success">
                      <Alert.Indicator />
                      <Alert.Content>
                        <Alert.Title>{mapped.length} of {kbLookup.kbs.length} mapped KB(s) cached</Alert.Title>
                        <Alert.Description>KB{mapped.join(", KB")} — dispatchable now.</Alert.Description>
                      </Alert.Content>
                    </Alert>
                  ) : (
                    <Alert status="warning">
                      <Alert.Indicator />
                      <Alert.Content>
                        <Alert.Title>0 of {kbLookup.kbs.length} mapped KBs cached</Alert.Title>
                        <Alert.Description>Dispatch will be refused until an MSU is cached.</Alert.Description>
                      </Alert.Content>
                    </Alert>
                  );
                })()}
                {/* No host-specific recommendation: the ranked row carries
                    the "recommended" badge and is pre-selected instead. */}
                {!kbLookup.bestKb && (
                  <div className="text-2xs mono text-text-muted">No host-specific recommendation — pick the KB matching this host&apos;s OS/arch.</div>
                )}
                {(() => {
                  const notCached = [...kbSelected].filter((k) => !kbLookup.catalogued.includes(k));
                  if (!notCached.length) return null;
                  const anchor = notCached[0] || kbLookup.bestKb || kbVisibleKbs[0] || kbLookup.kbs[0];
                  if (!anchor) return null;
                  return (
                    <Alert status="warning">
                      <Alert.Indicator />
                      <Alert.Content>
                        <Alert.Title>Not deployable yet{notCached.length > 1 ? ` (${notCached.length} selected)` : ""} — KB{anchor} has no cached MSU</Alert.Title>
                        <Alert.Description>
                          Fetch it, upload the .msu, or drop the file in agent/dist/msu/ with its sha256 in msu-catalog.json — then re-dispatch.
                        </Alert.Description>
                        {/* MSU auto-fetch (Operator+): live progress, manual
                            upload for air-gapped servers, or a pasted
                            direct link (learned for one-click next time).
                            The server verifies Authenticode fail-closed. */}
                        {canAct && notCached.map((kb) => {
                          const st = kbFetch[kb];
                          const showUpload = kbShowUpload[kb] || st?.status === "error";
                          // The two questions the row asks, asked once each.
                          const busy = isBusyKbFetch(st);
                          const offerable = canStartKbFetch(st);
                          return (
                            <div key={kb} className="mt-2 flex flex-col gap-1.5 border-t border-border-default pt-2">
                              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                <span className="mono font-medium">KB{kb}</span>
                                {isUnstartedKbFetch(st) && (
                                  <Button variant="secondary" size="sm" type="button" onPress={() => startKbFetch(kb)}>Fetch from Microsoft</Button>
                                )}
                                {st?.status === "ready" && (
                                  <>
                                    <Chip color="success" size="sm">Ready for dispatch</Chip>
                                    {kbPasteUsed[kb] && <span>link saved — next Fetch is one-click</span>}
                                  </>
                                )}
                                {st?.status === "error" && st.error && (
                                  <span>{st.error}</span>
                                )}
                                {offerable && (
                                  <>
                                    <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbShowUpload((m) => ({ ...m, [kb]: !m[kb] }))}>
                                      {showUpload ? "hide upload" : "Upload MSU instead"}
                                    </Button>
                                    <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbShowPaste((m) => ({ ...m, [kb]: !m[kb] }))}>
                                      {kbShowPaste[kb] ? "hide link" : "paste direct link"}
                                    </Button>
                                  </>
                                )}
                              </div>
                              {busy && (
                                <div className="flex flex-col gap-1">
                                  <span className="inline-flex items-center gap-1.5">
                                    {(st.percent == null || st.status !== "downloading") && <Spinner size="sm" />}
                                    {st.status === "verifying"
                                      ? "Verifying checksum & indexing…"
                                      : st.status === "uploading"
                                        ? "Uploading…"
                                        : st.status === "queued"
                                          ? "Queued — waiting for a download slot…"
                                          : st.status === "downloading"
                                            ? `Downloading from Microsoft Catalog…${st.percent != null ? ` (${st.percent}%)` : ""}`
                                            // A state the console has no prose for
                                            // is reported as ITSELF - the server's
                                            // own name, never a claim about a
                                            // download that may not be happening.
                                            : `Working — the server reports this fetch as “${st.status}”`}
                                    {st.bytes > 0 && <span>({(st.bytes / 1048576).toFixed(1)} MB)</span>}
                                  </span>
                                  <ProgressBar
                                    aria-label={st.status === "downloading" && st.percent != null ? `MSU download progress KB${kb}` : `MSU ${st.status} KB${kb}`}
                                    value={st.status === "downloading" && st.percent != null ? st.percent : 0}
                                    isIndeterminate={st.status !== "downloading" || st.percent == null}
                                    size="sm"
                                    className="w-full max-w-56"
                                  >
                                    <ProgressBar.Track>
                                      <ProgressBar.Fill />
                                    </ProgressBar.Track>
                                  </ProgressBar>
                                </div>
                              )}
                            {kbShowPaste[kb] && offerable && (
                              <div className="flex flex-col gap-1">
                                <span>
                                  <HeroUILink href={`https://www.catalog.update.microsoft.com/Search.aspx?q=KB${kb}`} target="_blank" rel="noreferrer" className="underline">
                                    Open the catalog search for KB{kb}
                                    <HeroUILink.Icon />
                                  </HeroUILink>
                                  {" "}→ Download → copy the direct .msu link → paste it here. Verified links are saved for one-click next time.
                                </span>
                                <span className="flex items-center gap-2">
                                  <TextField value={kbPasteUrl[kb] || ""} onChange={(v) => setKbPasteUrl((m) => ({ ...m, [kb]: String(v) }))} aria-label={`Direct .msu link for KB${kb}`} className="flex-1">
                                    <Input placeholder="https://download.windowsupdate.com/…/file.msu" className="mono text-xs" />
                                  </TextField>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    className="h-auto px-2 py-0.5"
                                    type="button"
                                    isDisabled={!(kbPasteUrl[kb] || "").trim() || busy}
                                    onPress={() => startKbFetch(kb, kbPasteUrl[kb])}
                                  >
                                    Fetch link
                                  </Button>
                                </span>
                              </div>
                            )}
                            {showUpload && offerable && (
                              <div className="normal-case">
                                <div
                                  role="button"
                                  tabIndex={0}
                                  aria-label={`Drop the KB${kb} .msu file here, or activate to browse`}
                                  className={`flex items-center justify-center gap-2 rounded-md border border-dashed px-3 py-2.5 text-text-secondary transition-colors ${kbDragOver[kb] ? "border-accent bg-accent/10 text-text-primary" : "border-border-default hover:border-accent"}`}
                                  onDragOver={(e) => { e.preventDefault(); setKbDragOver((m) => ({ ...m, [kb]: true })); }}
                                  onDragLeave={() => setKbDragOver((m) => ({ ...m, [kb]: false }))}
                                  onDrop={(e) => {
                                    e.preventDefault();
                                    setKbDragOver((m) => ({ ...m, [kb]: false }));
                                    const f = e.dataTransfer.files?.[0];
                                    if (!f) return;
                                    if (!/\.msu$/i.test(f.name)) {
                                      setKbUploadMsg((m) => ({ ...m, [kb]: `Expected an .msu file, got "${f.name.slice(0, 60)}".` }));
                                      return;
                                    }
                                    uploadKbMsu(kb, f);
                                  }}
                                  onClick={(e) => { (e.currentTarget.querySelector('input[type="file"]') as HTMLInputElement | null)?.click(); }}
                                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); (e.currentTarget.querySelector('input[type="file"]') as HTMLInputElement | null)?.click(); } }}
                                >
                                  <Package size={14} className="shrink-0" />
                                  <span>Drag & drop the .msu here, or <span className="underline">browse</span></span>
                                  <input
                                    type="file"
                                    accept=".msu"
                                    tabIndex={-1}
                                    className="hidden"
                                    onClick={(e) => e.stopPropagation()}
                                    onChange={(e) => {
                                      const f = e.target.files?.[0];
                                      e.target.value = "";
                                      if (f) uploadKbMsu(kb, f);
                                    }}
                                  />
                                </div>
                                {kbUploadMsg[kb] && <span className="text-vermilion">{kbUploadMsg[kb]}</span>}
                              </div>
                            )}
                            {kbUploadMsg[kb] && !showUpload && <span className="text-vermilion normal-case">{kbUploadMsg[kb]}</span>}
                          </div>
                        );
                      })}
                      </Alert.Content>
                    </Alert>
                  );
                })()}
                {kbVisibleKbs.map((k) => {
                  const art = (kbLookup.articles || []).find((a: any) => a.kb === k);
                  const isBest = art?.match === "best";
                  const compat = kbIsCompatible(k);
                  const cat = kbLookup.catalogued.includes(k);
                  const isChecked = kbSelected.has(k);
                  return (
                    <span
                      key={k}
                      onClick={(e) => {
                        // Row click toggles (the cursor-pointer promises it);
                        // clicks inside the checkbox label are left to label
                        // activation so the selection doesn't toggle twice.
                        if ((e.target as HTMLElement).closest?.("label")) return;
                        setKbSelected(s => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });
                      }}
                      className={`flex items-start gap-2 mono text-xs px-2.5 py-1.5 rounded-md border cursor-pointer ${isChecked ? "border-accent bg-[var(--bg-code)] text-text-primary" : "border-border-default text-text-secondary hover:border-accent"} ${!compat ? "opacity-60" : ""}`}>
                      <Checkbox
                        aria-label={`Select KB${k}`}
                        isSelected={isChecked}
                        onChange={() => setKbSelected(s => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; })}
                      >
                        <Checkbox.Content>
                          <Checkbox.Control>
                            <Checkbox.Indicator />
                          </Checkbox.Control>
                        </Checkbox.Content>
                      </Checkbox>
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-1.5">
                          <span className="text-text-primary">KB{k}</span>
                          {/* color="accent": valid HeroUI v3 Chip color → brand --accent (globals.css). */}
                          {isBest && <Chip color="accent" size="sm">recommended for this host</Chip>}
                          {!compat && <Chip size="sm">not matched to this host</Chip>}
                          {cat && <Chip color="success" size="sm">✓ installable</Chip>}
                          {art?.rebootRequired === true && <Chip color="warning" size="sm">reboot required</Chip>}
                        </span>
                        {art?.product && <span className="block text-2xs text-text-muted truncate">{art.product}</span>}
                        <span className="block text-2xs text-text-muted">{kbSizeLine(art) ?? (cat ? "installable — cached MSU" : "size unknown")}</span>
                      </span>
                    </span>
                  );
                })}
              </div>
            ) : (
              <>
                {kbLookup.source === "error" && (
                  <div className="mono text-2xs text-vermilion mb-1">KB lookup failed (network/API) — type the KB manually.</div>
                )}
                <TextField value={kbInput} onChange={setKbInput} autoFocus>
                  <Input
                    placeholder="No KB found automatically — type manually"
                    className="mono text-xs"
                  />
                </TextField>
              </>
            )}
          {kbLookup.kbs.length > 0 && !kbLookup.loading && kbInput && !kbLookup.kbs.includes(kbInput.replace(/^kb/i, "")) && (
            <div className="mono text-2xs text-text-muted mt-1">custom: {kbInput}</div>
          )}
          <div className="text-2xs mono mt-1 text-text-muted">
            {kbLookup.source === "msrc" ? "KB list from Microsoft Security Update Guide (MSRC)" : kbLookup.source === "nvd-reference" ? "KB extracted from NVD references" : kbLookup.source === "nvd-description" ? "KB extracted from NVD description" : kbLookup.kbs.length === 0 ? "No KB found for this CVE" : ""}
          </div>
          </div>
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" size="sm" onPress={onClose}>Cancel</Button>
            {kbLookup.kbs.length > 0 ? (
              <Button variant="primary" size="sm" isDisabled={kbSelected.size === 0 || creating} onPress={() => createMulti([...kbSelected])}>
                <Check size={14} className="shrink-0" />Create {kbSelected.size > 1 ? `${kbSelected.size} tasks` : "task"}
              </Button>
            ) : (
              <Button variant="primary" size="sm" isDisabled={!kbInput.trim() || creating} onPress={() => createSingle(kbInput.trim())}><Check size={14} className="shrink-0" />Create task</Button>
            )}
          </Modal.Footer>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
