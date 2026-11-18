"use client";
import { useEffect, useRef, useState } from "react";
import { Check, Eye, EyeOff, KeyRound } from "lucide-react";
import { Chip, Form, Input, ListBox, Select, Tabs, TextField, Tooltip } from "@heroui/react";
import { Button, CopyButton } from "./ui";
import { useRole, capabilityFor } from "./rbac";
import { unavailableAction } from "../lib/unavailable-action";
import { API, fetchApi } from "./api";

const TOKEN_TTL_S = 15 * 60; // installer tokens are valid 15 min server-side

type Platform = "windows" | "legacy" | "linux";
type ServerAddress = { url: string; ip: string; iface: string };

/**
 * Normalize `/agent/server-urls` into addressed entries.
 *
 * The endpoint answers `urls: string[]` (the AG-007 origin allow-list) plus
 * `addresses: {url,ip,iface}[]`. This wizard used to read `ip`/`iface` off the
 * bare strings, so every option rendered as "()" and the select never matched
 * the value it had just picked — which is exactly how a Wi-Fi move looked like
 * "no IP detected". Accept either shape, and derive the host when only a URL
 * string is available, so a contract change can never blank the list again.
 */
function normalizeServerAddresses(payload: any): ServerAddress[] {
  const raw: any[] = Array.isArray(payload?.addresses) && payload.addresses.length
    ? payload.addresses
    : Array.isArray(payload?.urls) ? payload.urls : [];
  const out: ServerAddress[] = [];
  for (const entry of raw) {
    const url = String(typeof entry === "string" ? entry : entry?.url ?? "").trim();
    if (!url) continue;
    let ip = typeof entry === "string" ? "" : String(entry?.ip ?? "").trim();
    const iface = typeof entry === "string" ? "" : String(entry?.iface ?? "").trim();
    if (!ip) {
      try { ip = new URL(url).hostname.replace(/^\[|\]$/g, ""); } catch { ip = url; }
    }
    out.push({ url, ip, iface });
  }
  return out;
}

function addressLabel(a: ServerAddress): string {
  return a.iface ? `${a.ip} (${a.iface})` : a.ip;
}

/**
 * Decide, from the server's OWN statement, what the operator may choose and
 * what the one-liner may pass.
 *
 * `widening` comes from the payload (`/agent/server-urls` reports it). It is
 * deliberately NOT inferred from the `iface` labels: a payload without
 * `addresses` (the tolerated legacy shape) has `iface: ""`, and reading that as
 * "widened" is how the wizard appends a `?serverUrl=` that a pinned deployment
 * answers with `400 BOOTSTRAP_ORIGIN_CONFLICT` — the installer then executes
 * the JSON error body as a script. `undefined` (older backend) means "unknown",
 * which is treated as NOT widening: no parameter, no refusal message.
 */
export function enrollAddressPolicy(
  serverUrl: string,
  serverUrls: ServerAddress[],
  wideningFlag: unknown,
): { widening: boolean; pinnedOnly: boolean; sanctioned: boolean; bakeParam: string } {
  const widening = wideningFlag === true;
  // One `configured` entry and no widening is a pinned deployment: the backend
  // refuses any other `?serverUrl=`.
  const pinnedOnly = wideningFlag === false && serverUrls.length === 1 && serverUrls[0]?.iface === "configured";
  const sanctioned = serverUrls.some(u => u.url === serverUrl);
  const bakeParam = serverUrl && (sanctioned || widening) ? `?serverUrl=${encodeURIComponent(serverUrl)}` : "";
  return { widening, pinnedOnly, sanctioned, bakeParam };
}

/**
 * Validate the hand-typed address. Returns the ORIGIN to use, or a sentence
 * saying why it was refused.
 *
 * Origin-only is not pedantry: the value is interpolated into three copy-paste
 * one-liners as `${serverUrl}/api/v1/agent/install.sh`, UNQUOTED inside a
 * PowerShell double-quoted `-Command "..."` and inside a single-quoted
 * PowerShell literal on the Windows 7 line, and as a bare word before `|` in
 * the Linux one. So the checks are:
 *  - an absolute http(s) URL (`new URL`);
 *  - no path/query/fragment/credentials, checked structurally so any spelling
 *    the parser accepts (uppercase scheme, default port, trailing slash)
 *    normalises to the same origin instead of being refused;
 *  - a hostname made of characters a shell cannot act on. `new URL` happily
 *    accepts `http://a$(calc):3001` (hostname `a$(calc)`) and decodes
 *    `%24` to `$`, and the origin is then pasted raw into those one-liners —
 *    so `$(calc)` would run on paste, and a `'` would break out of the Windows 7
 *    literal. Operator-typed only, but the wizard is where it can be stopped.
 * `new URL().origin` also normalises case and the port spelling, which the
 * deployment contract's exact-origin comparison needs.
 */
export function validateCustomOrigin(
  raw: string,
  serverUrls: ServerAddress[],
  pinnedOnly: boolean,
): { origin: string } | { error: string } {
  const v = raw.trim().replace(/\/+$/, "");
  if (!v) return { error: "Enter a server URL, for example http://192.168.1.20:3001" };
  // Mirrors the backend's `invalidServerUrl` ceiling; also bounds what a pasted
  // command can grow to.
  if (v.length > 2048) return { error: "That address is too long to be a server origin" };
  let parsed: URL;
  try { parsed = new URL(v); } catch {
    return { error: "Enter a full URL, for example http://192.168.1.20:3001" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { error: "The server address must start with http:// or https://" };
  }
  if (parsed.pathname !== "/" || parsed.search || parsed.hash || parsed.username || parsed.password) {
    return { error: `Enter the server ORIGIN only (no path), for example ${parsed.origin}` };
  }
  // A dotted IPv4, a bracketed IPv6 literal, or a DNS name. Everything a shell
  // would act on ($, backtick, quote, parentheses, whitespace, ;, &) is outside
  // this set. `parsed.hostname` keeps the brackets around an IPv6 literal.
  const hostnameOk = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)$/.test(parsed.hostname);
  if (!hostnameOk) {
    return { error: "Enter a server address with a plain host name or IP, for example http://192.168.1.20:3001" };
  }
  const origin = parsed.origin;
  if (pinnedOnly && !serverUrls.some(u => u.url === origin)) {
    return { error: `This deployment pins the server origin to ${serverUrls[0]?.url ?? "(none)"} — the agent must use it.` };
  }
  return { origin };
}

/**
 * Shared enrollment wizard: server-address picker (LAN IPs that agents on
 * OTHER machines can actually reach — never localhost) + one-liner install
 * commands with a fresh enroll token. Used by the dashboard empty state and
 * the Devices page so it is always reachable, not just on empty fleets.
 *
 * Layout is a 3-step flow (address → platform → run command) with the command
 * deck as the signature: the token renders masked until revealed, so the
 * secret never sits on screen (or in screenshots) by default.
 */
export function EnrollWizard({ compact = false }: { compact?: boolean }) {
  const { can, role } = useRole();
  // Minting installer tokens is privileged — Operator or above.
  const canGenerate = can("dispatch");
  const roleLabel = role || "not signed in";
  /* FE-010: this page minted its own refusal sentence in TWO places, and both
     named only a role. `capabilityFor` composes one sentence from PERM_MAP
     plus a consequence, so the role cannot be wrong and the reason says what
     minting a token would actually do. */
  const tokenRefusal = capabilityFor(role, "dispatch", "mints an enrollment token that lets a new host join this console for the next 15 minutes");
  const [enrollToken, setEnrollToken] = useState("");
  const [serverUrls, setServerUrls] = useState<ServerAddress[]>([]);
  const [serverUrl, setServerUrl] = useState(API.replace("/api/v1", ""));
  // What the degraded (no-list) field shows. Kept separate from `serverUrl` so
  // a half-typed value stays visible without being committed into a command: the
  // same string is interpolated into three one-liners.
  const [manualUrl, setManualUrl] = useState(() => API.replace("/api/v1", ""));
  const [urlsFailed, setUrlsFailed] = useState(false);
  // The server's own statement that it will honour an explicit `?serverUrl=`
  // other than the configured origin. `null` = an older backend that did not
  // say, which is treated as "no widening".
  const [wideningFlag, setWideningFlag] = useState<boolean | null>(null);
  const [showCustomUrl, setShowCustomUrl] = useState(false);
  const [customUrl, setCustomUrl] = useState("");
  const [customUrlError, setCustomUrlError] = useState("");
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenMsg, setTokenMsg] = useState("");
  const [platform, setPlatform] = useState<Platform>("windows");
  const [showToken, setShowToken] = useState(false);
  const [tokenAt, setTokenAt] = useState<Date | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const refreshedFor = useRef<string>("");

  async function requestToken(silent = false) {
    if (!silent) setTokenBusy(true);
    setTokenMsg("");
    try {
      const d = await fetchApi("/auth/enroll-token", { method: "POST", json: { tenantId: "t_default" } });
      if (!d.enrollToken) {
        setTokenMsg(d.error || "Failed to mint token");
        return;
      }
      setEnrollToken(d.enrollToken);
      setTokenAt(new Date());
      refreshedFor.current = "";
      if (!silent) setTokenMsg("Token updated — valid 15 min. Copy the command below.");
    } catch (e: any) {
      setTokenMsg(e?.status === 401 ? "Session expired — sign in again, then retry" : (e?.message || "Backend unreachable (is :3001 running?)"));
    } finally {
      setTokenBusy(false);
    }
  }

  // Live 1s ticker drives the mm:ss countdown below.
  useEffect(() => {
    const iv = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(iv);
  }, []);

  const tokenAgeS = tokenAt ? Math.max(0, Math.floor((now - tokenAt.getTime()) / 1000)) : null;
  const tokenLeftS = tokenAgeS === null ? null : Math.max(0, TOKEN_TTL_S - tokenAgeS);
  const tokenExpired = tokenLeftS === 0 && tokenAgeS !== null;
  // Auto-refresh once when 60s remain so a copy-pasted command never dies mid-install.
  useEffect(() => {
    if (tokenLeftS === null || !enrollToken || !canGenerate) return;
    if (tokenLeftS <= 60 && tokenLeftS > 0 && refreshedFor.current !== enrollToken) {
      refreshedFor.current = enrollToken;
      requestToken(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tokenLeftS]);

  function fmtCountdown(s: number): string {
    const m = Math.floor(s / 60);
    return `${String(m).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
  }

  // P3: auto-mint follows role resolution — the old empty-dep effect read
  // canGenerate once at mount (often before auth.user resolved) and never
  // minted. Guarded to mint exactly once.
  const autoMinted = useRef(false);
  useEffect(() => {
    // Minting installer tokens is privileged — only auto-mint for Operator+.
    if (canGenerate && !autoMinted.current) {
      autoMinted.current = true;
      requestToken(true);
    }
  }, [canGenerate]);

  useEffect(() => {
    const saved = (() => { try { return localStorage.getItem("vmr-server-url") || ""; } catch { return ""; } })();
    fetchApi("/agent/server-urls").then(d => {
      const list = normalizeServerAddresses(d);
      setServerUrls(list);
      // The server states whether it will honour an unlisted origin; never
      // infer it from the labels (a legacy `{urls: string[]}` payload carries
      // no labels at all and would read as "widened").
      setWideningFlag(typeof d?.widening === "boolean" ? d.widening : null);
      const primary = typeof d?.primary === "string" ? d.primary : "";
      // A remembered value that now exists ONLY as the pinned `configured`
      // entry is the address this host WORE, not the one it has: the server
      // ordered a discovered (live) address first, so take that. Keeping the
      // saved value here re-baked the dead Ethernet lease after a move to
      // Wi-Fi — the exact symptom this fix is for.
      const savedEntry = list.find(u => u.url === saved);
      const primaryEntry = list.find(u => u.url === primary);
      const staleConfigured = !!savedEntry && savedEntry.iface === "configured"
        && !!primaryEntry && primaryEntry.iface !== "configured";
      const keepSaved = !!savedEntry && !staleConfigured;
      // `list[0]` outranks `saved` in the fallback: the list is already ordered
      // by the server, and in this branch `saved` is not in it at all.
      const pick = keepSaved ? saved : (primary || list[0]?.url || saved || "");
      if (pick) {
        setServerUrl(pick);
        try { localStorage.setItem("vmr-server-url", pick); } catch {}
      }
    }).catch(() => { setUrlsFailed(true); });
  }, []);

  function pickServerUrl(url: string) {
    setServerUrl(url);
    try { localStorage.setItem("vmr-server-url", url); } catch {}
  }

  function submitCustomUrl(e?: React.FormEvent) {
    e?.preventDefault();
    const verdict = validateCustomOrigin(customUrl, serverUrls, pinnedOnly);
    if ("error" in verdict) { setCustomUrlError(verdict.error); return; }
    setCustomUrlError("");
    pickServerUrl(verdict.origin);
    setShowCustomUrl(false);
    setCustomUrl("");
  }

  // Token hygiene (backend H6): the installer scripts read the token from the
  // VMR_ENROLL_TOKEN environment reference (-tokenEnv) — NEVER from a token
  // query parameter or command-line value. Token-bearing URLs are ignored by
  // the backend (the script fails loudly with instructions), so the one-liners
  // export the env var first. Child processes inherit it, so the nested
  // powershell/sudo invocations below see it too (install.sh needs sudo -E
  // to keep it).
  // The chosen address must also be what the SCRIPT bakes. Without it the
  // installer resolves the origin from the server's own config
  // (`SERVER_URL`/`VMR_PUBLIC_URL`), so a `SERVER_URL` left over from a previous
  // network silently rewrote every install back to the dead address — the
  // command said 172.20.10.3 and the script printed 192.168.1.130. An explicit
  // `?serverUrl=` is the operator's choice and wins over the configured origin.
  //
  // Whether an unlisted origin is honoured comes from the SERVER (`widening`),
  // never from the labels: a pinned deployment REJECTS a different
  // `?serverUrl=` with `400 BOOTSTRAP_ORIGIN_CONFLICT`, and appending one would
  // download that JSON error body as `install.sh|ps1` and execute it.
  // `enrollAddressPolicy` holds the rule and is unit-tested.
  const { pinnedOnly, bakeParam } = enrollAddressPolicy(serverUrl, serverUrls, wideningFlag);
  const winCmd = `$env:VMR_ENROLL_TOKEN='${enrollToken}'; powershell -ExecutionPolicy Bypass -Command "iwr -Uri ${serverUrl}/api/v1/agent/install.ps1${bakeParam} -OutFile install.ps1; .\\install.ps1"`;
  // Windows 7 / Server 2008 R2 ship PowerShell 2.0: no Invoke-WebRequest, so use
  // the .NET WebClient. Pasted directly at a PS prompt (no outer -Command), so
  // the $env: assignment runs literally in the same shell the script reads.
  // Semicolon-separated single line: survives copy/paste paths that strip line
  // breaks (multi-line paste broke real installs).
  const win7Cmd = `$env:VMR_ENROLL_TOKEN='${enrollToken}'; Set-ExecutionPolicy Bypass -Scope Process -Force; (New-Object Net.WebClient).DownloadFile('${serverUrl}/api/v1/agent/install-win7.ps1${bakeParam}', 'install-win7.ps1'); .\\install-win7.ps1`;
  const linuxCmd = `export VMR_ENROLL_TOKEN='${enrollToken}'; curl -s ${serverUrl}/api/v1/agent/install.sh${bakeParam} | sudo -E bash`;

  const fullCmd = platform === "linux" ? linuxCmd : platform === "legacy" ? win7Cmd : winCmd;
  const deckFile = platform === "linux" ? "install.sh" : platform === "legacy" ? "install-win7.ps1" : "install.ps1";
  // The secret renders masked until revealed — display only, copy always takes
  // the full command. Guard the empty-token case (split('') would shred it).
  const displayCmd = enrollToken && !showToken ? fullCmd.split(enrollToken).join("••••••••••") : fullCmd;

  const tokenChip = tokenLeftS === null || !tokenAt ? null : tokenExpired ? (
    <Chip color="danger" size="sm" variant="soft"><span className="w-1.5 h-1.5 rounded-full bg-current motion-safe:animate-pulse" />Token expired</Chip>
  ) : tokenLeftS <= 60 ? (
    <Chip color="warning" size="sm" variant="soft"><span className="w-1.5 h-1.5 rounded-full bg-current motion-safe:animate-pulse" />Refreshing… {fmtCountdown(tokenLeftS)}</Chip>
  ) : (
    <Chip color="success" size="sm" variant="soft"><span className="w-1.5 h-1.5 rounded-full bg-current" />Token live · {fmtCountdown(tokenLeftS)}</Chip>
  );

  return (
    <div className="space-y-5">
      {/* 01 — reachable server address */}
      <section aria-label="Step 1: server address">
        <div className="flex items-baseline gap-2 mb-1.5">
          <span className="font-mono text-2xs text-teal-600 dark:text-teal-400">01</span>
          <span className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Server address — must be reachable from the target host (not localhost)</span>
        </div>
        {serverUrls.length ? (
          <>
            <Select
              value={serverUrls.some((u: ServerAddress) => u.url === serverUrl) ? serverUrl : "__other__"}
              onChange={v => {
                const key = v == null ? "" : String(v);
                if (key === "__other__") setShowCustomUrl(true);
                // Clearing the field's error as it is hidden: an old refusal
                // reappearing when the operator opens the field again reads as
                // a refusal of the address they just picked successfully.
                else { setShowCustomUrl(false); setCustomUrlError(""); pickServerUrl(key); }
              }}
              aria-label="Server address"
              className="w-full max-w-md"
            >
              <Select.Trigger className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary focus:border-accent outline-none">
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {serverUrls.map((u: ServerAddress) => (
                    <ListBox.Item key={u.url} id={u.url} textValue={addressLabel(u)}>
                      {addressLabel(u)}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                  {/* A pinned deployment refuses every other origin, so offering
                      the field would only invite an action that must fail. */}
                  {!pinnedOnly && (
                    <ListBox.Item id="__other__" textValue="Other… (type manually)">
                      Other… (type manually)
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  )}
                </ListBox>
              </Select.Popover>
            </Select>
            {showCustomUrl && (
              <Form onSubmit={submitCustomUrl} className="flex gap-2 mt-2 max-w-md">
                <TextField value={customUrl} onChange={v => { setCustomUrl(v); if (customUrlError) setCustomUrlError(""); }} className="flex-1">
                  <Input placeholder="http://192.168.1.20:3001"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
                </TextField>
                <Button variant="secondary" type="submit"><Check size={14} className="shrink-0" />Use</Button>
              </Form>
            )}
            {showCustomUrl && customUrlError && (
              <div className="text-2xs text-danger mt-1.5 max-w-md" role="alert">{customUrlError}</div>
            )}
          </>
        ) : (
          // /server-urls unreachable (or still loading with no cached value): manual
          // input keeps enrollment usable instead of a dead read-only div.
          <div className="space-y-2 max-w-md">
            <div className="flex gap-2">
              <TextField value={manualUrl} onChange={v => {
                setManualUrl(v);
                // Commit only what the shells can survive. This field feeds the
                // same one-liners as the picker above, and it used to persist
                // every keystroke — path, query, credentials and all — into the
                // command and into localStorage.
                const verdict = validateCustomOrigin(v, [], false);
                if ("origin" in verdict) pickServerUrl(verdict.origin);
              }} className="flex-1">
                <Input placeholder="http://192.168.1.20:3001"
                  className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
              </TextField>
            </div>
            {urlsFailed && <div className="text-2xs text-text-muted">Could not auto-detect server addresses — type the URL agents must reach manually.</div>}
          </div>
        )}
      </section>

      {/* 02 — platform */}
      <section aria-label="Step 2: platform">
        <div className="flex items-baseline gap-2 mb-1.5">
          <span className="font-mono text-2xs text-teal-600 dark:text-teal-400">02</span>
          <span className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Target platform</span>
        </div>
        <Tabs selectedKey={platform} onSelectionChange={k => setPlatform(String(k) as Platform)}>
          <Tabs.ListContainer>
            <Tabs.List aria-label="Target platform">
              <Tabs.Tab id="windows">
                <span className="flex items-center gap-1">
                  <i className="fab fa-windows text-base" aria-hidden="true" />
                  Windows 10 / 11 / Server 2016+
                </span>
                <Tabs.Indicator />
              </Tabs.Tab>
              <Tabs.Tab id="legacy">
                <span className="flex items-center gap-1">
                  <i className="fab fa-windows text-base" aria-hidden="true" />
                  Windows 7 / Server 2008 R2
                </span>
                <Tabs.Indicator />
              </Tabs.Tab>
              <Tabs.Tab id="linux">
                <span className="flex items-center gap-1">
                  <i className="fab fa-linux text-base" aria-hidden="true" />
                  Linux
                </span>
                <Tabs.Indicator />
              </Tabs.Tab>
            </Tabs.List>
          </Tabs.ListContainer>
          <Tabs.Panel id="windows" className="pt-0">{null}</Tabs.Panel>
          <Tabs.Panel id="legacy" className="pt-0">{null}</Tabs.Panel>
          <Tabs.Panel id="linux" className="pt-0">{null}</Tabs.Panel>
        </Tabs>
      </section>

      {/* 03 — run the command */}
      <section aria-label="Step 3: run the install command">
        <div className="flex items-baseline gap-2 mb-1.5">
          <span className="font-mono text-2xs text-teal-600 dark:text-teal-400">03</span>
          <span className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">
            {platform === "linux" ? "Run on the Linux host (curl)" : "Run in an elevated PowerShell prompt"}
          </span>
        </div>
        <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-code)] overflow-hidden">
          <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-[var(--border-default)]">
            <span className="font-mono text-2xs text-text-muted truncate">{deckFile}</span>
            <div className="flex items-center gap-1 shrink-0">
              {/* FE-010, rule 1: an ENABLED control goes STRAIGHT under the
                 Tooltip root. This was a Tooltip.Trigger wrapping a Button, and
                 HeroUI renders its own div role=button with a tabIndex - a phantom
                 stop announcing a button that pressed Enter on nothing. */}
              <Tooltip>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-auto px-1.5 py-1"
                  onPress={() => setShowToken(v => !v)}
                  aria-label={showToken ? "Mask enrollment token" : "Reveal enrollment token"}
                  aria-pressed={showToken}
                >
                  {showToken ? <EyeOff size={14} className="shrink-0" /> : <Eye size={14} className="shrink-0" />}
                </Button>
                <Tooltip.Content>{showToken ? "Mask the token (safer for screenshots)" : "Reveal the token"}</Tooltip.Content>
              </Tooltip>
              <CopyButton text={fullCmd} label="Copy command" />
            </div>
          </div>
          <code className="block text-2xs mono p-3 break-all whitespace-pre-wrap text-text-secondary" aria-live="off">
            {enrollToken ? displayCmd : <span className="text-text-muted">Minting enrollment token…</span>}
          </code>
        </div>
        {platform === "legacy" && (
          <div className="text-2xs text-text-muted mt-2">
            Windows 7 uses a separate legacy agent build (Go 1.20 — modern Go cannot run there) and PowerShell 2.0-compatible commands. The console command assumes a Windows PowerShell prompt; if you are at a plain cmd prompt, prefix with <span className="mono">powershell</span>.
          </div>
        )}
      </section>

      {!compact && (
        <div className="text-2xs text-text-muted">
          The agent is a single Go binary (~10 MB, zero dependencies). It auto-enrolls with an X.509 cert, installs as a service, scans every 6h, and auto-installs trivy + osquery for deep vulnerability detection.
        </div>
      )}
      <div className="flex items-center gap-3 flex-wrap">
        {/* A DISABLED control leaves the tab order, and a
           Tooltip.Trigger wrapping it fires on neither focus nor
           pointer, so the legacy shape left the reason unreachable
           exactly when it was needed. `unavailableAction` is the ONE
           composition: a real disabled control beside a named
           sibling target. And the reason now says what minting a token
           WOULD DO, not just which role may do it. */}
        {canGenerate ? (
          <Tooltip>
            <Button variant="primary" size="sm" loading={tokenBusy} onPress={() => requestToken(false)}>
              <KeyRound size={14} className="shrink-0" />New token
            </Button>
            <Tooltip.Content>Mint a fresh 15-minute installer token</Tooltip.Content>
          </Tooltip>
        ) : (
          unavailableAction({ label: "New token", reason: tokenRefusal, icon: <KeyRound size={14} className="shrink-0" />, variant: "primary" })
        )}
        {!canGenerate && <span className="text-2xs text-text-muted">{tokenRefusal.reason}</span>}
        {tokenChip}
        {tokenMsg && (
          <span className={`text-2xs mono ${tokenMsg.includes("expired") || tokenMsg.includes("Failed") || tokenMsg.includes("unreachable") ? "text-vermilion" : "text-teal-600 dark:text-teal-400"}`}>
            {tokenMsg}
          </span>
        )}
        {tokenAt && !tokenMsg && tokenLeftS === null && (
          <span className="text-2xs mono text-text-muted">token minted {tokenAt.toLocaleTimeString()} · expires 15 min later</span>
        )}
      </div>
    </div>
  );
}
