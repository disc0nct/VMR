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
  const [serverUrls, setServerUrls] = useState<{ url: string; ip: string; iface: string }[]>([]);
  const [serverUrl, setServerUrl] = useState(API.replace("/api/v1", ""));
  const [urlsFailed, setUrlsFailed] = useState(false);
  const [showCustomUrl, setShowCustomUrl] = useState(false);
  const [customUrl, setCustomUrl] = useState("");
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canGenerate]);

  useEffect(() => {
    const saved = (() => { try { return localStorage.getItem("vmr-server-url") || ""; } catch { return ""; } })();
    fetchApi("/agent/server-urls").then(d => {
      const list = Array.isArray(d.urls) ? d.urls : [];
      setServerUrls(list);
      const stillValid = saved && list.some((u: any) => u.url === saved);
      const pick = stillValid ? saved : (d.primary || (list[0]?.url ?? ""));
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
    const v = customUrl.trim().replace(/\/$/, "");
    if (!v) return;
    pickServerUrl(v);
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
  const winCmd = `$env:VMR_ENROLL_TOKEN='${enrollToken}'; powershell -ExecutionPolicy Bypass -Command "iwr -Uri ${serverUrl}/api/v1/agent/install.ps1 -OutFile install.ps1; .\\install.ps1"`;
  // Windows 7 / Server 2008 R2 ship PowerShell 2.0: no Invoke-WebRequest, so use
  // the .NET WebClient. Pasted directly at a PS prompt (no outer -Command), so
  // the $env: assignment runs literally in the same shell the script reads.
  // Semicolon-separated single line: survives copy/paste paths that strip line
  // breaks (multi-line paste broke real installs).
  const win7Cmd = `$env:VMR_ENROLL_TOKEN='${enrollToken}'; Set-ExecutionPolicy Bypass -Scope Process -Force; (New-Object Net.WebClient).DownloadFile('${serverUrl}/api/v1/agent/install-win7.ps1', 'install-win7.ps1'); .\\install-win7.ps1`;
  const linuxCmd = `export VMR_ENROLL_TOKEN='${enrollToken}'; curl -s ${serverUrl}/api/v1/agent/install.sh | sudo -E bash`;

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
              value={serverUrls.some((u: any) => u.url === serverUrl) ? serverUrl : "__other__"}
              onChange={v => {
                const key = v == null ? "" : String(v);
                if (key === "__other__") setShowCustomUrl(true);
                else { setShowCustomUrl(false); pickServerUrl(key); }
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
                  {serverUrls.map((u: any) => (
                    <ListBox.Item key={u.url} id={u.url} textValue={`${u.ip} (${u.iface})`}>
                      {u.ip} ({u.iface})
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                  <ListBox.Item id="__other__" textValue="Other… (type manually)">
                    Other… (type manually)
                    <ListBox.ItemIndicator />
                  </ListBox.Item>
                </ListBox>
              </Select.Popover>
            </Select>
            {showCustomUrl && (
              <Form onSubmit={submitCustomUrl} className="flex gap-2 mt-2 max-w-md">
                <TextField value={customUrl} onChange={setCustomUrl} className="flex-1">
                  <Input placeholder="http://192.168.1.20:3001"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
                </TextField>
                <Button variant="secondary" type="submit"><Check size={14} className="shrink-0" />Use</Button>
              </Form>
            )}
          </>
        ) : (
          // /server-urls unreachable (or still loading with no cached value): manual
          // input keeps enrollment usable instead of a dead read-only div.
          <div className="space-y-2 max-w-md">
            <div className="flex gap-2">
              <TextField value={serverUrl} onChange={v => pickServerUrl(v.trim().replace(/\/$/, ""))} className="flex-1">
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
