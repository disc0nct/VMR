"use client";
import { useEffect, useRef, useState } from "react";
import { Button, CopyButton } from "./ui";
import { authHeaders } from "./auth";
import { useRole } from "./rbac";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");
const TOKEN_TTL_S = 15 * 60; // installer tokens are valid 15 min server-side

/**
 * Shared enrollment wizard: server-address picker (LAN IPs that agents on
 * OTHER machines can actually reach — never localhost) + one-liner install
 * commands with a fresh enroll token. Used by the dashboard empty state and
 * the Devices page so it is always reachable, not just on empty fleets.
 */
export function EnrollWizard({ compact = false }: { compact?: boolean }) {
  const { can, role } = useRole();
  // Minting installer tokens is privileged — Operator or above.
  const canGenerate = can("dispatch");
  const roleLabel = role || "not signed in";
  const [enrollToken, setEnrollToken] = useState("");
  const [serverUrls, setServerUrls] = useState<{ url: string; ip: string; iface: string }[]>([]);
  const [serverUrl, setServerUrl] = useState(API.replace("/api/v1", ""));
  const [urlsFailed, setUrlsFailed] = useState(false);
  const [showCustomUrl, setShowCustomUrl] = useState(false);
  const [customUrl, setCustomUrl] = useState("");
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenMsg, setTokenMsg] = useState("");
  const [winVariant, setWinVariant] = useState<"modern" | "win7">("modern");
  const [tokenAt, setTokenAt] = useState<Date | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const refreshedFor = useRef<string>("");

  async function requestToken(silent = false) {
    if (!silent) setTokenBusy(true);
    setTokenMsg("");
    try {
      const res = await fetch(`${API}/auth/enroll-token`, { method: "POST", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({ tenantId: "t_default" }) });
      const d = await res.json().catch(() => ({}));
      if (!res.ok || !d.enrollToken) {
        setTokenMsg(res.status === 401 ? "Session expired — sign in again, then retry" : (d.error || `Failed (${res.status})`));
        return;
      }
      setEnrollToken(d.enrollToken);
      setTokenAt(new Date());
      refreshedFor.current = "";
      if (!silent) setTokenMsg("Token updated — valid 15 min. Copy the command below.");
    } catch {
      setTokenMsg("Backend unreachable (is :3001 running?)");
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

  useEffect(() => {
    // Minting installer tokens is privileged — only auto-mint for Operator+.
    if (canGenerate) requestToken(true);
    const saved = (() => { try { return localStorage.getItem("vmr-server-url") || ""; } catch { return ""; } })();
    fetch(`${API}/agent/server-urls`).then(r => r.json()).then(d => {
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

  const winCmd = `powershell -ExecutionPolicy Bypass -Command "iwr -Uri ${serverUrl}/api/v1/agent/install.ps1?token=${enrollToken} -OutFile install.ps1; .\\install.ps1"`;
  // Windows 7 / Server 2008 R2 ship PowerShell 2.0: no Invoke-WebRequest, so use
  // the .NET WebClient — and no $variables (an outer PS prompt would expand them
  // before the inner -Command runs). Semicolon-separated single line: survives
  // copy/paste paths that strip line breaks (multi-line paste broke real installs).
  const win7Cmd = `Set-ExecutionPolicy Bypass -Scope Process -Force; (New-Object Net.WebClient).DownloadFile('${serverUrl}/api/v1/agent/install-win7.ps1?token=${enrollToken}', 'install-win7.ps1'); .\\install-win7.ps1`;
  const linuxCmd = `curl -s ${serverUrl}/api/v1/agent/install.sh?token=${enrollToken} | sudo bash`;

  return (
    <div className="space-y-4">
      <div>
        <label className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-1.5">Server address — must be reachable from the target host (not localhost)</label>
        {serverUrls.length ? (
          <>
            <select value={serverUrls.some((u: any) => u.url === serverUrl) ? serverUrl : "__other__"} onChange={e => {
              if (e.target.value === "__other__") setShowCustomUrl(true);
              else { setShowCustomUrl(false); pickServerUrl(e.target.value); }
            }}
              className="w-full max-w-md bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary focus:border-accent outline-none">
              {serverUrls.map((u: any) => <option key={u.url} value={u.url}>{u.ip} ({u.iface})</option>)}
              <option value="__other__">Other… (type manually)</option>
            </select>
            {showCustomUrl && (
              <form onSubmit={submitCustomUrl} className="flex gap-2 mt-2 max-w-md">
                <input value={customUrl} onChange={e => setCustomUrl(e.target.value)} placeholder="http://192.168.1.20:3001"
                  className="flex-1 bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
                <Button variant="secondary" type="submit">Use</Button>
              </form>
            )}
          </>
        ) : (
          // /server-urls unreachable (or still loading with no cached value): manual
          // input keeps enrollment usable instead of a dead read-only div.
          <div className="space-y-2 max-w-md">
            <div className="flex gap-2">
              <input value={serverUrl} onChange={e => pickServerUrl(e.target.value.trim().replace(/\/$/, ""))}
                placeholder="http://192.168.1.20:3001"
                className="flex-1 bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
            </div>
            {urlsFailed && <div className="text-2xs text-text-muted">Could not auto-detect server addresses — type the URL agents must reach manually.</div>}
          </div>
        )}
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div className="border border-[var(--border-default)] rounded-md p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs font-semibold text-text-primary">Windows — PowerShell (Admin)</div>
            <select
              value={winVariant}
              onChange={e => setWinVariant(e.target.value as "modern" | "win7")}
              className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded px-2 py-1 text-2xs mono text-text-primary focus:border-accent outline-none"
              aria-label="Windows version"
            >
              <option value="modern">Windows 10 / 11 / Server 2016+</option>
              <option value="win7">Windows 7 / Server 2008 R2</option>
            </select>
          </div>
          <code className="block text-2xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 break-all whitespace-pre-wrap text-text-secondary">{winVariant === "win7" ? win7Cmd : winCmd}</code>
          <CopyButton text={winVariant === "win7" ? win7Cmd : winCmd} label="Copy Windows command" />
          {winVariant === "win7" && (
            <div className="text-2xs text-text-muted">
              Windows 7 uses a separate legacy agent build (Go 1.20 — modern Go cannot run there) and PowerShell 2.0-compatible commands. The console command assumes a Windows PowerShell prompt; if you are at a plain cmd prompt, prefix with <span className="mono">powershell</span>.
            </div>
          )}
        </div>
        <div className="border border-[var(--border-default)] rounded-md p-3 space-y-2">
          <div className="text-xs font-semibold text-text-primary">Linux — curl</div>
          <code className="block text-2xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 break-all whitespace-pre-wrap text-text-secondary">{linuxCmd}</code>
          <CopyButton text={linuxCmd} label="Copy Linux command" />
        </div>
      </div>
      {!compact && (
        <div className="text-2xs text-text-muted">
          The agent is a single Go binary (~10 MB, zero dependencies). It auto-enrolls with an X.509 cert, installs as a service, scans every 6h, and auto-installs trivy + osquery for deep vulnerability detection.
        </div>
      )}
      <div className="flex items-center gap-3 flex-wrap">
        <span title={canGenerate ? "Mint a fresh 15-minute installer token" : `Requires Operator role — you are ${roleLabel}`}>
          <Button variant="primary" loading={tokenBusy} disabled={!canGenerate} onClick={() => requestToken(false)}>
            Generate new enrollment token
          </Button>
        </span>
        {!canGenerate && <span className="text-2xs text-text-muted">Requires Operator role to mint installer tokens — you are {roleLabel}.</span>}
        {tokenLeftS !== null && tokenAt && (
          <span className={`text-2xs mono ${tokenExpired ? "text-vermilion" : tokenLeftS <= 60 ? "text-amber-600 dark:text-amber-400" : "text-text-muted"}`}>
            {tokenExpired ? "token expired — generate a new one" : `token expires in ${fmtCountdown(tokenLeftS)}${tokenLeftS <= 60 ? " — refreshing…" : ""}`}
          </span>
        )}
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
