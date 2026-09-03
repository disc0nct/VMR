"use client";
import { useEffect, useState } from "react";
import { Button, CopyButton } from "./ui";
import { authHeaders } from "./auth";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

/**
 * Shared enrollment wizard: server-address picker (LAN IPs that agents on
 * OTHER machines can actually reach — never localhost) + one-liner install
 * commands with a fresh enroll token. Used by the dashboard empty state and
 * the Devices page so it is always reachable, not just on empty fleets.
 */
export function EnrollWizard({ compact = false }: { compact?: boolean }) {
  const [enrollToken, setEnrollToken] = useState("");
  const [serverUrls, setServerUrls] = useState<{ url: string; ip: string; iface: string }[]>([]);
  const [serverUrl, setServerUrl] = useState(API.replace("/api/v1", ""));

  useEffect(() => {
    fetch(`${API}/auth/enroll-token`, { method: "POST", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({ tenantId: "t_default" }) })
      .then(r => r.json()).then(d => setEnrollToken(d.enrollToken || "")).catch(() => {});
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
    }).catch(() => {});
  }, []);

  function pickServerUrl(url: string) {
    setServerUrl(url);
    try { localStorage.setItem("vmr-server-url", url); } catch {}
  }

  const winCmd = `powershell -ExecutionPolicy Bypass -Command "iwr -Uri ${serverUrl}/api/v1/agent/install.ps1?token=${enrollToken} -OutFile install.ps1; .\\install.ps1"`;
  const linuxCmd = `curl -s ${serverUrl}/api/v1/agent/install.sh?token=${enrollToken} | sudo bash`;

  return (
    <div className="space-y-4">
      <div>
        <label className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-1.5">Server address — must be reachable from the target host (not localhost)</label>
        {serverUrls.length ? (
          <select value={serverUrls.some((u: any) => u.url === serverUrl) ? serverUrl : "__other__"} onChange={e => {
            if (e.target.value === "__other__") {
              const custom = typeof window !== "undefined" ? window.prompt("Server base URL the agent must reach (e.g. http://192.168.1.20:3001):", serverUrl) : null;
              if (custom && custom.trim()) pickServerUrl(custom.trim().replace(/\/$/, ""));
            } else pickServerUrl(e.target.value);
          }}
            className="w-full max-w-md bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm mono text-text-primary focus:border-accent outline-none">
            {serverUrls.map((u: any) => <option key={u.url} value={u.url}>{u.ip} ({u.iface})</option>)}
            <option value="__other__">Other… (type manually)</option>
          </select>
        ) : (
          <div className="mono text-xs text-text-secondary">{serverUrl}</div>
        )}
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div className="border border-[var(--border-default)] rounded-md p-3 space-y-2">
          <div className="text-xs font-semibold text-text-primary">Windows — PowerShell (Admin)</div>
          <code className="block text-2xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 break-all text-text-secondary">{winCmd.slice(0, 120)}…</code>
          <CopyButton text={winCmd} label="Copy Windows command" />
        </div>
        <div className="border border-[var(--border-default)] rounded-md p-3 space-y-2">
          <div className="text-xs font-semibold text-text-primary">Linux — curl</div>
          <code className="block text-2xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 break-all text-text-secondary">{linuxCmd.slice(0, 120)}…</code>
          <CopyButton text={linuxCmd} label="Copy Linux command" />
        </div>
      </div>
      {!compact && (
        <div className="text-2xs text-text-muted">
          The agent is a single Go binary (~10 MB, zero dependencies). It auto-enrolls with an X.509 cert, installs as a service, scans every 6h, and auto-installs trivy + osquery for deep vulnerability detection.
        </div>
      )}
      <Button variant="primary" onClick={() => { fetch(`${API}/auth/enroll-token`, { method: "POST", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({ tenantId: "t_default" }) }).then(r => r.json()).then(d => setEnrollToken(d.enrollToken)); }}>
        Generate new enrollment token
      </Button>
    </div>
  );
}
