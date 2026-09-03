"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { useAuth, authHeaders } from "../../components/auth";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function SettingsPage() {
  const auth = useAuth();
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState("");
  const [autoRem, setAutoRem] = useState(false);
  const [msgOk, setMsgOk] = useState(false);

  useEffect(() => { auth.load(); load(); }, []);

  function load() {
    fetch(`${API}/settings`, { headers: authHeaders() }).then(r => r.json()).then(d => {
      if (d.settings) {
        setSettings(d.settings);
        setAutoRem(d.settings.auto_remediation_enabled === "true");
      }
      setLoading(false);
    }).catch(() => { setLoading(false); setMsg("Cannot reach API — is backend on :3001?"); });
  }

  async function update(key: string, value: string) {
    setMsg("");
    const r = await fetch(`${API}/settings`, { method: "PUT", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({ key, value }) });
    const j = await r.json();
    if (r.ok) { setMsg(`${key} → ${value}`); setMsgOk(true); load(); }
    else { setMsg(`Failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error).slice(0, 80)}`); setMsgOk(false); }
    setTimeout(() => setMsg(""), 3000);
  }

  function Toggle({ k, label, desc, on, onToggle }: { k: string; label: string; desc: string; on: boolean; onToggle: () => void }) {
    return (
      <div className="flex items-start justify-between gap-4 py-3 border-b border-[var(--border-default)] last:border-0">
        <div className="flex-1 min-w-0">
          <div className="text-xs font-medium text-text-primary">{label}</div>
          <div className="text-2xs text-text-secondary mt-0.5">{desc}</div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Badge variant={on ? "success" : "neutral"}>{on ? "ON" : "OFF"}</Badge>
          <button onClick={onToggle} disabled={loading} role="switch" aria-checked={on}
            className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors focus-visible:ring-2 focus-visible:ring-accent ${on ? "bg-accent" : "bg-[var(--border-strong)]"}`}>
            <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${on ? "translate-x-[18px]" : "translate-x-[3px]"}`} />
          </button>
        </div>
      </div>
    );
  }

  return (
    <Shell active="/settings">
      <PageHeader title="Settings" subtitle="Platform configuration — global switches, scan behavior, integrations"
        actions={msg && <span className={`text-xs px-2 py-1 rounded ${msgOk ? "text-accent" : "text-danger"}`}>{msg}</span>} />
      <Content>
        {loading ? <div className="space-y-4"><Skeleton className="h-20" /><Skeleton className="h-20" /><Skeleton className="h-20" /></div> : (
          <div className="space-y-5 max-w-3xl">
            {/* Auto-remediation */}
            <Card title="Remediation" subtitle="Controls automatic patching behavior">
              <Toggle k="auto_remediation_enabled" label="Auto-remediation" desc="When ON, vulnerable packages are automatically patched on agents after each scan. Requires an auto_remediate policy with riskThreshold."
                on={autoRem} onToggle={() => { const v = !autoRem; setAutoRem(v); update("auto_remediation_enabled", v ? "true" : "false"); }} />
              <div className="pt-3 mt-1 border-t border-[var(--border-default)] mono text-2xs text-text-muted">
                <div>Approval governance: <span className="text-text-primary">Policy › auto_remediate</span> controls <span className="text-accent">kevRequiresTwoApprovals</span> (KEV + risk ≥ threshold needs 2 approvers) and <span className="text-accent">riskThreshold</span> slider. Configure in <Link href="/policies" className="text-accent underline">Policies</Link>.</div>
                <div className="mt-1">Idempotency: every <span className="mono">POST /remediations</span> accepts <span className="mono">Idempotency-Key</span> header — duplicate <span className="mono">key+hash(payload)</span> within 24h returns <span className="mono">409</span>. Stored in <span className="mono">IdempotencyKey</span> table with SQLite String guard.</div>
              </div>
            </Card>

            {/* Approval Governance */}
            <Card title="Approval Governance (F04)" subtitle="KEV two-approvals & maintenance windows">
              <div className="space-y-3 mono text-2xs">
                <div className="flex items-start gap-2">
                  <span className="mt-0.5 text-accent">●</span>
                  <div><span className="font-medium text-text-primary">KEV requires two approvals</span> — when <span className="mono">auto_remediate.configJson.kevRequiresTwoApprovals=true</span> AND <span className="mono">vulnerability.kev=true</span> AND <span className="mono">risk ≥ riskThreshold</span>, 1st <span className="mono">POST /:id/approve</span> keeps <span className="mono">pending_approval</span>, 2nd moves to <span className="mono">scheduled</span>. Approvals stored as <span className="mono">resultJson.approvals: string[]</span> with SQLite String guard; each audited (<span className="mono">remediation.approved</span>).</div>
                </div>
                <div className="flex items-start gap-2">
                  <span className="mt-0.5 text-amber-600">●</span>
                  <div><span className="font-medium text-text-primary">Maintenance Windows + Blackouts</span> — <span className="mono">Policy(type=maintenance_window, cron, timezone, durationHours, blackouts[])</span>. <span className="mono">isInWindow</span> uses <span className="mono">Intl.DateTimeFormat</span> for timezone, handles midnight span, checks <span className="mono">blackouts YYYY-MM-DD</span>. See <Link href="/policies" className="text-accent underline">Policies › Maintenance Calendar</Link> (weekly grid, amber holidays, next 4 occurrences).</div>
                </div>
              </div>
            </Card>

            {/* Scan behavior */}
            <Card title="Scan behavior" subtitle="Agent polling and scan frequency">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-4 py-2">
                  <div>
                    <div className="text-xs font-medium text-text-primary">Periodic scan interval</div>
                    <div className="text-2xs text-text-secondary mt-0.5">Full filesystem trivy scan runs every 6 hours by default. Heartbeat every ~30 seconds.</div>
                  </div>
                  <Badge variant="info">6h (built-in)</Badge>
                </div>
                <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
                  <div>
                    <div className="text-xs font-medium text-text-primary">On-demand scan</div>
                    <div className="text-2xs text-text-secondary mt-0.5">Trigger immediately via API or CLI. Agent picks up <span className="mono">run_scan</span> on next heartbeat.</div>
                  </div>
                  <Button variant="secondary" onClick={() => {
                    fetch(`${API}/scans/trigger`, { method: "POST", headers: { "Content-Type": "application/json", ...authHeaders() }, body: JSON.stringify({}) }).then(r => r.json()).then(d => setMsg(d.message || "Triggered"));
                  }}>Trigger all</Button>
                </div>
              </div>
            </Card>

            {/* Trivy / osquery */}
            <Card title="Deep scanning tools" subtitle="Auto-installed by agents in background">
              <div className="space-y-3">
                {[
                  ["Trivy", "Full filesystem vulnerability scanner", "winget install aquasecurity.trivy / apt install trivy", "trivy"],
                  ["osquery", "SQL-based inventory (packages, ports, services, users)", "winget install osquery.osquery / apt install osquery", "osqueryi"],
                ].map(([name, desc, install, bin]) => (
                  <div key={name} className="flex items-start justify-between gap-4 py-2 border-b border-[var(--border-default)] last:border-0">
                    <div>
                      <div className="text-xs font-medium text-text-primary">{name}</div>
                      <div className="text-2xs text-text-secondary mt-0.5">{desc}</div>
                      <div className="text-2xs font-mono text-text-muted mt-1">{install}</div>
                    </div>
                    <Badge variant="info">auto-install</Badge>
                  </div>
                ))}
              </div>
            </Card>

            {/* Security */}
            <Card title="Security" subtitle="Authentication, encryption, signing">
              <div className="space-y-3">
                {[
                  ["RBAC", "6 roles: SuperAdmin → TenantAdmin → Analyst → Operator → Auditor → Viewer. Enforced on all API writes."],
                  ["MFA (TOTP)", "Setup via /auth/mfa/setup → scan QR → enable. Login requires 6-digit code when enabled."],
                  ["X.509 device certs", "Each agent gets a real certificate from the embedded VMR CA on enrollment."],
                  ["Ed25519 command signing", "Remediation commands are signed; agents verify with server pubkey (fail-closed)."],
                  ["Hash-chained audit", "h_n = sha256(h_{n-1} || event). Tamper-evident, append-only."],
                ].map(([name, desc]) => (
                  <div key={name} className="py-2 border-b border-[var(--border-default)] last:border-0">
                    <div className="text-xs font-medium text-text-primary">{name}</div>
                    <div className="text-2xs text-text-secondary mt-0.5">{desc}</div>
                  </div>
                ))}
              </div>
            </Card>

            {/* Environment info */}
            <Card title="Environment">
              <div className="grid grid-cols-2 gap-3 mono text-2xs">
                {[
                  ["API", API],
                  ["Database", "SQLite (Windows) or Postgres (Docker)"],
                  ["Cache", "Redis optional — in-memory fallback"],
                  ["Agent binary", "Go, single file, ~10 MB"],
                ].map(([k, v]) => (
                  <div key={k} className="bg-[var(--bg-code)] rounded p-2">
                    <div className="text-text-muted uppercase tracking-wide">{k}</div>
                    <div className="text-text-primary mt-0.5 break-all">{v}</div>
                  </div>
                ))}
              </div>
            </Card>
          </div>
        )}
      </Content>
    </Shell>
  );
}
