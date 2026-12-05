import type { ReactNode } from "react";
import { Card } from "../ui";
import { getApiBase } from "../api";

export function renderPlatformSections(): ReactNode {
  return (
    <div id="platform" className="scroll-mt-4 space-y-5">
      <Card title="Security" subtitle="Authentication, encryption, signing">
        <div className="space-y-3">
          {[
            ["RBAC", "6 roles: SuperAdmin → TenantAdmin → Analyst → Operator → Auditor → Viewer. Enforced on all API writes."],
            ["MFA (TOTP)", "Setup via /auth/mfa/setup → scan QR → enable. Login requires 6-digit code when enabled."],
            ["X.509 device certs", "Each agent gets a real certificate from the embedded VMR CA on enrollment."],
            ["Ed25519 command signing", "Remediation commands are signed; agents verify with server pubkey (fail-closed)."],
            ["Hash-chained audit", "Each entry seals the previous: hₙ = sha256(hₙ₋₁ ‖ event). Tamper-evident, append-only."],
          ].map(([name, desc]) => <div key={name} className="py-2 border-b border-[var(--border-default)] last:border-0"><div className="text-sm font-medium text-text-primary">{name}</div><div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div></div>)}
        </div>
      </Card>
      <Card title="Environment">
        <div className="grid grid-cols-2 gap-3 text-xs">
          {[
            ["API", getApiBase()],
            ["Database", "SQLite (Windows) or Postgres (Docker)"],
            ["Cache", "Redis optional — in-memory fallback"],
            ["Agent binary", "Go, single file, ~10 MB"],
          ].map(([key, value]) => <div key={key} className="bg-[var(--bg-code)] rounded p-2"><div className="text-text-muted uppercase tracking-wide">{key}</div><div className="text-text-primary mt-0.5 break-all">{value}</div></div>)}
        </div>
      </Card>
    </div>
  );
}
