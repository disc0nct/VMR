import type { ReactNode } from "react";
import { Button as HeroButton, Chip, ProgressBar } from "@heroui/react";
import { Download, RefreshCw } from "lucide-react";
import { Button, Card } from "../ui";
import { capabilityFor, type Capability } from "../rbac";
import { unavailableAction } from "../../lib/unavailable-action";
import { fmtBytes } from "../../lib/settings-format";
import { POSTURE_ROWS, type usePostureSettings } from "../../lib/settings-posture";

export function renderDeepToolsSection(options: { posture: ReturnType<typeof usePostureSettings>; manageSettings: Capability }): ReactNode {
  const { posture, manageSettings } = options;
  const refuses = (does: string) => capabilityFor(manageSettings.role, "manage_settings", does);
  return (
    <Card title="Deep scanning tools" subtitle="Installed by agents — trivy everywhere; osquery on Windows and Linux (Linux from the server-mirrored .deb)">
      <div className="space-y-3">
        {[
          ["Trivy", "Full filesystem vulnerability scanner", "winget install aquasecurity.trivy / apt install trivy"],
          ["osquery", "SQL-based inventory (packages, listening ports, running services). Windows agents install the MSI from the mirror. Linux distributions ship no osquery package, and an unsigned public .deb is refused by policy, so the server mirror now carries the Linux .deb and the agent installs it from there.", "winget install osquery.osquery (Windows) / server mirror osquery-*.deb (Linux)"],
          ["winget", "Windows package manager, auto-provisioned from this server on 21H2+", "agent/dist/managers/winget-*.msixbundle"],
          ["Chocolatey", "Windows package manager fallback, auto-provisioned on all builds incl. 1507/Win7", "agent/dist/managers/chocolatey-*.nupkg"],
        ].map(([name, desc, install]) => (
          <div key={name} className="flex items-start justify-between gap-4 py-2 border-b border-[var(--border-default)] last:border-0">
            <div className="min-w-0 flex-1"><div className="text-sm font-medium text-text-primary">{name}</div><div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div><div className="text-xs font-mono text-text-muted mt-1 break-all">{install}</div></div>
            <Chip color="accent" variant="soft" size="sm" className="shrink-0">auto-install</Chip>
          </div>
        ))}
        {POSTURE_ROWS.map(({ kind, name, desc, artifact }) => {
          const tool: any = posture.posture?.tools?.[kind];
          const running = posture.postureInstall?.state === "running" && posture.postureInstall?.tool === kind;
          const justInstalled = posture.postureInstall?.state === "done" && posture.postureInstall?.tool === kind;
          return (
            <div key={kind} className="flex items-start justify-between gap-4 py-2 border-b border-[var(--border-default)] last:border-0">
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap"><span className="text-sm font-medium text-text-primary">{name}</span>{tool?.staged ? <span className="text-2xs font-mono text-text-muted">staged {tool.staged}</span> : null}</div>
                <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
                <div className="text-xs font-mono text-text-muted mt-1 break-all">{artifact}</div>
                {running && posture.postureInstall.progress && (
                  <div className="mt-2 w-full max-w-sm">
                    <ProgressBar
                      aria-label={`Installing ${name} ${posture.postureInstall.version || ""}`}
                      size="sm"
                      isIndeterminate={!posture.postureInstall.progress.totalBytes}
                      value={posture.postureInstall.progress.totalBytes ? Math.min(100, Math.round((posture.postureInstall.progress.receivedBytes || 0) / posture.postureInstall.progress.totalBytes * 100)) : 0}
                    ><ProgressBar.Track><ProgressBar.Fill /></ProgressBar.Track></ProgressBar>
                    <div className="mt-1 flex items-baseline justify-between gap-2 text-2xs text-text-muted">
                      <span>{posture.postureInstall.progress.message}</span>
                      {posture.postureInstall.progress.totalBytes ? <span className="tabular-nums shrink-0">{fmtBytes(posture.postureInstall.progress.receivedBytes || 0)} / {fmtBytes(posture.postureInstall.progress.totalBytes)}</span> : null}
                    </div>
                  </div>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0 flex-wrap justify-end">
                {running ? <HeroButton variant="secondary" isDisabled><Download size={14} className="shrink-0" />Installing…</HeroButton>
                  : tool?.updateAvailable && tool?.latest ? <HeroButton variant="primary" isPending={posture.postureStarting === kind} onPress={() => posture.installPostureTool(kind, tool.latest)}><Download size={14} className="shrink-0" />{posture.postureStarting === kind ? "Starting…" : `Download & Install ${tool.latest}`}</HeroButton>
                    : tool?.error ? <Chip color="danger" variant="soft" size="sm">unreachable</Chip>
                      : justInstalled ? <Chip color="success" variant="soft" size="sm">installed</Chip>
                        : tool?.staged ? <Chip color="success" variant="soft" size="sm">up to date</Chip>
                          : tool ? <Chip color="default" variant="soft" size="sm">not mirrored</Chip>
                            : <Chip color="accent" variant="soft" size="sm">auto-install</Chip>}
              </div>
            </div>
          );
        })}
        <div className="flex items-center gap-3 flex-wrap pt-1">
          {!manageSettings.allowed ? unavailableAction({ label: "Check Lynis & Apotrope", reason: refuses("asks upstream whether a newer Lynis or Apotrope release exists"), icon: <RefreshCw size={14} className="shrink-0" /> })
            : <Button variant="secondary" onClick={posture.checkPostureUpdates} disabled={posture.postureChecking}><RefreshCw size={14} className={`shrink-0 ${posture.postureChecking ? "animate-spin" : ""}`} />{posture.postureChecking ? "Checking…" : "Check Lynis & Apotrope"}</Button>}
          {posture.postureResult && <span className={`text-xs ${/fail|Cannot|Network|not started/i.test(posture.postureResult) ? "text-vermelion" : "text-text-secondary"}`}>{posture.postureResult}</span>}
        </div>
      </div>
    </Card>
  );
}
