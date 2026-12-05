import type { ReactNode } from "react";
import { Button as HeroButton, Chip, ProgressBar } from "@heroui/react";
import { Download, RefreshCw } from "lucide-react";
import { Button, Card } from "../ui";
import { Toggle } from "./toggle";
import { capabilityFor, type Capability } from "../rbac";
import { unavailableAction } from "../../lib/unavailable-action";
import { fmtBytes } from "../../lib/settings-format";
import type { SettingsResource } from "../../lib/settings-resource";
import type { useTrivySettings } from "../../lib/settings-trivy";

export function renderTrivySection(options: {
  resource: SettingsResource;
  trivy: ReturnType<typeof useTrivySettings>;
  manageSettings: Capability;
}): ReactNode {
  const { resource, trivy, manageSettings } = options;
  const refuses = (does: string) => capabilityFor(manageSettings.role, "manage_settings", does);
  const toggleDisabled = trivy.trivyRead !== "ok" || !manageSettings.allowed || !!resource.savingKey;
  const toggleReason = !manageSettings.allowed ? manageSettings.reason : trivy.trivyRead === "ok" ? undefined : "Unknown — the server did not answer the trivy read.";

  return (
    <Card title="Trivy engine & vulnerability database" subtitle="Versions, update checks, and auto-update policy for the deep-scanning stack">
      <div className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="border border-[var(--border-default)] rounded-lg p-4 flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Engine — trivy binary</span>
              {trivy.trivy === null ? <Chip color="default" variant="soft" size="sm">unknown</Chip>
                : trivy.trivy.stagedVersion && trivy.trivy.updateAvailable ? <Chip color="warning" variant="soft" size="sm">update available</Chip>
                  : trivy.trivy.stagedVersion ? <Chip color="success" variant="soft" size="sm">up to date</Chip>
                    : <Chip color="default" variant="soft" size="sm">not mirrored</Chip>}
            </div>
            <div className="flex items-baseline gap-2 flex-wrap">
              <span className="text-lg font-semibold text-text-primary mono">{trivy.trivy?.stagedVersion || "—"}</span>
              {trivy.trivy?.stagedVersion && trivy.trivy?.updateAvailable && trivy.trivy?.latest && <span className="text-xs text-text-muted">→ <span className="text-amber-600 dark:text-amber-400 font-semibold">{trivy.trivy.latest}</span></span>}
            </div>
            <div className="text-2xs text-text-muted space-y-0.5">
              <div>{trivy.trivy?.lastChecked ? <>Last checked <b className="text-text-secondary">{new Date(trivy.trivy.lastChecked).toLocaleString()}</b></> : "Never checked — run a check below"}</div>
              <div>{trivy.trivyLoading ? "Loading mirror state…" : trivy.trivy?.binaries && Object.keys(trivy.trivy.binaries).length > 0 ? <>{Object.keys(trivy.trivy.binaries).length} platform build{Object.keys(trivy.trivy.binaries).length === 1 ? "" : "s"} mirrored for agents</> : "No platform builds mirrored — run scripts/sync-trivy.ps1 on the server"}</div>
            </div>
          </div>
          <div className="border border-[var(--border-default)] rounded-lg p-4 flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Database — trivy-db</span>
              {trivy.trivyLoading ? <Chip color="default" variant="soft" size="sm">…</Chip> : trivy.trivy?.dbSeed ? <Chip color="success" variant="soft" size="sm">seeded</Chip> : <Chip color="warning" variant="soft" size="sm">not seeded</Chip>}
            </div>
            <div className="flex items-baseline gap-2 flex-wrap">
              <span className="text-lg font-semibold text-text-primary mono">{trivy.trivy?.dbSeed ? `${(trivy.trivy.dbSeed.sizeBytes / 1048576).toFixed(0)} MB` : "—"}</span>
              {trivy.trivy?.dbSeed && <span className="text-2xs text-text-muted">seeded {new Date(trivy.trivy.dbSeed.modifiedAt).toLocaleString()}</span>}
            </div>
            <div className="text-2xs text-text-muted space-y-0.5"><div>Synced on schedule when auto-update is ON (below).</div><div>Agents pull from this server at provisioning — never the public internet.</div></div>
          </div>
        </div>
        <div className="flex items-center gap-3 flex-wrap">
          {!manageSettings.allowed ? unavailableAction({
            label: "Check for Updates",
            reason: refuses("asks the Trivy mirror whether a newer engine release exists, and stages it on this server"),
            icon: <RefreshCw size={14} className="shrink-0" />,
          }) : trivy.trivyInstall?.state === "running" ? (
            <HeroButton variant="secondary" isDisabled><Download size={14} className="shrink-0" />Installing…</HeroButton>
          ) : trivy.trivy?.updateAvailable && trivy.trivy?.latest ? (
            <HeroButton variant="primary" onPress={trivy.installTrivyUpdate} isPending={trivy.trivyInstalling}><Download size={14} className="shrink-0" />{trivy.trivyInstalling ? "Starting…" : `Download & Install ${trivy.trivy.latest}`}</HeroButton>
          ) : (
            <Button variant="secondary" onClick={trivy.checkTrivyUpdates} disabled={trivy.trivyChecking}><RefreshCw size={14} className={`shrink-0 ${trivy.trivyChecking ? "animate-spin" : ""}`} />{trivy.trivyChecking ? "Checking…" : "Check for Updates"}</Button>
          )}
          {!manageSettings.allowed && <span className="text-2xs text-text-muted">{manageSettings.reason}</span>}
          {trivy.trivyCheckResult && <span className={`text-xs ${/error|fail|Cannot|Network|not started/i.test(trivy.trivyCheckResult) ? "text-vermilion" : "text-text-secondary"}`}>{trivy.trivyCheckResult}</span>}
        </div>
        {trivy.trivyInstall?.state === "running" && trivy.trivyInstall.progress && (
          <div className="w-full max-w-md">
            <ProgressBar
              aria-label={`Installing trivy ${trivy.trivyInstall.version || ""}`}
              size="sm"
              isIndeterminate={!trivy.trivyInstall.progress.totalBytes}
              value={trivy.trivyInstall.progress.totalBytes ? Math.min(100, Math.round((trivy.trivyInstall.progress.receivedBytes || 0) / trivy.trivyInstall.progress.totalBytes * 100)) : 0}
            ><ProgressBar.Track><ProgressBar.Fill /></ProgressBar.Track></ProgressBar>
            <div className="mt-1 flex items-baseline justify-between gap-2 text-2xs text-text-muted">
              <span>{trivy.trivyInstall.progress.message}</span>
              {trivy.trivyInstall.progress.totalBytes ? <span className="tabular-nums shrink-0">{fmtBytes(trivy.trivyInstall.progress.receivedBytes || 0)} / {fmtBytes(trivy.trivyInstall.progress.totalBytes)}</span> : null}
            </div>
          </div>
        )}
        <Toggle
          k="trivy_auto_update_engine"
          label="Auto-update engine binary"
          desc="When a new Trivy release is detected upstream, the server mirror fetches and stages the new build automatically. Agents provision the new engine at their next install/scan cycle."
          on={trivy.trivyRead === "ok" ? trivy.trivy?.autoUpdateEngine === true : null}
          onToggle={trivy.toggleEngine}
          disabled={toggleDisabled}
          reason={toggleReason}
        />
        <Toggle
          k="trivy_auto_update_db"
          label="Auto-update database (trivy-db)"
          desc="Keeps the mirrored vulnerability DB fresh — the seed re-syncs on a daily schedule (and whenever a check finds it older than 24h). Agents seed their local cache from this mirror."
          on={trivy.trivyRead === "ok" ? trivy.trivy?.autoUpdateDb === true : null}
          onToggle={trivy.toggleDb}
          disabled={toggleDisabled}
          reason={toggleReason}
        />
      </div>
    </Card>
  );
}
