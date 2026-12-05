import type { ReactNode } from "react";
import { Button as HeroButton, Chip } from "@heroui/react";
import { Card } from "../ui";
import { Toggle } from "./toggle";
import type { SettingsResource } from "../../lib/settings-resource";
import type { useSettingsMirrors } from "../../lib/settings-mirrors";
import type { Capability } from "../rbac";

export function renderMirrorSection(options: {
  resource: SettingsResource;
  mirrors: ReturnType<typeof useSettingsMirrors>;
  manageSettings: Capability;
}): ReactNode {
  const { resource, mirrors, manageSettings } = options;
  return (
    <div id="mirrors" className="scroll-mt-4 space-y-5">
      <Card title="Package mirror" subtitle="Built-in winget/choco/choco-legacy + staged app installers">
        <Toggle
          k="package_mirror_retain_server"
          label="Keep packages on server"
          desc="When ON, staged app installers stay on this server's disk after serving, so air-gapped hosts can always provision from the mirror. When OFF, the server is a pass-through cache: it fetches the installer upstream on demand, streams it to the agent, and deletes it right after serving (saves disk, needs internet)."
          on={resource.known ? resource.retainPkgs : null}
          onToggle={() => resource.toggleSetting("package_mirror_retain_server", resource.known ? resource.retainPkgs : null, (value) => resource.setRetainPkgs(value === "true"))}
          disabled={!resource.known || !manageSettings.allowed || !!resource.savingKey}
          reason={!manageSettings.allowed ? manageSettings.reason : resource.readOnlyReason}
        />
        <div className="pt-3 mt-1 border-t border-[var(--border-default)] space-y-3">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Mirrored managers</span>
            <HeroButton variant="outline" size="sm" onPress={mirrors.loadMirrors} aria-label="Refresh mirror state">{mirrors.mirrorsLoading ? "Refreshing…" : "Refresh"}</HeroButton>
          </div>
          {mirrors.mirrorsLoading && !mirrors.managers && !mirrors.packages ? <div className="text-xs text-text-muted">Loading mirror state…</div> : (
            <div className="space-y-2">
              {[["winget", mirrors.managers?.winget], ["choco", mirrors.managers?.choco], ["choco-legacy", mirrors.managers?.chocoLegacy]].map(([name, manager]: any[]) => (
                <div key={name} className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-xs text-text-primary mono">{name} <span className="text-text-muted">{manager?.version || ""}</span></span>
                  {manager ? <Chip color="success" variant="soft" size="sm">{(manager.sizeBytes / 1048576).toFixed(1)} MB mirrored</Chip> : <Chip color="default" variant="soft" size="sm">not mirrored</Chip>}
                </div>
              ))}
            </div>
          )}
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">Staged apps ({mirrors.stagedApps.length})</span>
            {mirrors.packages && <Chip color={mirrors.packages.retained === false ? "warning" : "default"} variant="soft" size="sm">{mirrors.packages.retained === false ? "pass-through (not retained)" : "retained on server"}</Chip>}
          </div>
          {mirrors.stagedApps.length === 0 ? <div className="text-xs text-text-muted">No apps staged — nothing is pre-staged by design.</div> : (
            <div className="space-y-2">
              {mirrors.stagedApps.map((app) => (
                <div key={app.name} className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-xs text-text-primary mono">{app.name} <span className="text-text-muted">{app.version}</span></span>
                  <Chip color="success" variant="soft" size="sm">{app.sizeBytes > 0 ? `${(app.sizeBytes / 1048576).toFixed(1)} MB` : "staged"}</Chip>
                </div>
              ))}
            </div>
          )}
          <div className="text-xs text-text-secondary leading-relaxed">Apps enter the mirror on demand only — run <span className="mono">scripts/sync-packages.ps1 -App &lt;name&gt; -Version &lt;ver&gt; -Url &lt;msi&gt;</span> on the server when an app is first needed. Managers (winget/choco/choco-legacy) are always kept, like trivy.</div>
        </div>
      </Card>
    </div>
  );
}
