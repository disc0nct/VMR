import type { ReactNode } from "react";
import { Button as HeroButton, Chip, Input } from "@heroui/react";
import { Check, Radar } from "lucide-react";
import { Button, Card } from "../ui";
import { capabilityFor, type Capability } from "../rbac";
import { reasonText, unavailableAction, unavailableReason } from "../../lib/unavailable-action";
import type { SettingsResource } from "../../lib/settings-resource";
import type { useScanControls } from "../../lib/settings-scan-controls";

export function renderScanBehaviorSection(options: {
  resource: SettingsResource;
  scan: ReturnType<typeof useScanControls>;
  manageSettings: Capability;
  triggerScan: Capability;
}): ReactNode {
  const { resource, scan, manageSettings, triggerScan } = options;
  const disabled = !resource.known || !manageSettings.allowed || !!resource.savingKey;
  const refuses = (does: string) => capabilityFor(manageSettings.role, "manage_settings", does);

  return (
    <Card title="Scan behavior" subtitle="Agent polling and scan frequency">
      <div className="space-y-3">
        <div className="flex items-start justify-between gap-4 py-2">
          <div className="min-w-0 flex-1"><div className="text-sm font-medium text-text-primary">Periodic scan interval</div><div className="text-xs text-text-secondary mt-1 leading-relaxed">Full filesystem trivy scan runs every 6 hours by default. Heartbeat every ~30 seconds.</div></div>
          <Chip color="accent" variant="soft" size="sm" className="shrink-0">6h (built-in)</Chip>
        </div>
        <div className="flex flex-col gap-3 py-2 border-t border-[var(--border-default)] sm:flex-row sm:items-start sm:justify-between sm:gap-4">
          <div className="min-w-0 flex-1">
            <div className="text-sm font-medium text-text-primary">Server-side scan scheduler</div>
            <div className="text-xs text-text-secondary mt-1 leading-relaxed">Additionally requests scans from the server (honored by every online agent) for devices no scan_freq policy covers. Policy crons (Policies page) always win.</div>
            <div className="flex items-center gap-2 mt-2 flex-wrap">
              <span className="text-2xs font-mono uppercase tracking-wide text-text-muted">group</span>
              <Input
                value={resource.known ? resource.groupDraft ?? resource.settings.default_scan_group ?? "*" : ""}
                aria-label="Default scan scheduler group ('*' for all)"
                className="max-w-40 mono text-xs"
                placeholder="*"
                disabled={disabled}
                title={!manageSettings.allowed ? manageSettings.reason : resource.readOnlyReason}
                onChange={(event) => resource.setGroupDraft(String((event.target as HTMLInputElement).value || ""))}
                onBlur={(event) => {
                  if (!manageSettings.allowed || !resource.known) return;
                  const value = String((event.target as HTMLInputElement).value || "*").trim() || "*";
                  if (value === (resource.settings.default_scan_group || "")) { resource.setGroupDraft(null); return; }
                  void resource.mutateSetting("default_scan_group", value, resource.writerFor("default_scan_group"));
                }}
              />
              {!manageSettings.allowed && <span className="text-2xs text-text-muted">{manageSettings.reason}.</span>}
              {!resource.known && manageSettings.allowed && <span className="text-2xs text-text-muted">{resource.readOnlyReason}</span>}
            </div>
          </div>
          <div className="flex gap-1 shrink-0">
            {[["Off", "0"], ["Daily", "24"], ["Weekly", "168"]].map(([label, value]) => (
              <span key={value} className="inline-flex items-center">
                <HeroButton
                  size="sm"
                  aria-label={`Scan frequency: ${label}`}
                  variant={resource.known && (resource.settings.scan_frequency_hours || "0") === value ? "primary" : "secondary"}
                  isDisabled={disabled}
                  onPress={() => resource.mutateSetting("scan_frequency_hours", value, resource.writerFor("scan_frequency_hours"))}
                >{label}</HeroButton>
                {!manageSettings.allowed ? unavailableReason(
                  `Scan frequency: ${label}`,
                  reasonText(`Scan frequency: ${label}`, refuses(`sets how often every enrolled host runs a vulnerability scan — ${label === "Off" ? "never" : label === "Daily" ? "once a day" : "once a week"}`)),
                ) : null}
              </span>
            ))}
          </div>
        </div>
        <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
          <div className="min-w-0 flex-1">
            <div className="text-sm font-medium text-text-primary">On-demand scan</div>
            <div className="text-xs text-text-secondary mt-1 leading-relaxed">Trigger immediately via API or CLI. Agent picks up <span className="mono">run_scan</span> on next heartbeat.</div>
            {!triggerScan.allowed && <div className="text-2xs text-text-muted mt-1">{triggerScan.reason}.</div>}
          </div>
          {triggerScan.allowed ? (
            <Button variant="secondary" onClick={scan.triggerAll}>{scan.triggerArmed ? <><Check size={14} className="shrink-0" />Confirm fleet scan</> : <><Radar size={14} className="shrink-0" />Trigger all</>}</Button>
          ) : unavailableAction({ label: "Trigger all", reason: triggerScan, icon: <Radar size={14} className="shrink-0" /> })}
        </div>
      </div>
    </Card>
  );
}
