import type { ReactNode } from "react";
import Link from "next/link";
import { Alert } from "@heroui/react";
import { Radar } from "lucide-react";
import { Button, Card } from "../ui";
import { Toggle } from "./toggle";
import { unavailableAction } from "../../lib/unavailable-action";
import type { SettingsResource } from "../../lib/settings-resource";
import type { useScanControls } from "../../lib/settings-scan-controls";
import type { Capability } from "../rbac";

export function renderAutomationSections(options: {
  resource: SettingsResource;
  scan: ReturnType<typeof useScanControls>;
  preview: Capability;
  manageSettings: Capability;
}): ReactNode {
  const { resource, scan, preview, manageSettings } = options;
  const disabled = !resource.known || !manageSettings.allowed || !!resource.savingKey;
  const reason = !manageSettings.allowed ? manageSettings.reason : resource.readOnlyReason;
  const previewState = scan.preview;

  return (
    <div id="automation" className="scroll-mt-4 space-y-5">
      <Card title="Remediation" subtitle="Controls automatic patching behavior">
        <Toggle
          k="auto_remediation_enabled"
          label="Auto-remediation"
          desc="When ON: every open finding above the policy risk threshold (new discoveries AND the existing backlog) gets a pkg_update task, auto-dispatched through maintenance-window/mutex/precheck gates, re-scanned and auto-verified. Requires an auto_remediate policy (riskThreshold, allowActions, requireApproval)."
          on={resource.known ? resource.autoRem : null}
          onToggle={() => resource.toggleSetting("auto_remediation_enabled", resource.known ? resource.autoRem : null, (value) => resource.setAutoRem(value === "true"))}
          disabled={disabled}
          reason={reason}
        />
        <Toggle
          k="auto_verify_remediation"
          label="Auto-verify after remediation"
          desc="When ON, a fresh scan is requested when a task succeeds, and the task is verified automatically once that inventory confirms the fix — no manual Verify click. OFF returns to the old flow: success waits for a manual Verify against whatever inventory exists."
          on={resource.known ? resource.autoVerify : null}
          onToggle={() => resource.toggleSetting("auto_verify_remediation", resource.known ? resource.autoVerify : null, (value) => resource.setAutoVerify(value === "true"))}
          disabled={disabled}
          reason={reason}
        />
        <div className="pt-2 flex items-center gap-2 flex-wrap">
          {preview.allowed ? (
            <Button variant="secondary" size="sm" loading={scan.previewLoading} onClick={scan.loadPreview}>Preview what would be created</Button>
          ) : unavailableAction({ label: "Preview what would be created", reason: preview, icon: <Radar size={14} className="shrink-0" /> })}
          {!preview.allowed && <span className="text-2xs text-text-muted">{preview.reason}</span>}
          {previewState && <span className="text-xs text-text-muted">{previewState.breaker?.tripped ? "Circuit breaker is OPEN — nothing will be created." : previewState.globalEnabled ? "Simulated — nothing was created." : "Auto-remediation is currently OFF."}</span>}
        </div>
        {scan.previewError && <Alert status="danger"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{scan.previewError}</Alert.Description></Alert.Content></Alert>}
        {previewState && (
          <div className="rounded border border-[var(--border-default)] bg-[var(--bg-code)]/50 p-3 space-y-1.5">
            <div className="text-xs">
              <span className="text-text-secondary">Would create </span><span className="font-semibold text-text-primary">{previewState.wouldCreate?.length ?? 0}</span><span className="text-text-secondary"> task(s)</span>
              {(previewState.wouldCreate?.length ?? 0) > 0 && <span className="text-text-muted"> — {previewState.wouldCreate.slice(0, 5).map((entry: any) => `${entry.cve} on ${entry.hostname} (risk ${entry.risk})`).join(", ")}{previewState.wouldCreate.length > 5 ? `, +${previewState.wouldCreate.length - 5} more` : ""}</span>}
            </div>
            <div className="text-xs">
              <span className="text-text-secondary">Blocked </span><span className="font-semibold text-text-primary">{previewState.blocked?.length ?? 0}</span>
              {(previewState.blocked?.length ?? 0) > 0 && <span className="text-text-muted"> — {previewState.blocked.slice(0, 5).map((entry: any) => `${entry.cve} on ${entry.hostname}: ${entry.reason}`).join(", ")}{previewState.blocked.length > 5 ? `, +${previewState.blocked.length - 5} more` : ""}</span>}
            </div>
          </div>
        )}
        <div className="pt-3 mt-1 border-t border-[var(--border-default)] space-y-2">
          <div className="text-xs text-text-secondary leading-relaxed"><span className="font-medium text-text-primary">Approval governance</span> — the auto-remediate policy decides the risk threshold and whether KEV findings need two approvers. Configure it in <Link href="/policies" className="text-accent underline">Policies</Link>.</div>
          <div className="text-xs text-text-secondary leading-relaxed"><span className="font-medium text-text-primary">Safe retries</span> — task creation is idempotent, so duplicate requests can never double-patch a host.</div>
        </div>
      </Card>
      <Card title="Approval Governance" subtitle="Extra sign-off for high-risk findings">
        <div className="space-y-1">
          <Toggle
            k="kev_two_approvals"
            label="KEV requires two approvals"
            desc="When ON, exploited vulnerabilities (KEV) need a second, different approver before dispatch — a second pair of eyes on the riskiest changes. When unset, the auto-remediate policy decides."
            on={resource.known ? resource.settings.kev_two_approvals === "true" : null}
            onToggle={() => resource.toggleSetting("kev_two_approvals", resource.known ? resource.settings.kev_two_approvals === "true" : null, (value) => resource.setSettings((prev) => ({ ...prev, kev_two_approvals: value })))}
            disabled={disabled}
            reason={reason}
          />
          <Toggle
            k="maintenance_windows"
            label="Maintenance windows"
            desc="Tasks only run inside the scheduled window for each device group (with holiday blackouts), so patches never land mid-business-day. Scheduling with force:true remains the explicit break-glass override."
            on={resource.known ? resource.settings.maintenance_windows !== "false" : null}
            onToggle={() => resource.toggleSetting("maintenance_windows", resource.known ? resource.settings.maintenance_windows !== "false" : null, (value) => resource.setSettings((prev) => ({ ...prev, maintenance_windows: value })))}
            disabled={disabled}
            reason={reason}
          />
        </div>
        <div className="pt-2 text-xs text-text-secondary leading-relaxed">See <Link href="/policies" className="text-accent underline">Policies</Link> to change these.</div>
      </Card>
    </div>
  );
}
