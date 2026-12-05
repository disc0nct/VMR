import type { ReactNode } from "react";
import { AlertDialog, Input, Tooltip } from "@heroui/react";
import { Check, RotateCcw, Trash2 } from "lucide-react";
import { Button, Card } from "../ui";
import { capabilityFor, type Capability } from "../rbac";
import { unavailableAction } from "../../lib/unavailable-action";
import type { useSettingsDanger } from "../../lib/settings-danger";

export function renderDangerSection(options: { manageSettings: Capability; danger: ReturnType<typeof useSettingsDanger> }): ReactNode {
  const { manageSettings, danger } = options;
  const refuses = (does: string) => capabilityFor(manageSettings.role, "manage_settings", does);
  return (
    <div id="danger" className="scroll-mt-4 space-y-5">
      <Card title="Danger zone" subtitle="Irreversible actions — proceed with care" className="border-danger/40">
        <div className="space-y-3">
          <div className="flex items-start justify-between gap-4 py-2">
            <div><div className="text-sm font-medium text-text-primary">Reset dashboard layout</div><div className="text-xs text-text-secondary mt-1 leading-relaxed">Clears the saved widget order/hidden state (<span className="mono">vmr-dash-layout</span> in localStorage) and restores the default dashboard.</div></div>
            <Button variant="secondary" onPress={() => danger.openDanger("layout")}><RotateCcw size={14} className="shrink-0" />Reset layout</Button>
          </div>
          <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
            <div className="min-w-0 flex-1">
              <div className="text-sm font-medium text-text-primary">Reset settings to defaults</div>
              <div className="text-xs text-text-secondary mt-1 leading-relaxed">Resets the keys this page manages (<span className="mono">auto_remediation_enabled=false</span>, <span className="mono">auto_verify_remediation=true</span>, <span className="mono">package_mirror_retain_server=true</span>) — other settings keys are untouched. Requires the {manageSettings.needs} role.</div>
              {!manageSettings.allowed && <div className="text-xs text-amber-600 dark:text-amber-400 mt-1">{manageSettings.reason}.</div>}
            </div>
            {manageSettings.allowed ? <Tooltip><Button variant="secondary" onPress={() => danger.openDanger("settings")}><RotateCcw size={14} className="shrink-0" />Reset settings</Button><Tooltip.Content>Reset auto_remediation_enabled to false</Tooltip.Content></Tooltip>
              : unavailableAction({ label: "Reset settings", reason: refuses("turns auto-remediation and auto-verify back to their defaults on every host"), icon: <RotateCcw size={14} className="shrink-0" /> })}
          </div>
          <div className="flex items-start justify-between gap-4 py-2 border-t border-[var(--border-default)]">
            <div><div className="text-sm font-semibold text-danger">Reset database (fleet data)</div><div className="text-xs text-text-secondary mt-1 leading-relaxed">Permanently deletes all devices, findings, tasks and scans. Cannot be undone.</div>{!manageSettings.allowed && <div className="text-xs text-amber-600 dark:text-amber-400 mt-1">{manageSettings.reason}.</div>}</div>
            {manageSettings.allowed ? <Tooltip><Button variant="danger" onPress={() => danger.openDanger("fleet")}><Trash2 size={14} className="shrink-0" />Reset fleet data</Button><Tooltip.Content>Permanently delete all fleet data</Tooltip.Content></Tooltip>
              : unavailableAction({ label: "Reset fleet data", reason: refuses("permanently deletes every device, finding, task and scan in the console"), variant: "danger", icon: <Trash2 size={14} className="shrink-0" /> })}
          </div>
        </div>
      </Card>
    </div>
  );
}

export function renderSettingsDangerDialog(danger: ReturnType<typeof useSettingsDanger>): ReactNode {
  return (
    <AlertDialog.Backdrop isOpen={!!danger.dangerModal} onOpenChange={(open) => { if (!open) danger.setDangerModal(null); }} isDismissable={false}>
      <AlertDialog.Container>
        <AlertDialog.Dialog aria-label="Danger zone confirmation" className="max-w-md">
          <AlertDialog.Header className="items-center text-center">
            <AlertDialog.Icon status="danger" />
            <AlertDialog.Heading>{danger.dangerModal === "layout" && "Reset dashboard layout?"}{danger.dangerModal === "settings" && "Reset settings to defaults?"}{danger.dangerModal === "fleet" && "Reset database (fleet data)?"}</AlertDialog.Heading>
          </AlertDialog.Header>
          <AlertDialog.Body>
            {danger.dangerModal === "layout" && <div className="text-xs text-text-secondary">This clears <span className="mono">vmr-dash-layout</span> from this browser and restores the default widget order. No server data is affected.</div>}
            {danger.dangerModal === "settings" && <div className="text-xs text-text-secondary">This sets known settings back to defaults: <span className="mono">auto_remediation_enabled=false</span>, <span className="mono">auto_verify_remediation=true</span>, <span className="mono">package_mirror_retain_server=true</span>. Agents stop auto-patching until re-enabled.</div>}
            {danger.dangerModal === "fleet" && (
              <div className="space-y-3">
                <div className="text-xs text-text-secondary">This <span className="font-semibold text-danger">permanently deletes all fleet data</span>: devices, findings, remediation tasks and scans. Audit history may be preserved by the backend. <span className="font-medium">This cannot be undone.</span></div>
                <div className="text-xs text-text-secondary">Enrolled agents detect the wipe and re-enroll automatically <span className="font-medium">while their install token is still valid (15 min)</span> — older agents must be reinstalled with a fresh token from the Devices page.</div>
                <Input value={danger.resetConfirm} onChange={(event) => danger.setResetConfirm(event.target.value)} placeholder="Type RESET to confirm" className="w-full bg-[var(--bg-input)] border border-danger/50 rounded-md px-3 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted" />
                {danger.resetResult && <div className="text-xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2 text-text-secondary break-all">{danger.resetResult}</div>}
              </div>
            )}
          </AlertDialog.Body>
          <AlertDialog.Footer>
            <Button variant="secondary" onPress={() => danger.setDangerModal(null)}>Cancel</Button>
            {danger.dangerModal === "fleet"
              ? <Button variant="danger" loading={danger.resetBusy} disabled={danger.resetConfirm !== "RESET"} onPress={danger.confirmDanger}><Trash2 size={14} className="shrink-0" />Delete fleet data</Button>
              : <Button variant="danger" loading={danger.resetBusy} onPress={danger.confirmDanger}><Check size={14} className="shrink-0" />Confirm</Button>}
          </AlertDialog.Footer>
        </AlertDialog.Dialog>
      </AlertDialog.Container>
    </AlertDialog.Backdrop>
  );
}
