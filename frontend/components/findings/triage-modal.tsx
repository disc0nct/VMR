import type { ReactNode } from "react";
import { Alert, Button, Label, ListBox, Modal, Select, Spinner, TextArea, TextField } from "@heroui/react";
import { Check, EyeOff } from "lucide-react";
import { MIN_JUSTIFICATION_CHARS, triageSubmitDisabled } from "../../lib/findings-triage";
import { MITIGATION_CONTROL_TYPES } from "../../lib/finding-status";
import type { FindingsActionsModel } from "../../lib/findings-actions";

const labelClass = "block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1";

export function renderFindingsTriageModal(options: {
  actions: FindingsActionsModel;
  deviceNameById: Record<string, string>;
}): ReactNode {
  const { actions, deviceNameById } = options;
  const target = actions.triageTarget;
  const device = target?.hostname || target?.device?.hostname || (target?.deviceId ? deviceNameById[String(target.deviceId)] || String(target.deviceId).slice(-8) : "—");
  const mitigation = {
    controlType: actions.triageControlType,
    reference: actions.triageReference,
    notes: actions.triageNotes,
    expiresAt: actions.triageUntil || undefined,
  };
  const close = () => { actions.setTriageSiblings([]); actions.setTriageTarget(null); };

  return (
    <Modal.Backdrop isOpen={!!target} onOpenChange={(open) => { if (!open) close(); }}>
      <Modal.Container>
        <Modal.Dialog aria-label="Triage finding" className="sm:max-w-md">
          <Modal.CloseTrigger />
          <Modal.Header><Modal.Heading>Triage {target?.vulnerability?.cveId ?? "—"}</Modal.Heading></Modal.Header>
          <Modal.Body>
            <div className="text-xs text-text-secondary">Device {device} • risk {target?.riskScore} • {target?.vulnerability?.description?.slice(0, 80) ?? ""}</div>
            <Select value={actions.triageStatus} onChange={(value) => actions.setTriageStatus(value == null ? "triaged" : String(value))} placeholder="Select status">
              <Label className={labelClass}>Status</Label>
              <Select.Trigger><Select.Value /><Select.Indicator /></Select.Trigger>
              <Select.Popover><ListBox>
                <ListBox.Item id="triaged" textValue="triaged">Triaged<ListBox.ItemIndicator /></ListBox.Item>
                <ListBox.Item id="false_positive" textValue="false_positive">False positive (Analyst+)<ListBox.ItemIndicator /></ListBox.Item>
                <ListBox.Item id="risk_accepted" textValue="risk_accepted">Risk accepted (Operator+)<ListBox.ItemIndicator /></ListBox.Item>
                <ListBox.Item id="mitigated" textValue="mitigated">Mitigated — compensating control (Operator+)<ListBox.ItemIndicator /></ListBox.Item>
                <ListBox.Item id="dismissed" textValue="dismissed">Dismissed<ListBox.ItemIndicator /></ListBox.Item>
                <ListBox.Item id="open" textValue="open">Open<ListBox.ItemIndicator /></ListBox.Item>
                <ListBox.Item id="verified" textValue="verified">Verified<ListBox.ItemIndicator /></ListBox.Item>
              </ListBox></Select.Popover>
            </Select>
            {(actions.triageStatus === "dismissed" || actions.triageStatus === "risk_accepted") && (
              <TextField value={actions.triageReason} onChange={actions.setTriageReason}>
                <Label className={labelClass}>{actions.triageStatus === "dismissed" ? "Dismissed reason *" : "Justification *"}</Label>
                <TextArea rows={3} placeholder={actions.triageStatus === "dismissed" ? "false positive per vendor - required" : "compensating control / acceptance rationale - required"} className="mono text-xs" />
                <div className="mono text-2xs text-text-muted mt-1">{actions.triageReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
              </TextField>
            )}
            {actions.triageStatus === "mitigated" && (
              <div className="space-y-2">
                <label className="block"><span className={labelClass}>Control type *</span>
                  <select aria-label="Control type" value={actions.triageControlType} onChange={(event) => actions.setTriageControlType(event.target.value)} className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary">
                    {MITIGATION_CONTROL_TYPES.map((type) => <option key={type} value={type}>{type.replace(/_/g, " ")}</option>)}
                  </select>
                </label>
                <label className="block"><span className={labelClass}>Control reference *</span>
                  <input aria-label="Control reference" value={actions.triageReference} onChange={(event) => actions.setTriageReference(event.target.value)} placeholder="WAF rule id, change ticket, policy name" className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary" />
                </label>
                <label className="block"><span className={labelClass}>Notes</span>
                  <textarea aria-label="Control notes" rows={2} value={actions.triageNotes} onChange={(event) => actions.setTriageNotes(event.target.value)} placeholder="where the control applies, who owns it" className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary mono" />
                </label>
              </div>
            )}
            {(actions.triageStatus === "dismissed" || actions.triageStatus === "risk_accepted" || actions.triageStatus === "mitigated") && (
              <label className="block">
                <span className={labelClass}>{actions.triageStatus === "mitigated" ? "Review by (optional)" : "Expires (optional)"}</span>
                <input
                  type="date"
                  aria-label={actions.triageStatus === "mitigated" ? "Mitigation review date" : "Expiry date"}
                  value={actions.triageUntil}
                  min={new Date().toISOString().slice(0, 10)}
                  onChange={(event) => actions.setTriageUntil(event.target.value)}
                  className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary"
                />
                <span className="mono text-2xs text-text-muted mt-1 block">{actions.triageStatus === "mitigated" ? "Returns to Open when the control review date passes. Empty = no review date." : "Reopens automatically when the window closes. Empty = permanent decision."}</span>
              </label>
            )}
            {actions.triageMsg && (
              <Alert status={actions.triageMsg.includes("Requires") || actions.triageMsg.includes("required") ? "danger" : "success"}>
                <Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{actions.triageMsg}</Alert.Description></Alert.Content>
              </Alert>
            )}
            {actions.triageSiblings.length > 0 && (
              <div className="rounded-lg border border-accent/40 bg-accent-soft/20 p-2.5 space-y-2">
                <div className="text-xs text-text-secondary leading-relaxed">
                  <span className="font-medium text-text-primary">Package-level decision?</span> {actions.triageSiblings.length} more open finding{actions.triageSiblings.length === 1 ? "" : "s"} on this device share the same package
                  {actions.triageSiblings.slice(0, 3).map((sibling: any) => ` ${sibling.cve}`).join(",")}{actions.triageSiblings.length > 3 ? ` +${actions.triageSiblings.length - 3} more` : ""}. Each new CVE on a proven-FP package re-flags it - applying the same decision now saves analyst time.
                </div>
                <div className="flex gap-2">
                  <Button size="sm" variant="primary" isPending={actions.triageLoading} onPress={actions.applyTriageToSiblings}>Apply to all {actions.triageSiblings.length}</Button>
                  <Button size="sm" variant="ghost" onPress={() => { actions.setTriageSiblings([]); actions.setTriageTarget(null); actions.setTriageReason(""); actions.setTriageUntil(""); }}>Keep this one only</Button>
                </div>
              </div>
            )}
            <div className="mono text-2xs text-text-muted">Audit: finding.triage will be written with hash-chain</div>
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" size="sm" onPress={close}>Cancel</Button>
            <Button
              variant="primary"
              size="sm"
              isPending={actions.triageLoading}
              isDisabled={triageSubmitDisabled(actions.triageStatus, actions.triageReason, mitigation)}
              onPress={actions.triageSiblings.length > 0 ? actions.applyTriageToSiblings : actions.handleTriage}
            >
              {actions.triageLoading ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />{actions.triageSiblings.length > 0 ? "Applying" : "Confirm"}</span> : <><Check size={14} className="shrink-0" />{actions.triageSiblings.length > 0 ? "Apply to siblings" : "Confirm"}</>}
            </Button>
          </Modal.Footer>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}

export function renderFindingsBulkDismissModal(options: { actions: FindingsActionsModel; canApprove: boolean }): ReactNode {
  const { actions, canApprove } = options;
  return (
    <Modal.Backdrop isOpen={actions.bulkDismissOpen} onOpenChange={actions.setBulkDismissOpen}>
      <Modal.Container>
        <Modal.Dialog aria-label="Bulk dismiss findings" className="sm:max-w-md">
          <Modal.CloseTrigger />
          <Modal.Header><Modal.Heading>Dismiss {actions.checked.size} finding{actions.checked.size === 1 ? "" : "s"}</Modal.Heading></Modal.Header>
          <Modal.Body>
            <TextField value={actions.bulkReason} onChange={actions.setBulkReason}>
              <Label className={labelClass}>Why are these not real? (audited per finding) *</Label>
              <TextArea rows={3} placeholder="e.g. False positives on lab fleet, confirmed via rescan" className="mono text-xs" />
              <div className={`text-2xs mono mt-1 ${actions.bulkReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{actions.bulkReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
            </TextField>
            <div className="mono text-2xs text-text-muted">Audit: finding.triage (dismissed) will be written per finding with hash-chain</div>
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" size="sm" onPress={() => actions.setBulkDismissOpen(false)}>Cancel</Button>
            <Button variant="primary" size="sm" isPending={actions.bulkBusy} isDisabled={actions.bulkReason.trim().length < MIN_JUSTIFICATION_CHARS || !canApprove} onPress={actions.confirmBulkDismiss}>
              {actions.bulkBusy ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />Dismiss {actions.checked.size}</span> : <><EyeOff size={14} className="shrink-0" />Dismiss {actions.checked.size}</>}
            </Button>
          </Modal.Footer>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
