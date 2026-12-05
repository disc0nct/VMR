import type { ReactNode } from "react";
import { AlertDialog, Input, Label, Modal, TextArea, TextField } from "@heroui/react";
import { Ban, Check, Trash2, X } from "lucide-react";
import { Button } from "../ui";
import { MIN_JUSTIFICATION_CHARS } from "../../lib/findings-triage";
import type { RemediationsActionsModel } from "../../lib/remediations-actions";

const labelClass = "block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1";

export function renderRemediationActionModals(actions: RemediationsActionsModel): ReactNode {
  return (
    <>
      <Modal.Backdrop isOpen={!!actions.rollbackTarget} onOpenChange={(open) => { if (!open) actions.setRollbackTarget(null); }}>
        <Modal.Container><Modal.Dialog aria-label="Rollback reason" className="sm:max-w-md">
          <Modal.CloseTrigger /><Modal.Header><Modal.Heading>Rollback {actions.rollbackTarget?.action?.replace(/_/g, " ") || "task"}</Modal.Heading></Modal.Header>
          <Modal.Body><TextField value={actions.rollbackReason} onChange={actions.setRollbackReason}><Label className={labelClass}>Reason (audited) *</Label><Input placeholder="operator rollback" className="mono text-xs" /></TextField></Modal.Body>
          <Modal.Footer><Button variant="secondary" onClick={() => actions.setRollbackTarget(null)}>Cancel</Button><Button variant="primary" loading={actions.busyId === actions.rollbackTarget?.id + "rollback"} onClick={actions.confirmRollback} disabled={!actions.rollbackReason.trim()}><Check size={14} className="shrink-0" />Confirm</Button></Modal.Footer>
        </Modal.Dialog></Modal.Container>
      </Modal.Backdrop>
      <Modal.Backdrop isOpen={!!actions.rejectTarget} onOpenChange={(open) => { if (!open) actions.setRejectTarget(null); }}>
        <Modal.Container><Modal.Dialog aria-label="Reject reason" className="sm:max-w-md">
          <Modal.CloseTrigger /><Modal.Header><Modal.Heading>Reject {actions.rejectTarget?.action?.replace(/_/g, " ") || "task"}</Modal.Heading></Modal.Header>
          <Modal.Body>
            <TextField value={actions.rejectReason} onChange={actions.setRejectReason}>
              <Label className={labelClass}>Why are you rejecting this? (audited) *</Label>
              <TextArea rows={3} placeholder="e.g. Superseded by change window CW-42, or wrong target host" className="mono text-xs resize-none" />
              <div className={`text-2xs mono mt-1 ${actions.rejectReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{actions.rejectReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
            </TextField>
          </Modal.Body>
          <Modal.Footer><Button variant="secondary" onClick={() => actions.setRejectTarget(null)}>Cancel</Button><Button variant="primary" loading={actions.busyId === actions.rejectTarget?.id + "reject"} onClick={actions.confirmReject} disabled={actions.rejectReason.trim().length < MIN_JUSTIFICATION_CHARS}><X size={14} className="shrink-0" />Reject task</Button></Modal.Footer>
        </Modal.Dialog></Modal.Container>
      </Modal.Backdrop>
      <Modal.Backdrop isOpen={!!actions.cancelTarget} onOpenChange={(open) => { if (!open) actions.setCancelTarget(null); }}>
        <Modal.Container><Modal.Dialog aria-label="Cancel reason" className="sm:max-w-md">
          <Modal.CloseTrigger /><Modal.Header><Modal.Heading>Cancel {actions.cancelTarget?.action?.replace(/_/g, " ") || "task"}</Modal.Heading></Modal.Header>
          <Modal.Body>
            <TextField value={actions.cancelReason} onChange={actions.setCancelReason}>
              <Label className={labelClass}>Why are you stopping this? (audited) *</Label>
              <TextArea rows={3} placeholder="e.g. Wrong maintenance window, superseded by CW-42" className="mono text-xs resize-none" />
              <div className={`text-2xs mono mt-1 ${actions.cancelReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{actions.cancelReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
            </TextField>
            <div className="text-2xs text-text-secondary mt-2">Queued work will not start. Work already executing on the host runs out — late results are kept for forensics but cannot flip this task. The finding goes back open.</div>
          </Modal.Body>
          <Modal.Footer><Button variant="secondary" onClick={() => actions.setCancelTarget(null)}>Keep task</Button><Button variant="primary" loading={actions.busyId === actions.cancelTarget?.id + "cancel"} onClick={actions.confirmCancel} disabled={actions.cancelReason.trim().length < MIN_JUSTIFICATION_CHARS}><Ban size={14} className="shrink-0" />Cancel task</Button></Modal.Footer>
        </Modal.Dialog></Modal.Container>
      </Modal.Backdrop>
      <Modal.Backdrop isOpen={actions.bulkRejectOpen} onOpenChange={actions.setBulkRejectOpen}>
        <Modal.Container><Modal.Dialog aria-label="Bulk reject reason" className="sm:max-w-md">
          <Modal.CloseTrigger /><Modal.Header><Modal.Heading>Reject {actions.selected.size} task{actions.selected.size === 1 ? "" : "s"}</Modal.Heading></Modal.Header>
          <Modal.Body>
            <TextField value={actions.rejectReason} onChange={actions.setRejectReason}>
              <Label className={labelClass}>Why are you rejecting these? (audited per task) *</Label>
              <TextArea rows={3} placeholder="e.g. Superseded by change window CW-42" className="mono text-xs resize-none" />
              <div className={`text-2xs mono mt-1 ${actions.rejectReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{actions.rejectReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
            </TextField>
          </Modal.Body>
          <Modal.Footer><Button variant="secondary" onClick={() => actions.setBulkRejectOpen(false)}>Cancel</Button><Button variant="primary" loading={actions.bulkBusy} onClick={actions.confirmBulkReject} disabled={actions.rejectReason.trim().length < MIN_JUSTIFICATION_CHARS}><X size={14} className="shrink-0" />Reject {actions.selected.size}</Button></Modal.Footer>
        </Modal.Dialog></Modal.Container>
      </Modal.Backdrop>
      <AlertDialog.Backdrop isOpen={actions.bulkDeleteOpen} onOpenChange={actions.setBulkDeleteOpen} isDismissable={false}>
        <AlertDialog.Container><AlertDialog.Dialog aria-label="Bulk delete confirm" className="sm:max-w-md">
          <AlertDialog.Header className="items-center text-center"><AlertDialog.Icon status="danger" /><AlertDialog.Heading>Delete {actions.selected.size} task{actions.selected.size === 1 ? "" : "s"}?</AlertDialog.Heading></AlertDialog.Header>
          <AlertDialog.Body><div className="text-xs text-text-secondary">Deleted tasks are removed from the queue (each deletion is audited). Live tasks — scheduled, dispatched, executing, or succeeded-awaiting-verify — are <span className="font-medium text-text-primary">refused individually</span>, never force-deleted.</div></AlertDialog.Body>
          <AlertDialog.Footer><Button variant="secondary" onPress={() => actions.setBulkDeleteOpen(false)}>Cancel</Button><Button variant="danger" loading={actions.bulkBusy} onPress={() => { actions.setBulkDeleteOpen(false); void actions.bulkAct("delete"); }}><Trash2 size={14} className="shrink-0" />Delete</Button></AlertDialog.Footer>
        </AlertDialog.Dialog></AlertDialog.Container>
      </AlertDialog.Backdrop>
    </>
  );
}
