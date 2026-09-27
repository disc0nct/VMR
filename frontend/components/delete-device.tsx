"use client";
import { useState } from "react";
import { Check, Trash2 } from "lucide-react";
import { AlertDialog, Tooltip } from "@heroui/react";
import { Button } from "./ui";
import { fetchApi } from "./api";


/**
 * DeleteDeviceButton — remove a device. When the agent is online the server
 * dispatches a signed `uninstall_agent` command first (device row disappears
 * once the agent confirms); offline devices are deleted immediately.
 */
export function DeleteDeviceButton({
  deviceId,
  hostname,
  online,
  findingCount,
  compact,
  onDeleted,
}: {
  deviceId: string;
  hostname: string;
  online?: boolean;
  findingCount?: number;
  compact?: boolean;
  onDeleted?: (res: { status: string; taskId?: string }) => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [done, setDone] = useState<{ status: string; taskId?: string } | null>(null);

  async function doDelete(force: boolean) {
    setBusy(true);
    setMsg("");
    try {
      const j = await fetchApi(`/devices/${encodeURIComponent(deviceId)}${force ? "?force=true" : ""}`, {
        method: "DELETE",
      });
      setDone({ status: j.status, taskId: j.taskId });
      onDeleted?.({ status: j.status, taskId: j.taskId });
      if (j.status === "deleted") setOpen(false);
    } catch (e: any) {
      setMsg(e?.status ? (e.message || `Delete failed (${e.status})`) : "Network error");
    }
    setBusy(false);
  }

  return (
    <>
      {/* FE-010, rule 1: an ENABLED control goes STRAIGHT under <Tooltip>.
          HeroUI publishes the trigger props through FocusableProvider and the
          RAC button consumes them via useFocusable, so the explanation still
          opens on focus with ONE stop. This was `Tooltip.Trigger > Button`, and
          HeroUI's Trigger renders its OWN div role="button" with a tabIndex —
          a phantom stop wrapped around the real button, announced as a button,
          activating nothing. It also restated the name the control already
          carried, so the reason is now the CONSEQUENCE: what removing the
          device does, which is the thing a confirm dialog is about to explain
          in full. */}
      <Tooltip>
        <Button variant="ghost" isIconOnly={compact} aria-label={compact ? `Remove ${hostname}` : undefined} onClick={() => { setOpen(true); setMsg(""); setDone(null); }}>
          {compact ? <Trash2 size={14} className="shrink-0" /> : <><Trash2 size={14} className="shrink-0" />Remove device</>}
        </Button>
        <Tooltip.Content>{online
          ? `Orders ${hostname}'s agent to uninstall itself, then deletes the device${findingCount ? ` and its ${findingCount} finding${findingCount === 1 ? "" : "s"}` : ""}`
          : `Deletes ${hostname} now${findingCount ? ` and its ${findingCount} finding${findingCount === 1 ? "" : "s"}` : ""} — an offline agent that returns re-enrolls as a new device`}</Tooltip.Content>
      </Tooltip>
      <AlertDialog.Backdrop isOpen={open} onOpenChange={(o) => { if (!busy) setOpen(o); }} isDismissable={!busy}>
        <AlertDialog.Container>
          <AlertDialog.Dialog aria-label="Remove device" className="max-w-md vmr-confirm-center">
            {done?.status === "uninstall_pending" ? (
              <>
                <AlertDialog.Header className="items-center text-center">
                  <AlertDialog.Icon status="success" />
                  <AlertDialog.Heading>Uninstall command sent</AlertDialog.Heading>
                </AlertDialog.Header>
                <AlertDialog.Body>
                  <div className="text-xs text-text-secondary space-y-2">
                    <p>The agent on <span className="mono text-text-primary">{hostname}</span> was ordered to uninstall itself.</p>
                    <p>The device{findingCount ? ` and its ${findingCount} finding${findingCount === 1 ? "" : "s"}` : ""} will disappear automatically once the agent confirms it uninstalled itself (usually within a minute).</p>
                    {done.taskId && <p className="mono text-2xs text-text-muted">task {done.taskId}</p>}
                  </div>
                </AlertDialog.Body>
                <AlertDialog.Footer>
                  <Button variant="primary" onPress={() => setOpen(false)}><Check size={14} className="shrink-0" />Done</Button>
                </AlertDialog.Footer>
              </>
            ) : (
              <>
                <AlertDialog.Header className="items-center text-center">
                  <AlertDialog.Icon status="danger" />
                  <AlertDialog.Heading>Remove {hostname}?</AlertDialog.Heading>
                </AlertDialog.Header>
                <AlertDialog.Body>
                  <div className="text-xs text-text-secondary space-y-2">
                    {online ? (
                      <p>Agent is <span className="text-teal-600 dark:text-teal-400 font-medium">ONLINE</span> — it will be ordered to <span className="text-text-primary font-medium">uninstall itself</span> (service removed, files wiped), then the device{findingCount ? ` and its ${findingCount} finding${findingCount === 1 ? "" : "s"}` : ""} is deleted.</p>
                    ) : (
                      <p>Agent is <span className="text-vermilion font-medium">OFFLINE</span> — the device{findingCount ? ` and its ${findingCount} finding${findingCount === 1 ? "" : "s"}` : ""} will be deleted now. If the agent ever comes back it re-enrolls as a new device.</p>
                    )}
                    <p className="mono text-2xs text-text-muted">Audit: device.deleted will be written with hash-chain</p>
                    {msg && <div className="text-xs text-vermilion">{msg}</div>}
                  </div>
                </AlertDialog.Body>
                <AlertDialog.Footer>
                  {online && (
                    /* Same composition as the trigger above: the real control
                       straight under <Tooltip>, one focus stop. The name is
                       explicit because this is the DESTRUCTIVE sibling of a
                       button that says the same words — "Delete now without
                       waiting for the agent" said WHAT it does but not WHAT it
                       costs, and the two sit next to each other in a dialog. */
                    <Tooltip>
                      <Button variant="secondary" loading={busy} aria-label={`Force delete ${hostname} now without waiting for its agent`} onPress={() => doDelete(true)}>
                        <Trash2 size={14} className="shrink-0" />Force delete now
                      </Button>
                      <Tooltip.Content>{`Deletes ${hostname}${findingCount ? ` and its ${findingCount} finding${findingCount === 1 ? "" : "s"}` : ""} immediately, while its agent is still installed — the agent's own uninstall never runs, so it will re-enroll on its next check-in`}</Tooltip.Content>
                    </Tooltip>
                  )}
                  <Button variant="secondary" onPress={() => setOpen(false)} disabled={busy}>Cancel</Button>
                  <Button variant="danger" loading={busy} onPress={() => doDelete(false)}>
                    <Trash2 size={14} className="shrink-0" />{online ? "Uninstall + remove" : "Remove device"}
                  </Button>
                </AlertDialog.Footer>
              </>
            )}
          </AlertDialog.Dialog>
        </AlertDialog.Container>
      </AlertDialog.Backdrop>
    </>
  );
}
