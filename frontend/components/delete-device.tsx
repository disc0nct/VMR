"use client";
import { useState } from "react";
import { Check, Trash2 } from "lucide-react";
import { AlertDialog, Tooltip } from "@heroui/react";
import { Button } from "./ui";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

function token(): string | null {
  return typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
}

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
      const t = token();
      const res = await fetch(`${API}/devices/${encodeURIComponent(deviceId)}${force ? "?force=true" : ""}`, {
        method: "DELETE",
        headers: t ? { Authorization: `Bearer ${t}` } : {},
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setMsg(j.error || `Delete failed (${res.status})`);
      } else {
        setDone({ status: j.status, taskId: j.taskId });
        onDeleted?.({ status: j.status, taskId: j.taskId });
        if (j.status === "deleted") setOpen(false);
      }
    } catch {
      setMsg("Network error");
    }
    setBusy(false);
  }

  return (
    <>
      <Tooltip>
        <Tooltip.Trigger>
          <Button variant="ghost" isIconOnly={compact} aria-label={compact ? "Remove" : undefined} onClick={() => { setOpen(true); setMsg(""); setDone(null); }}>
            {compact ? <Trash2 size={14} className="shrink-0" /> : <><Trash2 size={14} className="shrink-0" />Remove device</>}
          </Button>
        </Tooltip.Trigger>
        <Tooltip.Content>Remove {hostname}</Tooltip.Content>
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
                    <Tooltip>
                      <Tooltip.Trigger>
                        <Button variant="secondary" loading={busy} onPress={() => doDelete(true)}>
                          <Trash2 size={14} className="shrink-0" />Force delete now
                        </Button>
                      </Tooltip.Trigger>
                      <Tooltip.Content>Delete now without waiting for the agent</Tooltip.Content>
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
