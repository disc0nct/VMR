import { useState } from "react";
import { fetchApi } from "../components/api";
import { actionResultFromError } from "./action-result";
import type { SettingsResource } from "./settings-resource";
import type { Capability } from "../components/rbac";

export function useScanControls(input: {
  resource: SettingsResource;
  preview: Capability;
  trigger: Capability;
}) {
  const { resource, preview: previewCapability, trigger: triggerCapability } = input;
  const [triggerArmed, setTriggerArmed] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [preview, setPreview] = useState<any | null>(null);
  const [previewError, setPreviewError] = useState("");

  async function loadPreview() {
    if (!previewCapability.allowed) {
      resource.report({ ok: false, status: "danger", code: "FORBIDDEN", message: `Auto-remediation preview ${previewCapability.reason}.` });
      return;
    }
    setPreviewLoading(true);
    setPreviewError("");
    try {
      setPreview(await fetchApi("/remediations/preview", { method: "POST", json: {} }));
    } catch (error: any) {
      setPreviewError(error?.status ? error.message || `Preview failed (${error.status})` : "Network error — cannot reach API (is backend on :3001?)");
    }
    setPreviewLoading(false);
  }

  async function triggerAll() {
    if (!triggerCapability.allowed) {
      resource.report({ ok: false, status: "danger", code: "FORBIDDEN", message: `Fleet scan ${triggerCapability.reason}.` });
      setTriggerArmed(false);
      return;
    }
    if (!triggerArmed) {
      setTriggerArmed(true);
      resource.report({ ok: true, status: "success", message: "Click again to confirm a scan of the whole fleet" });
      setTimeout(() => { setTriggerArmed(false); resource.setNotice(null); }, 6000);
      return;
    }
    setTriggerArmed(false);
    try {
      const body = await fetchApi("/scans/trigger", { method: "POST", json: { confirmAll: true } });
      resource.report({ ok: true, status: "success", message: body.message && body.message !== "Triggered" ? body.message : "Fleet scan requested — agents pick it up on their next heartbeat." });
    } catch (error: any) {
      const result = actionResultFromError(error, typeof error?.code === "string" ? error.code : "INTERNAL");
      resource.report({ ...result, message: error?.status === 401 || error?.status === 403 ? `You need ${triggerCapability.needs} permissions or higher to trigger scans.` : result.message });
    }
  }

  return { triggerArmed, previewLoading, preview, previewError, loadPreview, triggerAll };
}
