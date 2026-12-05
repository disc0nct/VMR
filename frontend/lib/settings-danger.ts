import { useState } from "react";
import { fetchRaw } from "../components/api";
import { labelFor, type SettingsResource } from "./settings-resource";

export function useSettingsDanger(input: { resource: SettingsResource; allowed: boolean; needs: string }) {
  const { resource, allowed, needs } = input;
  const [dangerModal, setDangerModal] = useState<null | "layout" | "settings" | "fleet">(null);
  const [resetConfirm, setResetConfirm] = useState("");
  const [resetResult, setResetResult] = useState("");
  const [resetBusy, setResetBusy] = useState(false);

  function openDanger(kind: "layout" | "settings" | "fleet") {
    setDangerModal(kind);
    setResetConfirm("");
    setResetResult("");
  }

  async function confirmDanger() {
    if (dangerModal === "layout") {
      try { localStorage.removeItem("vmr-dash-layout"); } catch {}
      resource.report({ ok: true, status: "success", message: "Dashboard layout reset to defaults" });
      setDangerModal(null);
      return;
    }
    if (dangerModal === "settings") {
      if (!allowed) return;
      setResetBusy(true);
      const outcome = await resource.resetSettings();
      setResetBusy(false);
      setDangerModal(null);
      if (outcome.failure) {
        resource.report({
          ...outcome.failure,
          message: `Settings were only PARTIALLY reset — ${outcome.applied.length} of ${outcome.total} applied (${outcome.applied.map(labelFor).join(", ") || "none"}). ${outcome.failure.message} The switches above now show the server's values, not the pre-reset ones.`,
        });
      } else {
        resource.report({ ok: true, status: "success", message: "Settings were reset to defaults — auto-remediation OFF, auto-verify ON, package retention ON." });
      }
      return;
    }
    if (dangerModal === "fleet") {
      if (!allowed) return;
      setResetBusy(true);
      try {
        const response = await fetchRaw("/settings/reset", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "fleet", confirm: "RESET" }),
        });
        if (response.status === 404) {
          setResetResult("Backend reset endpoint unavailable (update backend)");
        } else {
          const body = await response.json().catch(() => ({}));
          if (!response.ok) {
            const error = typeof body.error === "string" ? body.error : JSON.stringify(body.error).slice(0, 120);
            setResetResult(body.code === "REAUTH_REQUIRED"
              ? `Session too old for fleet reset — please re-login and retry: ${error}`
              : response.status === 401 || response.status === 403
                ? `Failed (${response.status}) — requires ${needs}: ${error}`
                : `Failed (${response.status}): ${error}`);
          } else {
            const deleted = body.deleted || {};
            setDangerModal(null);
            setResetConfirm("");
            setResetResult("");
            resource.report({ ok: true, status: "success", message: `All fleet data was deleted — devices: ${deleted.devices ?? "0"}, findings: ${deleted.findings ?? "0"}, tasks: ${deleted.tasks ?? "0"}, scans: ${deleted.scans ?? "0"}. Refresh the Devices and Findings pages to see the empty fleet.` });
          }
        }
      } catch (error: any) {
        setResetResult("Request failed: " + String(error).slice(0, 80));
      }
      setResetBusy(false);
    }
  }

  return { dangerModal, setDangerModal, resetConfirm, setResetConfirm, resetResult, resetBusy, openDanger, confirmDanger };
}
