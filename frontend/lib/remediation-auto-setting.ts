import { useCallback, useState } from "react";
import { fetchApi } from "../components/api";

export function useAutoRemediationSetting(input: { canAutoRem: boolean; role: string | null | undefined }) {
  const { canAutoRem, role } = input;
  const [autoRem, setAutoRem] = useState(false);
  const [autoRemLoading, setAutoRemLoading] = useState(true);
  const [autoRemMsg, setAutoRemMsg] = useState("");

  const sync = useCallback(async () => {
    try {
      const body = await fetchApi("/settings");
      setAutoRem(body.settings?.auto_remediation_enabled === "true");
    } catch {}
    setAutoRemLoading(false);
  }, []);

  async function toggleAutoRem() {
    if (!canAutoRem) {
      setAutoRemMsg(`You need SuperAdmin permissions to change auto-remediation — you are signed in as ${role || "not signed in"}.`);
      setTimeout(() => setAutoRemMsg(""), 6000);
      return;
    }
    const next = !autoRem;
    setAutoRem(next);
    try {
      await fetchApi("/settings", { method: "PUT", json: { key: "auto_remediation_enabled", value: next ? "true" : "false" } });
      setAutoRemMsg(next
        ? "Auto-remediation is now ON — vulnerable packages will be patched automatically after each scan."
        : "Auto-remediation is now OFF — agents will no longer patch automatically.");
    } catch (error: any) {
      setAutoRem(!next);
      setAutoRemMsg(error?.status === 401 || error?.status === 403
        ? "You need SuperAdmin permissions to change auto-remediation."
        : error?.status ? `Couldn't update auto-remediation (${error.status})${error.message ? `: ${String(error.message).slice(0, 80)}` : ""}.`
          : "Network error — cannot reach API (is backend on :3001?)");
    }
    setTimeout(() => setAutoRemMsg(""), 6000);
  }

  return { autoRem, autoRemLoading, autoRemMsg, sync, toggleAutoRem };
}
