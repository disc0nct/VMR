import { useEffect, useRef, useState } from "react";
import { fetchApi, API_CONTRACT_ERROR_CODE } from "../components/api";
import type { SettingsResource } from "./settings-resource";

export function useTrivySettings(input: { resource: SettingsResource; needs: string }) {
  const { resource, needs } = input;
  const [trivy, setTrivy] = useState<any | null>(null);
  const [trivyLoading, setTrivyLoading] = useState(true);
  const [trivyRead, setTrivyRead] = useState<"loading" | "ok" | "failed">("loading");
  const [trivyChecking, setTrivyChecking] = useState(false);
  const [trivyCheckResult, setTrivyCheckResult] = useState("");
  const [trivyInstall, setTrivyInstall] = useState<any | null>(null);
  const [trivyInstalling, setTrivyInstalling] = useState(false);
  const installPollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  function stopInstallPoll() {
    if (installPollRef.current !== null) {
      clearInterval(installPollRef.current);
      installPollRef.current = null;
    }
  }
  useEffect(() => () => stopInstallPoll(), []);

  function loadTrivy() {
    setTrivyLoading(true);
    return fetchApi("/settings/trivy")
      .then((body) => {
        if (!body || typeof body.autoUpdateEngine !== "boolean" || typeof body.autoUpdateDb !== "boolean") {
          const error: any = new Error("The trivy read did not carry autoUpdateEngine/autoUpdateDb booleans.");
          error.code = API_CONTRACT_ERROR_CODE;
          throw error;
        }
        setTrivy(body);
        setTrivyRead("ok");
      })
      .catch(() => { setTrivy(null); setTrivyRead("failed"); })
      .finally(() => setTrivyLoading(false));
  }

  async function readInstallStatus(): Promise<any | null> {
    try {
      const status = await fetchApi("/settings/trivy/install/status");
      setTrivyInstall(status);
      return status as any;
    } catch {
      return null;
    }
  }

  useEffect(() => {
    void loadTrivy();
    void readInstallStatus();
  }, []);

  async function checkTrivyUpdates() {
    setTrivyChecking(true);
    setTrivyCheckResult("");
    try {
      const body = await fetchApi("/settings/trivy/check", { method: "POST", json: {} });
      const engine = body.engine || {};
      if (engine.error) setTrivyCheckResult(`Engine check failed: ${engine.error}`);
      else if (engine.updateAvailable) setTrivyCheckResult(`New engine version ${engine.latest} available. Review it, then install it below.`);
      else setTrivyCheckResult(`Engine up to date (${engine.staged}) · DB ${body.db?.ok ? "re-synced" : body.db?.skipped || body.db?.error || "current"}.`);
      void loadTrivy();
    } catch (error: any) {
      setTrivyCheckResult(error?.status === 403 ? `Requires ${needs} permissions.` : error?.status ? `Check failed (${error.status})${error.message ? `: ${error.message}` : ""}` : "Network error — cannot reach API (is backend on :3001?)");
    }
    setTrivyChecking(false);
    setTimeout(() => setTrivyCheckResult(""), 12000);
  }

  async function installTrivyUpdate() {
    const version = trivy?.latest;
    if (!version) {
      setTrivyCheckResult("No update version known - run a check first.");
      return;
    }
    setTrivyInstalling(true);
    setTrivyCheckResult("");
    try {
      await fetchApi("/settings/trivy/install", { method: "POST", json: { version } });
      setTrivyCheckResult(`Installing trivy ${version}. This downloads about 500 MB; agents keep using the staged engine until it is replaced.`);
      await readInstallStatus();
      stopInstallPoll();
      installPollRef.current = setInterval(async () => {
        const status = await readInstallStatus();
        if (!status || status.state === "running") return;
        stopInstallPoll();
        setTrivyInstalling(false);
        void loadTrivy();
        if (status.state === "done") {
          setTrivyCheckResult(`Installed trivy ${version}. ${status.result?.db?.ok ? "The DB seed was refreshed too." : `The DB seed was NOT refreshed (${status.result?.db?.error || "unknown"}).`}`);
        } else if (status.state === "declined") {
          setTrivyCheckResult(status.progress?.message || "Install declined.");
        } else {
          setTrivyCheckResult(status.progress?.message || `Install of trivy ${version} failed.`);
        }
      }, 900);
    } catch (error: any) {
      setTrivyInstalling(false);
      setTrivyCheckResult(error?.status === 403 ? `Requires ${needs} permissions.` : error?.message ? `Install not started: ${error.message}` : "Could not reach the server to start the install.");
    }
  }

  function toggleEngine() {
    void resource.toggleSetting("trivy_auto_update_engine", trivyRead === "ok" ? trivy?.autoUpdateEngine === true : null, (value) => setTrivy((prev: any) => ({ ...prev, autoUpdateEngine: value === "true" })));
  }
  function toggleDb() {
    void resource.toggleSetting("trivy_auto_update_db", trivyRead === "ok" ? trivy?.autoUpdateDb === true : null, (value) => setTrivy((prev: any) => ({ ...prev, autoUpdateDb: value === "true" })));
  }

  return {
    trivy, setTrivy, trivyLoading, trivyRead, trivyChecking, trivyCheckResult,
    trivyInstall, trivyInstalling, loadTrivy, checkTrivyUpdates, installTrivyUpdate,
    toggleEngine, toggleDb,
  };
}
