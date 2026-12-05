import { useEffect, useRef, useState } from "react";
import { fetchApi } from "../components/api";

export const POSTURE_ROWS = [
  { kind: "lynis", name: "Lynis", desc: "Read-only Linux hardening audits (score + CIS-mapped findings), mirrored on this server", artifact: "agent/dist/posture/lynis-*.tar.gz" },
  { kind: "apotrope", name: "Apotrope", desc: "Read-only Windows hardening audits, 21H2+ only, mirrored on this server", artifact: "agent/dist/posture/apotrope.exe" },
] as const;

export function usePostureSettings(needs: string) {
  const [posture, setPosture] = useState<any | null>(null);
  const [postureChecking, setPostureChecking] = useState(false);
  const [postureInstall, setPostureInstall] = useState<any | null>(null);
  const [postureStarting, setPostureStarting] = useState<string | null>(null);
  const [postureResult, setPostureResult] = useState("");
  const posturePollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  function stopPosturePoll() {
    if (posturePollRef.current !== null) {
      clearInterval(posturePollRef.current);
      posturePollRef.current = null;
    }
  }
  useEffect(() => () => stopPosturePoll(), []);

  async function readPostureStatus(): Promise<any | null> {
    try {
      const status = await fetchApi("/settings/posture/install/status");
      setPostureInstall(status);
      return status as any;
    } catch {
      return null;
    }
  }

  async function loadPosture() {
    try { setPosture(await fetchApi("/settings/posture")); }
    catch { setPosture(null); }
  }

  useEffect(() => {
    void loadPosture();
    void readPostureStatus();
  }, []);

  async function checkPostureUpdates() {
    setPostureChecking(true);
    setPostureResult("");
    try {
      const body = await fetchApi("/settings/posture");
      setPosture(body);
      const parts = Object.values<any>(body.tools || {}).map((tool) =>
        tool.error ? `${tool.label}: could not reach upstream (${tool.error})`
          : tool.updateAvailable ? `${tool.label} ${tool.latest} available (staged ${tool.staged})`
            : `${tool.label} up to date (${tool.staged ?? "not mirrored"})`,
      );
      setPostureResult(parts.join(" · "));
    } catch (error: any) {
      setPostureResult(error?.status === 403 ? `Requires ${needs} permissions.` : error?.message ? `Check failed: ${error.message}` : "Could not reach the server to check for posture updates.");
    }
    setPostureChecking(false);
    setTimeout(() => setPostureResult(""), 15000);
  }

  async function installPostureTool(kind: string, version: string) {
    setPostureStarting(kind);
    setPostureResult("");
    try {
      await fetchApi("/settings/posture/install", { method: "POST", json: { tool: kind, version } });
      setPostureResult(`Installing ${version}. Agents keep using the staged copy until it is replaced.`);
      await readPostureStatus();
      stopPosturePoll();
      posturePollRef.current = setInterval(async () => {
        const status = await readPostureStatus();
        if (!status || status.state === "running") return;
        stopPosturePoll();
        setPostureStarting(null);
        void loadPosture();
        setPostureResult(status.message || (status.state === "done" ? `Installed ${status.tool} ${status.version}.` : "Install failed."));
      }, 900);
    } catch (error: any) {
      setPostureStarting(null);
      setPostureResult(error?.status === 403 ? `Requires ${needs} permissions.` : error?.message ? `Install not started: ${error.message}` : "Could not reach the server to start the install.");
    }
  }

  return {
    posture, postureChecking, postureInstall, postureStarting, postureResult,
    checkPostureUpdates, installPostureTool,
  };
}
