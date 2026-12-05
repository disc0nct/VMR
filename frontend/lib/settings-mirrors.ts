import { useCallback, useMemo, useState } from "react";
import { fetchApi } from "../components/api";

export function useSettingsMirrors() {
  const [managers, setManagers] = useState<any | null>(null);
  const [packages, setPackages] = useState<any | null>(null);
  const [mirrorsLoading, setMirrorsLoading] = useState(true);

  const loadMirrors = useCallback(() => {
    setMirrorsLoading(true);
    Promise.all([
      fetchApi("/agent/managers/manifest").catch(() => null),
      fetchApi("/agent/packages/manifest").catch(() => null),
    ]).then(([managerBody, packageBody]) => {
      setManagers(managerBody);
      setPackages(packageBody);
    }).finally(() => setMirrorsLoading(false));
  }, []);

  const stagedApps: Array<{ name: string; version: string; sizeBytes: number }> = useMemo(() => {
    try {
      const apps = packages?.apps;
      if (!apps || typeof apps !== "object") return [];
      return Object.keys(apps).map((name) => ({
        name,
        version: String(apps[name]?.version || "—"),
        sizeBytes: Number(apps[name]?.sizeBytes || 0),
      })).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return [];
    }
  }, [packages]);

  return { managers, packages, mirrorsLoading, stagedApps, loadMirrors };
}
