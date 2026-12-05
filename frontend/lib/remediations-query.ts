import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { SortDescriptor } from "@heroui/react";
import { fetchApi, requireArrayField } from "../components/api";
import { createGenerationGuard, parseQueryState, queryEnum } from "./filter-query";

export const REMEDIATION_STATUSES = ["All", "pending_approval", "scheduled", "in_progress", "success", "verified", "failed", "verify_failed", "rolled_back", "rejected", "cancelled"] as const;
export const REMEDIATION_SORTABLE_COLUMNS = ["status", "action", "created"] as const;
const COL_WIDTH_KEY = "vmr-cols:remediations:tasks:v2";

function sameSortDescriptor(a: SortDescriptor | undefined, b: SortDescriptor | undefined): boolean {
  if (!a || !b) return a === b;
  return a.column === b.column && a.direction === b.direction;
}

export function useRemediationsQuery(input: { syncAutoRem: () => Promise<void> | void }) {
  const { syncAutoRem } = input;
  const [tasks, setTasks] = useState<any[]>([]);
  const [serverTotal, setServerTotal] = useState(0);
  const [statusCounts, setStatusCounts] = useState<Record<string, number>>({});
  const [countsTotal, setCountsTotal] = useState<number | null>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string>("All");
  const [loadError, setLoadError] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [refreshing, setRefreshing] = useState(false);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  const [guard] = useState(createGenerationGuard);
  const findingsTick = useRef(0);
  const statusFilterRef = useRef(statusFilter);
  const [colWidths] = useState<Record<string, number>>(() => {
    try {
      if (typeof window === "undefined") return {};
      const raw = localStorage.getItem(COL_WIDTH_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return {};
      const out: Record<string, number> = {};
      for (const [key, value] of Object.entries(parsed)) {
        const number = Number(value);
        if (Number.isFinite(number) && number > 0) out[key] = number;
      }
      return out;
    } catch {
      return {};
    }
  });

  function handleResizeEnd(widths: Map<any, any>) {
    try {
      const out: Record<string, number> = {};
      widths.forEach((width, key) => {
        const number = typeof width === "number" ? width : Number(String(width).replace(/[^0-9.]/g, ""));
        if (Number.isFinite(number) && number > 0) out[String(key)] = number;
      });
      localStorage.setItem(COL_WIDTH_KEY, JSON.stringify(out));
    } catch {}
  }

  function handleSortChange(next: SortDescriptor) {
    setPage(1);
    setSortDescriptor((prev) => {
      if (prev && prev.column === next.column && prev.direction === "descending" && next.direction === "ascending") return undefined;
      return next;
    });
  }

  const applyParams = useCallback((params: URLSearchParams) => {
    const next = parseQueryState(params, {
      status: queryEnum(["All", "dispatched", "executing", ...REMEDIATION_STATUSES], "All"),
      sort: queryEnum<string>(REMEDIATION_SORTABLE_COLUMNS, ""),
      dir: queryEnum(["asc", "desc"], "asc"),
    });
    setStatusFilter(next.status === "dispatched" || next.status === "executing" ? "in_progress" : next.status);
    const nextSort: SortDescriptor | undefined = next.sort
      ? { column: next.sort, direction: next.dir === "asc" ? "ascending" : "descending" }
      : undefined;
    setSortDescriptor((prev) => sameSortDescriptor(prev, nextSort) ? prev : nextSort);
  }, []);

  const load = useCallback(async (manual = false) => {
    const request = guard.claim();
    const alive = () => guard.alive(request);
    setLoadError("");
    if (statusFilterRef.current !== statusFilter) {
      statusFilterRef.current = statusFilter;
      setTasks([]);
      setServerTotal(0);
    }
    if (manual) setRefreshing(true);
    try {
      const params = new URLSearchParams({ limit: String(pageSize), offset: String((page - 1) * pageSize) });
      if (statusFilter !== "All") params.set("status", statusFilter);
      if (sortDescriptor && typeof sortDescriptor.column === "string") {
        params.set("sort", sortDescriptor.column);
        params.set("dir", sortDescriptor.direction === "ascending" ? "asc" : "desc");
      }
      const rowsPath = `/remediations?${params}`;
      const tick = ++findingsTick.current;
      const wantFindings = manual || tick % 6 === 1;
      const [taskBody, deviceBody, findingBody] = await Promise.all([
        fetchApi(rowsPath),
        fetchApi("/devices"),
        wantFindings ? fetchApi("/findings") : Promise.resolve({ findings: null as any }),
      ]);
      if (!alive()) return;
      const rows = requireArrayField(taskBody, "tasks", rowsPath);
      if (typeof taskBody.total !== "number" || !Number.isFinite(taskBody.total) || taskBody.total < 0) {
        throw new Error(`${rowsPath} did not carry a numeric total`);
      }
      setTasks(rows);
      try {
        const countBody = await fetchApi("/remediations/counts");
        if (countBody && typeof countBody.counts === "object") setStatusCounts(countBody.counts);
        if (countBody && typeof countBody.total === "number" && Number.isFinite(countBody.total)) setCountsTotal(countBody.total);
      } catch {}
      setServerTotal(taskBody.total);
      const totalPages = Math.max(1, Math.ceil(taskBody.total / pageSize));
      setPage((prev) => Math.min(Math.max(1, prev), totalPages));
      setDevices(deviceBody.devices || []);
      if (findingBody.findings) setFindings(findingBody.findings);
    } catch {
      if (alive()) setLoadError("Failed to load remediations. Check the API and retry.");
    }
    await syncAutoRem();
    setLoading(false);
    setRefreshing(false);
  }, [statusFilter, page, pageSize, sortDescriptor, guard, syncAutoRem]);

  useEffect(() => {
    void load();
    const interval = setInterval(() => { void load(); }, 10000);
    return () => clearInterval(interval);
  }, [load]);

  useEffect(() => { setPage(1); }, [statusFilter]);

  const deviceName = useMemo(() => {
    const map: Record<string, string> = {};
    for (const device of devices) map[device.id] = device.hostname || device.id;
    return map;
  }, [devices]);
  const findingCve = useMemo(() => {
    const map: Record<string, string> = {};
    for (const finding of findings) map[finding.id] = finding.vulnerability?.cveId || "";
    return map;
  }, [findings]);
  const filtered = statusFilter === "All" ? tasks
    : statusFilter === "in_progress" ? tasks.filter((task) => task.status === "dispatched" || task.status === "executing")
      : tasks.filter((task) => task.status === statusFilter);
  const totalPages = Math.max(1, Math.ceil(serverTotal / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const counts: Record<string, number> = {
    ...statusCounts,
    in_progress: (statusCounts.dispatched || 0) + (statusCounts.executing || 0),
  };
  const allCount = countsTotal ?? Object.values(statusCounts).reduce((sum, value) => sum + (Number(value) || 0), 0);

  return {
    tasks, serverTotal, statusCounts, countsTotal, devices, findings, loading, statusFilter, setStatusFilter,
    loadError, page, setPage, pageSize, setPageSize, refreshing, sortDescriptor, handleSortChange,
    colWidths, handleResizeEnd, applyParams, load, deviceName, findingCve, filtered, paged: filtered,
    totalPages, safePage, counts, allCount,
  };
}

export type RemediationsQueryModel = ReturnType<typeof useRemediationsQuery>;
