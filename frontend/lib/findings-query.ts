import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { SortDescriptor } from "@heroui/react";
import { fetchApi, requireArrayField } from "../components/api";
import {
  QueryParamsReader,
  applyRiskWindow,
  createGenerationGuard,
  effectiveRiskWindow,
  parseQueryState,
  queryEnum,
  queryFlag,
  queryNum,
  queryStr,
  useDraftQuery,
} from "./filter-query";
import { countCollapsedRows, FINDINGS_ACCUM_CAP, type FindingsView } from "./findings-table";
import {
  FINDING_STATUS_ALL,
  findingStatusRequestParam,
  findingStatusSelectionFrom,
  isOperatorClosedFindingStatus,
} from "./finding-status";

export { QueryParamsReader };

export type FindingsFilters = {
  kev: boolean;
  riskMin: number;
  group: string;
  status: string;
};

export const FINDINGS_SORTABLE_COLUMNS = ["cve", "risk", "sla", "status"] as const;

function sameSortDescriptor(a: SortDescriptor | undefined, b: SortDescriptor | undefined): boolean {
  if (!a || !b) return a === b;
  return a.column === b.column && a.direction === b.direction;
}

export function useFindingsQuery() {
  const [findings, setFindings] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [groups, setGroups] = useState<string[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [filters, setFilters] = useState<FindingsFilters>({ kev: false, riskMin: 0, group: "", status: FINDING_STATUS_ALL });
  const search = useDraftQuery();
  const [deviceFilter, setDeviceFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [serverTotal, setServerTotal] = useState<number | null>(0);
  const [scopedStats, setScopedStats] = useState<{ total: number; kevCount: number; critical: number; overdue: number } | null>(null);
  const [exhausted, setExhausted] = useState(false);
  const [truncated, setTruncated] = useState(false);
  const [kbHint, setKbHint] = useState<{ kb: string; cves: string[] } | null>(null);
  const [fetchError, setFetchError] = useState("");
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  const [prevSort, setPrevSort] = useState<{ column: string; direction: string } | null>(null);
  const [view, setView] = useState<FindingsView>("grouped");
  const [urlApplied, setUrlApplied] = useState(false);

  const nextOffsetRef = useRef(0);
  const exhaustedRef = useRef(false);
  const truncatedRef = useRef(false);
  const filterKeyRef = useRef("");
  const findingsRef = useRef<any[]>([]);
  const pagerPrimed = useRef(false);
  const [guard] = useState(createGenerationGuard);

  const scrollLock = useRef({ y: 0, until: 0, mainH: 0, inners: [] as { el: HTMLElement; top: number }[] });
  const lockScroll = () => {
    const main = document.querySelector("main");
    scrollLock.current = {
      y: main ? main.scrollTop : window.scrollY,
      until: Date.now() + 2500,
      mainH: main ? main.scrollHeight : 0,
      inners: Array.from(document.querySelectorAll(".table__scroll-container, .scroll-shadow, [class*=\"scroll-container\"]"))
        .map((el) => ({ el: el as HTMLElement, top: (el as HTMLElement).scrollTop }))
        .filter((s) => s.top > 0),
    };
  };

  useLayoutEffect(() => {
    const main = document.querySelector("main");
    if (!main) return;
    if (Date.now() > scrollLock.current.until) {
      if (main.style.minHeight) main.style.minHeight = "";
      return;
    }
    if (scrollLock.current.mainH) main.style.minHeight = scrollLock.current.mainH + "px";
    main.scrollTop = scrollLock.current.y;
    for (const saved of scrollLock.current.inners) {
      if (saved.el.isConnected) saved.el.scrollTop = saved.top;
    }
    const timer = setTimeout(() => { main.style.minHeight = ""; }, 2600);
    return () => clearTimeout(timer);
  });

  useEffect(() => {
    try {
      if (localStorage.getItem("vmr-findings-view") === "flat") setView("flat");
    } catch {}
  }, []);

  function setViewPersisted(next: FindingsView) {
    setView(next);
    try {
      localStorage.setItem("vmr-findings-view", next);
    } catch {}
  }

  function handleSortChange(next: SortDescriptor) {
    const column = String(next.column);
    if (prevSort && prevSort.column === column && prevSort.direction === "descending") {
      setSortDescriptor(undefined);
      setPrevSort(null);
    } else {
      setSortDescriptor(next);
      setPrevSort({ column, direction: String(next.direction) });
    }
  }

  const filterKey = useMemo(() => JSON.stringify({
    f: filters,
    q: search.submitted,
    d: deviceFilter,
    s: severityFilter,
    df: dateFrom,
    dt: dateTo,
    ps: pageSize,
    sort: sortDescriptor,
  }), [filters, search.submitted, deviceFilter, severityFilter, dateFrom, dateTo, pageSize, sortDescriptor]);

  const riskWindow = effectiveRiskWindow(filters.riskMin, severityFilter);

  const ensurePage = useCallback(async (uiPage: number, reset: boolean, manual = false) => {
    const request = guard.claim();
    const alive = () => guard.alive(request);
    const filterChanged = filterKeyRef.current !== filterKey;
    if (reset || filterChanged) {
      filterKeyRef.current = filterKey;
      nextOffsetRef.current = 0;
      exhaustedRef.current = false;
      truncatedRef.current = false;
      findingsRef.current = [];
      setExhausted(false);
      setTruncated(false);
      setKbHint(null);
      setScopedStats(null);
      if (filterChanged) {
        setFindings([]);
        setServerTotal(null);
      }
    }

    if (!riskWindow.satisfiable) {
      findingsRef.current = [];
      setFindings([]);
      setServerTotal(0);
      setScopedStats(null);
      setExhausted(true);
      setTruncated(false);
      setLoading(false);
      setRefreshing(false);
      setFetchError("");
      return;
    }

    if (manual) setRefreshing(true);
    setLoading(true);
    setFetchError("");

    const buildParams = (limit: number, offset: number) => {
      const params = new URLSearchParams();
      if (filters.kev) params.set("kev", "true");
      applyRiskWindow(params, riskWindow);
      if (filters.group) params.set("group", filters.group);
      const q = search.submitted.trim();
      if (q) params.set("q", q);
      if (deviceFilter) params.set("deviceId", deviceFilter);
      if (dateFrom) params.set("firstSeen_from", dateFrom);
      if (dateTo) params.set("firstSeen_to", dateTo);
      const statusParam = findingStatusRequestParam(filters.status);
      if (statusParam) params.set("status", statusParam);
      if (isOperatorClosedFindingStatus(filters.status)) params.set("includeDismissed", "true");
      if (sortDescriptor) {
        const column = String(sortDescriptor.column);
        if (["risk", "sla", "cve", "status", "firstSeen"].includes(column)) {
          params.set("sort", column);
          params.set("dir", sortDescriptor.direction === "descending" ? "desc" : "asc");
        }
      }
      params.set("limit", String(limit));
      params.set("offset", String(offset));
      return params;
    };

    try {
      let fetches = 0;
      const covered = () => view === "flat" ? findingsRef.current.length : countCollapsedRows(findingsRef.current);
      while (!exhaustedRef.current && fetches < 16 && covered() < uiPage * pageSize) {
        const params = buildParams(500, nextOffsetRef.current);
        const path = `/findings?${params.toString()}`;
        const body = await fetchApi(path);
        if (!alive()) return;
        const rows: any[] = requireArrayField(body, "findings", path);
        if (typeof body.total !== "number" || !Number.isFinite(body.total) || body.total < 0) {
          throw new Error(`${path} did not carry a numeric total`);
        }
        findingsRef.current = [...findingsRef.current, ...rows];
        if (findingsRef.current.length >= FINDINGS_ACCUM_CAP) {
          findingsRef.current = findingsRef.current.slice(0, FINDINGS_ACCUM_CAP);
          truncatedRef.current = true;
          exhaustedRef.current = true;
        }
        nextOffsetRef.current += rows.length;
        setServerTotal(body.total);
        if (body.stats) setStats(body.stats);
        if (body.scopedStats) setScopedStats(body.scopedStats);
        if (body.kbHint && typeof body.kbHint.kb === "string") {
          setKbHint({ kb: body.kbHint.kb, cves: Array.isArray(body.kbHint.cves) ? body.kbHint.cves.map((c: any) => String(c)) : [] });
        }
        if (rows.length < 500) exhaustedRef.current = true;
        fetches++;
      }
      if (!alive()) return;
      setFindings([...findingsRef.current]);
      setExhausted(exhaustedRef.current);
      setTruncated(truncatedRef.current);
    } catch {
      if (alive()) setFetchError("Failed to load findings. Check the API and retry.");
    }
    if (alive()) {
      setLoading(false);
      setRefreshing(false);
    }
  }, [filterKey, filters, deviceFilter, severityFilter, dateFrom, dateTo, pageSize, sortDescriptor, view, riskWindow.min, riskWindow.max, riskWindow.satisfiable, guard]);

  const applyParams = useCallback((params: URLSearchParams) => {
    const next = parseQueryState(params, {
      kev: queryFlag(),
      riskMin: queryNum(0, 100, 0),
      group: queryStr(),
      status: (raw) => findingStatusSelectionFrom(raw),
      deviceId: queryStr(),
      severity: queryEnum(["All", "Critical", "High", "Medium", "Low"], "All"),
      q: queryStr(),
      dateFrom: queryStr(),
      dateTo: queryStr(),
      sort: queryEnum<string>(FINDINGS_SORTABLE_COLUMNS, ""),
      dir: queryEnum(["asc", "desc"], "asc"),
    });
    setFilters({ kev: next.kev, riskMin: next.riskMin, group: next.group, status: next.status });
    setDeviceFilter(next.deviceId);
    setSeverityFilter(next.severity);
    setDateFrom(next.dateFrom);
    setDateTo(next.dateTo);
    const nextSort: SortDescriptor | undefined = next.sort
      ? { column: next.sort, direction: next.dir === "asc" ? "ascending" : "descending" }
      : undefined;
    setSortDescriptor((prev) => sameSortDescriptor(prev, nextSort) ? prev : nextSort);
    setPrevSort((prev) => {
      const nextPrev = nextSort ? { column: String(nextSort.column), direction: String(nextSort.direction) } : null;
      if (prev === null && nextPrev === null) return prev;
      if (prev && nextPrev && prev.column === nextPrev.column && prev.direction === nextPrev.direction) return prev;
      return nextPrev;
    });
    search.reset(next.q);
    setUrlApplied(true);
  }, [search.reset]);

  useEffect(() => {
    if (!urlApplied) return;
    setPage(1);
    void ensurePage(1, true);
  }, [filterKey, urlApplied]);

  useEffect(() => {
    if (!urlApplied) return;
    if (!pagerPrimed.current) {
      pagerPrimed.current = true;
      return;
    }
    void ensurePage(page, false);
  }, [page, view, urlApplied]);

  const reloadDevices = useCallback(() => {
    fetchApi("/devices")
      .then((body) => {
        const devs: any[] = requireArrayField(body, "devices", "/devices");
        setDevices(devs);
        setGroups([...new Set(devs.map((x: any) => x.group).filter(Boolean))] as string[]);
      })
      .catch(() => setFetchError("Failed to load findings. Check the API and retry."));
  }, []);

  useEffect(() => { reloadDevices(); }, [reloadDevices]);

  const deviceNameById = useMemo(() => {
    const map: Record<string, string> = {};
    for (const device of devices) if (device?.id) map[String(device.id)] = device.hostname || String(device.id);
    return map;
  }, [devices]);

  const isScoped = !!(
    filters.kev || filters.riskMin > 0 || filters.group || filters.status !== FINDING_STATUS_ALL ||
    deviceFilter || severityFilter !== "All" || dateFrom || dateTo || search.submitted.trim() || sortDescriptor
  );
  const statsLine = stats
    ? `${stats.total} total · ${stats.kevCount} KEV · ${stats.critical} highest-risk · ${stats.overdue} overdue`
    : "loading";
  const scopedLine = isScoped && scopedStats
    ? ` · matching these filters: ${scopedStats.total} finding${scopedStats.total === 1 ? "" : "s"} · ${scopedStats.kevCount} KEV · ${scopedStats.critical} highest-risk · ${scopedStats.overdue} overdue`
    : "";

  return {
    findings, setFindings, findingsRef, stats, statsLine, scopedLine, loading, refreshing,
    groups, devices, deviceNameById, filters, setFilters, search, deviceFilter, setDeviceFilter,
    severityFilter, setSeverityFilter, dateFrom, setDateFrom, dateTo, setDateTo, page, setPage,
    pageSize, setPageSize, serverTotal, scopedStats, exhausted, truncated, kbHint, fetchError,
    sortDescriptor, prevSort, handleSortChange, view, setViewPersisted, filterKey, riskWindow,
    urlApplied, applyParams, ensurePage, reloadDevices, lockScroll,
  };
}

export type FindingsQueryModel = ReturnType<typeof useFindingsQuery>;
