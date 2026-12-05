import { useEffect, useMemo, useState } from "react";
import { pkgCell } from "./finding-package";
import { isSettledFindingStatus } from "./finding-status";

export type FindingsView = "grouped" | "flat";
export type FindingRowNode = {
  id: string;
  group: null | { pkg: string; host: string; deviceId: string; count: number; maxRisk: number; kev: boolean; openCount: number };
  finding: any | null;
  children: FindingRowNode[];
};

export const FINDINGS_ACCUM_CAP = 2000;
const COL_WIDTH_KEY = "vmr-cols:findings:main:v2";

export function pkgOf(f: any): string {
  return pkgCell(f, f?.device ? { os: f.device.os, osBuild: f.device.osBuild } : undefined);
}

function bucketKey(f: any): string {
  return `${String(f.deviceId)}::${pkgOf(f)}`;
}

export function countCollapsedRows(list: any[]): number {
  const keys = new Set<string>();
  for (const finding of list) keys.add(bucketKey(finding));
  return keys.size;
}

export function buildFindingTree(list: any[], nameById: Record<string, string>): FindingRowNode[] {
  const order: string[] = [];
  const buckets = new Map<string, any[]>();
  for (const finding of list) {
    const key = bucketKey(finding);
    if (!buckets.has(key)) {
      buckets.set(key, []);
      order.push(key);
    }
    buckets.get(key)!.push(finding);
  }

  const out: FindingRowNode[] = [];
  for (const key of order) {
    const members = buckets.get(key)!;
    if (members.length < 2) {
      out.push({ id: String(members[0].id), group: null, finding: members[0], children: [] });
      continue;
    }
    const first = members[0];
    const risks = members.map((m: any) => (typeof m.riskScore === "number" ? m.riskScore : 0));
    out.push({
      id: `pkg:${key}`,
      group: {
        pkg: pkgOf(first),
        host: first.device?.hostname || nameById[String(first.deviceId)] || String(first.deviceId).slice(-8),
        deviceId: String(first.deviceId),
        count: members.length,
        maxRisk: Math.max(...risks),
        kev: members.some((m: any) => !!m.vulnerability?.kev),
        openCount: members.filter((m: any) => !isSettledFindingStatus(m.status)).length,
      },
      finding: null,
      children: members.map((m: any) => ({ id: String(m.id), group: null, finding: m, children: [] as FindingRowNode[] })),
    });
  }
  return out;
}

type TableInput = {
  findings: any[];
  deviceNameById: Record<string, string>;
  view: FindingsView;
  page: number;
  pageSize: number;
  serverTotal: number | null;
  exhausted: boolean;
  filterKey: string;
};

export function useFindingsTable(input: TableInput) {
  const { findings, deviceNameById, view, page, pageSize, serverTotal, exhausted, filterKey } = input;
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set());
  const [colWidths, setColWidths] = useState<Record<string, number>>(() => {
    try {
      const raw = typeof window !== "undefined" ? localStorage.getItem(COL_WIDTH_KEY) : null;
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  });

  useEffect(() => setExpandedGroups(new Set()), [filterKey]);

  function handleResizeEnd(widths: Map<any, any>) {
    try {
      const next: Record<string, number> = {};
      widths.forEach((width: any, key: any) => { next[String(key)] = Math.round(Number(width)); });
      setColWidths(next);
      localStorage.setItem(COL_WIDTH_KEY, JSON.stringify(next));
    } catch {}
  }

  function toggleGroup(id: string) {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const model = useMemo(() => {
    const tree = buildFindingTree(findings, deviceNameById);
    const knownTotal = serverTotal ?? 0;
    const serverPages = Math.max(1, Math.ceil(knownTotal / pageSize));
    const groupedTotalPages = exhausted ? Math.max(1, Math.ceil(tree.length / pageSize)) : serverPages;
    const flatLoadedTotal = exhausted ? findings.length : knownTotal;
    const flatTotalPages = Math.max(1, Math.ceil(flatLoadedTotal / pageSize));
    const totalPages = view === "flat" ? flatTotalPages : groupedTotalPages;
    const safePage = Math.min(Math.max(1, page), totalPages);
    const dataLen = view === "flat" ? findings.length : tree.length;
    let sliceStart = (safePage - 1) * pageSize;
    if (sliceStart >= dataLen && dataLen > 0) sliceStart = Math.max(0, dataLen - pageSize);
    const pageNodes = view === "flat" ? [] : tree.slice(sliceStart, sliceStart + pageSize);
    const flatPageFindings = view === "flat" ? findings.slice(sliceStart, sliceStart + pageSize) : [];
    const shownCount = view === "flat" ? flatPageFindings.length : pageNodes.length;
    const rowStart = dataLen === 0 ? 0 : sliceStart + 1;
    const rowEnd = sliceStart + shownCount;
    const pagerTotal = view === "flat" ? flatLoadedTotal : exhausted ? tree.length : knownTotal;
    const displayedFindings = view === "flat"
      ? flatPageFindings
      : pageNodes.flatMap((n) => n.group ? n.children.map((c) => c.finding) : [n.finding]);
    const groupMembers = new Map<string, string[]>();
    for (const node of tree) if (node.group) groupMembers.set(node.id, node.children.map((c) => c.id));

    const flatRows: Array<{ kind: "group" | "finding"; node?: FindingRowNode; f?: any; indented?: boolean }> = [];
    if (view === "flat") {
      for (const finding of flatPageFindings) flatRows.push({ kind: "finding", f: finding });
    } else {
      for (const node of pageNodes) {
        if (!node.group) {
          flatRows.push({ kind: "finding", f: node.finding });
          continue;
        }
        flatRows.push({ kind: "group", node });
        if (expandedGroups.has(node.id)) {
          for (const child of node.children) flatRows.push({ kind: "finding", f: child.finding, indented: true });
        }
      }
    }

    return {
      tree, totalPages, safePage, dataLen, pageNodes, flatPageFindings, rowStart, rowEnd,
      pagerTotal, displayedFindings, groupMembers, flatRows,
    };
  }, [findings, deviceNameById, view, page, pageSize, serverTotal, exhausted, expandedGroups]);

  return { ...model, expandedGroups, colWidths, handleResizeEnd, toggleGroup };
}

export type FindingsTableModel = ReturnType<typeof useFindingsTable>;
