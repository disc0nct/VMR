"use client";

import { Label, ListBox, Pagination, Select as HeroSelect } from "@heroui/react";

type PagerProps = {
  page: number;
  totalPages: number;
  pageSize: number;
  pageSizes?: number[];
  total: number;
  onPage: (p: number) => void;
  onPageSize: (s: number) => void;
};

export function pageWindow(page: number, totalPages: number): Array<number | "…"> {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i + 1);
  }
  const pages = new Set<number>([1, 2, page - 1, page, page + 1, totalPages - 1, totalPages]);
  const sorted = [...pages].filter(p => p >= 1 && p <= totalPages).sort((a, b) => a - b);
  const out: Array<number | "…"> = [];
  let prev = 0;
  for (const p of sorted) {
    if (prev && p - prev > 1) out.push("…");
    out.push(p);
    prev = p;
  }
  return out;
}

/**
 * The per-page options, guaranteed to contain the size currently selected.
 *
 * Posture defaults to 20 rows while the shared list is 10/15/25/50/100, so its
 * Select rendered the placeholder ("Select an item") while 20 rows were on
 * screen — the control disagreed with the table. Deriving the list here means
 * every caller gets a truthful control whatever default it chooses, and the
 * active size keeps the ordering the operator expects.
 */
export function pagerSizes(pageSizes: readonly number[], pageSize: number): number[] {
  return Array.from(new Set([...pageSizes, pageSize])).filter((n) => Number.isFinite(n) && n > 0).sort((a, b) => a - b);
}

/* Pager on HeroUI: page controls are HeroUI Pagination (RAC press semantics),
   the per-page selector is a HeroUI Select + Label. Page-window + count copy
   are unchanged so every page keeps its exact pagination behavior. */
export function Pager({ page, totalPages, pageSize, pageSizes = [10, 15, 25, 50, 100], total, onPage, onPageSize }: PagerProps) {
  const safeTotalPages = Math.max(1, totalPages);
  const safePage = Math.min(Math.max(1, page), safeTotalPages);
  // The selected size must be one of the Select's options. Posture defaults
  // to 20 rows, which was not in the list, so its control rendered the
  // placeholder ("Select an item") while 20 rows were on screen.
  const sizes = pagerSizes(pageSizes, pageSize);
  const start = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const end = total === 0 ? 0 : Math.min(safePage * pageSize, total);
  const nums = pageWindow(safePage, safeTotalPages);
  return (
    <Pagination size="sm" className="flex-1 w-full">
      <Pagination.Summary className="mono text-2xs text-text-muted">
        Showing {start}–{end} of {total}
      </Pagination.Summary>
      <Pagination.Content>
        <Pagination.Item>
          <Pagination.Previous isDisabled={safePage <= 1} onPress={() => onPage(safePage - 1)} aria-label="Previous page">
            <Pagination.PreviousIcon />
            Prev
          </Pagination.Previous>
        </Pagination.Item>
        {nums.map((n, i) =>
          n === "…" ? (
            <Pagination.Item key={`e${i}`}>
              <Pagination.Ellipsis />
            </Pagination.Item>
          ) : (
            <Pagination.Item key={n}>
              <Pagination.Link isActive={n === safePage} onPress={() => onPage(n)} aria-current={n === safePage ? "page" : undefined}>
                {n}
              </Pagination.Link>
            </Pagination.Item>
          )
        )}
        <Pagination.Item>
          <Pagination.Next isDisabled={safePage >= safeTotalPages} onPress={() => onPage(safePage + 1)} aria-label="Next page">
            Next
            <Pagination.NextIcon />
          </Pagination.Next>
        </Pagination.Item>
      </Pagination.Content>
      <Label className="flex items-center gap-1.5 mono text-2xs text-text-muted">
        Per page
        <HeroSelect
          aria-label="Rows per page"
          value={String(pageSize)}
          onChange={(key) => onPageSize(Number(key))}
          className="w-20"
        >
          <HeroSelect.Trigger>
            <HeroSelect.Value />
            <HeroSelect.Indicator />
          </HeroSelect.Trigger>
          <HeroSelect.Popover>
            <ListBox>
              {sizes.map(s => (
                <ListBox.Item key={String(s)} id={String(s)} textValue={String(s)}>
                  {s}
                  <ListBox.ItemIndicator />
                </ListBox.Item>
              ))}
            </ListBox>
          </HeroSelect.Popover>
        </HeroSelect>
      </Label>
    </Pagination>
  );
}
