"use client";

type PagerProps = {
  page: number;
  totalPages: number;
  pageSize: number;
  pageSizes?: number[];
  total: number;
  onPage: (p: number) => void;
  onPageSize: (s: number) => void;
};

function pageWindow(page: number, totalPages: number): Array<number | "…"> {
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

export function Pager({ page, totalPages, pageSize, pageSizes = [10, 15, 25, 50, 100], total, onPage, onPageSize }: PagerProps) {
  const safeTotalPages = Math.max(1, totalPages);
  const safePage = Math.min(Math.max(1, page), safeTotalPages);
  const start = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const end = total === 0 ? 0 : Math.min(safePage * pageSize, total);
  const nums = pageWindow(safePage, safeTotalPages);
  const btn = "px-2 py-1 rounded border border-[var(--border-default)] mono text-xs text-text-secondary hover:bg-surface-hover disabled:opacity-40 disabled:cursor-not-allowed";
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="mono text-2xs text-text-muted">
        Showing {start}–{end} of {total}
      </div>
      <div className="flex items-center gap-1.5 flex-wrap">
        <button className={btn} disabled={safePage <= 1} onClick={() => onPage(safePage - 1)} aria-label="Previous page">
          ‹ Prev
        </button>
        {nums.map((n, i) =>
          n === "…" ? (
            <span key={`e${i}`} className="mono text-2xs text-text-muted px-1">…</span>
          ) : (
            <button
              key={n}
              onClick={() => onPage(n)}
              aria-current={n === safePage ? "page" : undefined}
              className={`${btn} ${n === safePage ? "bg-accent text-white border-accent hover:bg-[var(--accent-hover)]" : "bg-surface"}`}
            >
              {n}
            </button>
          )
        )}
        <button className={btn} disabled={safePage >= safeTotalPages} onClick={() => onPage(safePage + 1)} aria-label="Next page">
          Next ›
        </button>
      </div>
      <label className="flex items-center gap-1.5 mono text-2xs text-text-muted">
        Per page
        <select
          value={pageSize}
          onChange={e => onPageSize(Number(e.target.value))}
          className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2 py-1 mono text-xs text-text-primary"
        >
          {pageSizes.map(s => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
      </label>
    </div>
  );
}
