// Stable keyset cursors for the periodic workers.
//
// WHY THIS EXISTS. The workers that walk a MUTABLE candidate set used to page it
// with `skip`. `skip` is a POSITION in an order, so every insert, delete or
// re-score between two page reads shifts the position and the walk silently
// drops (or repeats) rows. Two production paths did exactly that:
//
//   - worker/auto-dispatch.ts `sweepBacklogAutoRem` ordered by `riskScore desc`
//     and advanced a rotating `skip` once per tick (audit WK-009);
//   - modules/posture/routes.ts `sweepPostureStuck` ordered by `updatedAt asc`
//     and advanced `skip` once per page (audit WK-015).
//
// Both orders were also NOT TOTAL: `riskScore` ties on almost every real fleet
// (risk is bucketed), and `updatedAt` ties whenever rows are written in the same
// millisecond - which is exactly what a bulk posture import does. A cursor over
// a non-unique sort key is not a cursor: SQLite/Postgres are free to return the
// tied rows in any order between two reads, so a `key < cursor.key` predicate
// strands the rest of the tie block forever.
//
// THE CURSOR. Every page is a lexicographic comparison against the last row the
// QUERY returned, on `(keyField, idField)`. `id` is immutable and unique, so the
// order is total: no tie can be stranded and no row can be returned twice by the
// predicate. The tiebreaker is always ASCENDING on the id, whatever direction the
// key sorts, because ids are the one field that never mutates.
//
// WHAT A CURSOR STILL CANNOT DO, AND WHAT IS DONE INSTEAD. A row whose KEY
// mutates to sort BEHIND the cursor is no longer reachable by any forward walk;
// a keyset cannot invent a way to see it. The traversal therefore does not
// pretend: `nextKeysetPage` filters against a per-pass `visited` set so a row
// whose key moved the other way (still after the cursor) is not re-delivered,
// and the traversal's caller closes the pass and reports the rows it could not
// deliver as `deferred` (see `closeKeysetPass`). Those rows are picked up by the
// next pass, which restarts at the top of the order. Nothing is dropped
// silently, and nothing is delivered twice.
//
// The page reads `limit + 1` rows so `hasMore` is a fact rather than a guess,
// and `next` is taken from the last row the QUERY returned - not the last row
// the visit filter kept. A cursor derived from the last KEPT row stalls on a
// page that is entirely repeats, which is the one way a keyset walk can loop
// forever. That is the load-bearing detail; `keyset-cursor.test.ts` proves it.

export type KeysetDirection = 'asc' | 'desc';

/** A point in the total `(key, id)` order a traversal has reached. */
export interface KeysetPosition {
  /** Sort-key value of the last row read. Never null/undefined. */
  key: string | number;
  /** Immutable id of that same row. The tiebreaker that makes the order total. */
  id: string;
}

export interface KeysetSpec {
  /** Prisma field carrying the sort key (e.g. `riskScore`, `updatedAt`). */
  keyField: string;
  /** Immutable tiebreaker field. Defaults to `id`. */
  idField?: string;
  /** Direction of the KEY. The tiebreaker is always ascending. */
  direction?: KeysetDirection;
}

/** The exact `orderBy` a keyset walk must use. Two fields, key first. */
export function keysetOrderBy(spec: KeysetSpec): Array<Record<string, 'asc' | 'desc'>> {
  const idField = spec.idField || 'id';
  return [{ [spec.keyField]: spec.direction === 'desc' ? 'desc' : 'asc' }, { [idField]: 'asc' }];
}

/**
 * The `where` fragment for "strictly after `position`" in the total order, or
 * `null` for the first page. Prisma-idiomatic and dialect-neutral: it is a
 * lexicographic `OR` over the key and the tiebreaker, never a JSON-text
 * comparison, so it is valid on SQLite and PostgreSQL alike.
 */
export function keysetPredicate(position: KeysetPosition | null, spec: KeysetSpec): any | null {
  if (!position) return null;
  const idField = spec.idField || 'id';
  const key = spec.keyField;
  const afterKey = spec.direction === 'desc' ? { lt: position.key } : { gt: position.key };
  return {
    OR: [
      { [key]: afterKey },
      { AND: [{ [key]: { equals: position.key } }, { [idField]: { gt: position.id } }] },
    ],
  };
}

/** The position of a row, i.e. what the next page must read strictly after. */
export function positionOf<T extends Record<string, any>>(row: T, spec: KeysetSpec): KeysetPosition {
  const key = row?.[spec.keyField];
  if (key === null || key === undefined) throw new Error(`keyset-cursor: row has no ${spec.keyField}`);
  return { key: key as string | number, id: String(row?.[spec.idField || 'id']) };
}

/** Total-order comparison. Returns <0, 0, >0 - and 0 only for the same row. */
export function comparePositions(a: KeysetPosition, b: KeysetPosition, spec: KeysetSpec): number {
  const dir = spec.direction === 'desc' ? -1 : 1;
  const av = typeof a.key === 'number' ? a.key : Date.parse(String(a.key));
  const bv = typeof b.key === 'number' ? b.key : Date.parse(String(b.key));
  if (av < bv) return -dir;
  if (av > bv) return dir;
  if (a.id < b.id) return -1;
  if (a.id > b.id) return 1;
  return 0;
}

/**
 * A loader with Prisma's `findMany` shape, restricted to what a keyset page
 * needs. In production this is `prisma.<model>.findMany`; in tests it is a
 * deterministic row source, so the SAME predicate/orderBy/take the real query
 * would receive is what gets exercised.
 */
export type KeysetLoad<T> = (where: any, orderBy: Array<Record<string, 'asc' | 'desc'>>, take: number) => Promise<T[]>;

export interface KeysetPageOptions {
  /** Rows per page. The loader is asked for `limit + 1` so `hasMore` is a fact. */
  limit: number;
  spec: KeysetSpec;
  /**
   * Ids already delivered in this pass. A row whose key moved backwards-but-
   * still-after the cursor would otherwise be delivered twice; the visit filter
   * is what makes the walk exactly-once instead of at-least-once. Omit it when
   * the caller wants a plain stateless page.
   */
  visited?: Set<string>;
}

export interface KeysetPage<T> {
  /** Rows of this page that had not been delivered yet. */
  rows: T[];
  /**
   * Position of the last row the QUERY returned, or `null` when the query
   * returned nothing (the end of the ordered set). Never derived from `rows`,
   * so a page of pure repeats still advances.
   */
  next: KeysetPosition | null;
  /** The query returned more than `limit` rows: another page follows. */
  hasMore: boolean;
  /** Rows the query returned that this pass had already delivered. */
  repeats: number;
}

/**
 * Read one keyset page. The loaders this is handed in production are real
 * Prisma queries, so a caller that still passed `skip` could not go unnoticed:
 * `next` is what a subsequent call reads strictly after, and any row inserted
 * behind that point is still inside the next page.
 */
export async function nextKeysetPage<T extends Record<string, any>>(
  load: KeysetLoad<T>,
  position: KeysetPosition | null,
  opts: KeysetPageOptions,
): Promise<KeysetPage<T>> {
  const { limit, spec, visited } = opts;
  if (!Number.isFinite(limit) || limit < 1) throw new Error(`keyset-cursor: bad limit ${limit}`);
  const orderBy = keysetOrderBy(spec);
  const predicate = keysetPredicate(position, spec);
  const raw = await load(predicate, orderBy, limit + 1);
  const hasMore = raw.length > limit;
  const page = raw.slice(0, limit);
  const rows: T[] = [];
  let repeats = 0;
  for (const row of page) {
    const id = String(row?.[spec.idField || 'id']);
    if (visited) {
      if (visited.has(id)) { repeats++; continue; }
      visited.add(id);
    }
    rows.push(row);
  }
  return {
    rows,
    next: page.length ? positionOf(page[page.length - 1], spec) : null,
    hasMore,
    repeats,
  };
}

/** Bookkeeping for a rotation that spans many ticks. */
export interface KeysetTraversal {
  /** Where the walk has reached; `null` means "at the top of the order". */
  cursor: KeysetPosition | null;
  /** Ids delivered in the current pass. */
  visited: Set<string>;
  /** Pages read in the current pass. */
  pages: number;
  /** Passes started since this traversal was created. */
  passes: number;
  /** Rows a page re-presented that the current pass had already delivered. */
  repeats: number;
  /**
   * Candidates a COMPLETED pass could not deliver, because their key moved
   * behind the cursor while the pass was walking. A count, not ids: a keyset
   * walk cannot enumerate rows it never saw, and pretending otherwise would be a
   * second, wrong, answer. They are retried from the top by the next pass.
   */
  deferred: number;
}

export function newKeysetTraversal(): KeysetTraversal {
  return { cursor: null, visited: new Set<string>(), pages: 0, passes: 1, repeats: 0, deferred: 0 };
}

/** Close the current pass and start the next one at the top of the order. */
export function beginKeysetPass(t: KeysetTraversal): void {
  t.cursor = null;
  t.visited = new Set<string>();
  t.pages = 0;
  t.passes += 1;
}

/**
 * Record the cost of a completed pass: the candidates still in the set that the
 * walk never delivered. `eligibleNow` is the current size of the candidate set
 * (one counted query per COMPLETED pass, not per tick). A negative result means
 * the set shrank during the pass, which is not a deferral - the clamp keeps the
 * counter honest instead of negative.
 */
export function closeKeysetPass(t: KeysetTraversal, eligibleNow: number): void {
  const undelivered = Number(eligibleNow) - t.visited.size;
  if (undelivered > 0) t.deferred += undelivered;
}
