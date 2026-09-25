/**
 * ONE filter/query-state contract for the server-paged list pages
 * (/findings, /eol, /remediations).
 *
 * Before this module each page hand-rolled its own version of the same four
 * things, and each copy had the same three defects:
 *   1. no debounce - the search box wrote straight into the state that
 *      `filterKey` hashed, so every keystroke started a request;
 *   2. merge-instead-of-replace URL reads - `if (p.get("status")) set...`, so a
 *      filter the URL had just dropped stayed applied after a navigation;
 *   3. risk/severity arithmetic in two places - the severity band overwrote
 *      `risk_min` wholesale, so "risk >= 95 AND severity High" silently
 *      answered with the whole High band as if the risk floor did not exist.
 *
 * Everything here is deliberately framework-light: pure parse/derive helpers
 * plus the two hooks the pages share, so all three routes cannot drift apart
 * again. ASCII-only strings per the repo source rule.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";

/**
 * Idle time before a typed search is committed to a request. A burst of
 * keystrokes collapses into exactly ONE request carrying the final text; the
 * timer is cleared on the next keystroke and on unmount so a page that is
 * navigated away mid-burst never fires a trailing request.
 */
export const SEARCH_DEBOUNCE_MS = 350;

/**
 * Severity label -> inclusive platform-risk band. This is the single copy the
 * findings page used to declare inline (and then overwrite `risk_min` with).
 */
export const RISK_BANDS: Record<string, [number, number | null]> = {
  Critical: [90, null],
  High: [70, 89.999],
  Medium: [40, 69.999],
  Low: [0, 39.999],
};

export type RiskWindow = {
  /** Effective lower bound: the stricter of the risk slider and the band. */
  min: number;
  /** Effective upper bound; null means unbounded (Critical band / no band). */
  max: number | null;
  /**
   * false when the floor sits above the ceiling. That combination can never
   * match a row, so the caller must surface it instead of asking the server
   * and presenting whatever comes back as the answer.
   */
  satisfiable: boolean;
  /** Human label rendered next to the risk slider. */
  label: string;
};

function windowLabel(min: number, max: number | null, satisfiable: boolean): string {
  if (max === null) return `Effective risk >= ${min}`;
  const hi = Math.floor(max);
  return `Effective risk ${min}-${hi}${satisfiable ? "" : " (impossible combination)"}`;
}

/**
 * The ONE effective risk/severity window. The lower bound is the stricter of
 * the two filters (never the band winning over the slider) and satisfiability
 * is reported, so an impossible pair is visible rather than answered with a
 * plausible-looking result set.
 */
export function effectiveRiskWindow(riskMin: number, severity: string): RiskWindow {
  const band = severity ? RISK_BANDS[severity] : undefined;
  const floor = Number.isFinite(riskMin) && riskMin > 0 ? Math.floor(riskMin) : 0;
  const min = band ? Math.max(floor, band[0]) : floor;
  const max = band ? band[1] : null;
  const satisfiable = max === null || min <= max;
  return { min, max, satisfiable, label: windowLabel(min, max, satisfiable) };
}

/**
 * Write the effective window onto request params. Callers MUST check
 * `window.satisfiable` first and skip the request when it is false - an
 * unsatisfiable filter is a filter mistake, not an empty result set.
 */
export function applyRiskWindow(params: URLSearchParams, window: RiskWindow): void {
  if (window.min > 0) params.set("risk_min", String(window.min));
  if (window.max !== null) params.set("risk_max", String(window.max));
}

/* ------------------------------------------------------------------ *
 * Full-replace URL query parsing
 * ------------------------------------------------------------------ */

export type QueryDecoder<T> = (raw: string | null) => T;
export type QuerySpec<T> = { [K in keyof T]-?: QueryDecoder<T[K]> };

/** Free text. An ABSENT param is "" - the URL is the source of truth, so a
 *  dropped `q` clears the box rather than leaving the old text applied. */
export function queryStr(): QueryDecoder<string> {
  return (raw) => (raw == null ? "" : String(raw).trim());
}

/** Whitelisted enum; anything absent or unknown falls back to the default. */
export function queryEnum<T extends string>(allowed: readonly T[], fallback: T): QueryDecoder<T> {
  const set = new Set<string>(allowed);
  return (raw) => (raw != null && set.has(raw) ? (raw as T) : fallback);
}

/** Integer clamped into [min, max]; the default for absent/unparseable input. */
export function queryNum(min: number, max: number, fallback: number): QueryDecoder<number> {
  return (raw) => {
    if (raw == null || raw.trim() === "") return fallback;
    const n = Number(raw);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.round(n)));
  };
}

/** Presence flag: "true"/"1" is on, everything else (including absent) is off. */
export function queryFlag(): QueryDecoder<boolean> {
  return (raw) => raw === "true" || raw === "1";
}

/**
 * Parse the COMPLETE supported query set into filter state.
 *
 * Full replace, by construction: every key named in `spec` is written on every
 * call, defaulted when the URL omits it. There is no "only if present" branch,
 * so navigating `/findings?status=open` -> `/findings` (bare) resets the tab
 * instead of leaving the previous filter applied to a URL that no longer
 * mentions it.
 */
export function parseQueryState<T>(params: URLSearchParams | null | undefined, spec: QuerySpec<T>): T {
  const out = {} as Record<string, unknown>;
  for (const key of Object.keys(spec)) {
    out[key] = (spec as Record<string, QueryDecoder<unknown>>)[key](params ? params.get(key) : null);
  }
  return out as T;
}

/**
 * Applies the route's query set on mount AND on same-route query changes
 * (client-side navigation, back/forward, manual URL edit). Must live at module
 * level in the page: a component defined inside the page body would remount on
 * every render and stomp the user's own edits.
 */
export function QueryParamsReader({ onParams }: { onParams: (p: URLSearchParams) => void }) {
  const sp = useSearchParams();
  useEffect(() => { onParams(sp); }, [sp, onParams]);
  return null;
}

/* ------------------------------------------------------------------ *
 * Draft -> submitted query
 * ------------------------------------------------------------------ */

export type DraftQuery = {
  /** Bound to the input. Moves on every keystroke; never drives a request. */
  draft: string;
  /** Committed text. Drives the request, at most one per debounce interval. */
  submitted: string;
  /** Bumped once per committed change; identity for the request guard. */
  generation: number;
  setDraft: (value: string) => void;
  /**
   * Force draft and submitted into lockstep. Used when the URL supplies the
   * query so a deep link applies immediately instead of waiting out a
   * debounce the user never asked for.
   */
  reset: (value: string) => void;
};

export function useDraftQuery(initial = ""): DraftQuery {
  const [draft, setDraftText] = useState(initial);
  const [submitted, setSubmitted] = useState(initial);
  const [generation, setGeneration] = useState(0);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const committed = useRef(initial);

  const clearTimer = useCallback(() => {
    if (timer.current !== null) {
      clearTimeout(timer.current);
      timer.current = null;
    }
  }, []);

  const setDraft = useCallback((value: string) => {
    setDraftText(value);
    clearTimer();
    timer.current = setTimeout(() => {
      timer.current = null;
      if (committed.current === value) return; // already committed: no request
      committed.current = value;
      setSubmitted(value);
      setGeneration((g) => g + 1);
    }, SEARCH_DEBOUNCE_MS);
  }, [clearTimer]);

  const reset = useCallback((value: string) => {
    clearTimer();
    committed.current = value;
    setDraftText(value);
    setSubmitted(value);
    setGeneration((g) => g + 1);
  }, [clearTimer]);

  // Unmount cancels a pending commit: a page navigated away mid-burst must not
  // fire a trailing request.
  useEffect(() => clearTimer, [clearTimer]);

  return { draft, submitted, generation, setDraft, reset };
}

/* ------------------------------------------------------------------ *
 * Response generation guard
 * ------------------------------------------------------------------ */

export type GenerationGuard = {
  /** Claim a generation for a request that is starting now. */
  claim: () => number;
  /** The newest claimed generation. */
  current: () => number;
  /** False once a newer request has claimed - this response must be dropped. */
  alive: (generation: number) => boolean;
};

/**
 * Monotonic guard shared by the list pages. A slow response from a superseded
 * generation is dropped instead of overwriting the newer result set (a stale
 * page-1 slice landing after a newer page-1 slice, or an old filter's rows
 * landing after the user already re-filtered).
 */
export function createGenerationGuard(): GenerationGuard {
  let current = 0;
  return {
    claim: () => ++current,
    current: () => current,
    alive: (generation) => generation === current,
  };
}
