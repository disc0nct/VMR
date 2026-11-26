/**
 * Reading GET /lifecycle/summary without inventing a clean fleet.
 *
 * The Lifecycle page did `.then(setSummary)`. `fetchApi` resolves `undefined`
 * for a 2xx whose body is not JSON (an HTML error page from a proxy, an empty
 * 204, a `null` JSON body), so `summary` became `undefined` — and every
 * consumer then defaulted it: `summary?.byState || {}` → `{}`,
 * `Number(summary?.fleetPctEol ?? 0)` → `0`. The page rendered "Fleet % EOL
 * 0%" and "0 of N hosts past end of life" with no error anywhere: a FALSE
 * "the fleet is clean" on the one page whose job is to say which hosts are
 * past vendor support. An absent answer is not a zero.
 */

export type LifecycleSummaryRead =
  | { ok: true; summary: Record<string, any> }
  | { ok: false; error: string };

/**
 * A summary is only usable when it is an object carrying at least one of the
 * counts the page states out loud. A bare `{}` from an empty body is refused
 * for the same reason an absent one is.
 */
const REQUIRED_NUMBERS = ["fleetPctEol", "meanDaysPastEol", "kevOnEol", "exceptionCoverage"] as const;

export function readLifecycleSummary(value: unknown): LifecycleSummaryRead {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { ok: false, error: "Lifecycle summary unavailable — the API returned no usable payload (a blank or non-JSON response is not a clean fleet). Retry, and check the backend." };
  }
  const summary = value as Record<string, any>;
  const present = REQUIRED_NUMBERS.filter((k) => typeof summary[k] === "number" && Number.isFinite(summary[k]));
  if (present.length === 0) {
    return { ok: false, error: "Lifecycle summary is missing every lifecycle count — refusing to report 0% EOL. Retry, and check the backend." };
  }
  return { ok: true, summary };
}

/**
 * The Lifecycle page's default inventory scope: hosts at, near, or past the
 * end of their vendor's support window.
 *
 * `extended_support` is INCLUDED. It describes a host that is past standard
 * support but inside an extended window - exactly the population this page
 * exists to surface. Excluding it (the shipped list was eol, approaching_eol,
 * eol_grace) hid an Ubuntu 20.04 host 537 days past EOL behind a `?state=`
 * deep link while the page's empty state claimed every host was "still inside
 * its vendor support window".
 */
export const DEFAULT_EOL_SCOPE = ["eol", "approaching_eol", "eol_grace", "extended_support"] as const;

/** True when a lifecycle state belongs in the page's default table. */
export function inDefaultEolScope(state: unknown): boolean {
  return typeof state === "string" && (DEFAULT_EOL_SCOPE as readonly string[]).includes(state);
}

/** Display value for a count the API never answered. Never a bare `0`. */
export function countOrDash(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value !== "number" || !Number.isFinite(value)) return "—";
  return String(value);
}

/** Display value for a percentage the API never answered. Never a bare `0%`. */
export function pctOrDash(value: unknown): string {
  const n = Number(value);
  return Number.isFinite(n) && value !== null && value !== undefined ? `${n}%` : "—";
}
