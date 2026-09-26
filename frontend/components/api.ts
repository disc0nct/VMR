// Central API client — single source of truth for the backend base URL,
// auth headers and error-shaped fetches. Replaces 20+ per-page duplicates
// of `process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1"`.
//
// Keeps the trailing-slash normalization that most call sites already
// applied (`${API}/path` concatenation style stays valid everywhere).
//
// Base-URL precedence (first non-empty wins):
//   1. window.__VMR_API_URL — RUNTIME override from /runtime-config.js, so a
//      Docker/on-prem operator can repoint a BUILT console at any backend by
//      editing one static file instead of rebuilding (the old build-time-only
//      default silently pointed prod images at localhost).
//   2. process.env.NEXT_PUBLIC_API_URL — build-time default.
//   3. http://localhost:3001/api/v1 — local dev fallback.
function normalizeBase(v: string): string {
  return v.replace(/\/$/, "");
}

export function getApiBase(): string {
  try {
    const rt = typeof window !== "undefined" ? String((window as any).__VMR_API_URL || "").trim() : "";
    if (rt) return normalizeBase(rt);
  } catch { /* ignore */ }
  return normalizeBase(process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1");
}

// Backward-compatible `API` export: historically `export const API =
// resolveApiBase()` froze the base at import time, losing the race with
// layout's beforeInteractive /runtime-config.js (prod images kept pointing
// at localhost). `API` is now a lazy Proxy — every read (`${API}/path`,
// `.replace`, ...) re-resolves via getApiBase(), so runtime overrides set
// AFTER import are honored without touching the ~20 call sites. New code
// should prefer getApiBase() directly. The Proxy casts to `string` so all
// existing types keep compiling; the single bare-JSX use (settings
// Environment card) calls getApiBase() explicitly because React cannot
// render a Proxy object as a child.
export const API = new Proxy(Object.create(null) as Record<string | symbol, unknown>, {
  get(_t, prop) {
    const base = getApiBase();
    if (prop === Symbol.toPrimitive) return () => base;
    if (prop === "toString" || prop === "valueOf") return () => base;
    const v = (base as unknown as Record<string | symbol, unknown>)[prop as string];
    // Rebind string methods (replace, split, ...) to the CURRENT base so
    // every access — template concat, .replace, comparisons — is lazy.
    if (typeof v === "function") return (...args: unknown[]) => Reflect.apply(v as (...a: unknown[]) => unknown, base, args);
    return v;
  },
}) as unknown as string;

export function getToken(): string | null {
  try {
    return typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
  } catch {
    return null;
  }
}

export function authHeaders(): Record<string, string> {
  const t = getToken();
  const h: Record<string, string> = {};
  if (t) h.Authorization = `Bearer ${t}`;
  return h;
}

export function notifyAuthChange() {
  if (typeof window !== "undefined") window.dispatchEvent(new Event("vmr-auth-change"));
}

// Common error surface for API calls: network failures and non-2xx responses
// become `Error` with a best-effort server message, so pages can `catch` once.
// credentials:include carries the backend's HttpOnly vmr_token cookie (set on
// login) alongside the Authorization header — either credential suffices.
// A 401 bounces to /login?next=<where-you-were> (client-side only): the
// session is gone, so staying on a data page would only render error cards.
// Auth flows (login page, session watchdog) must NOT use fetchApi — they read
// 401s as data and would loop.
function bounceToLoginOn401(status: number) {
  if (status !== 401 || typeof window === "undefined") return;
  try {
    const loc = window.location;
    if (loc.pathname.startsWith("/login")) return;
    // P2: drop the dead credential first — otherwise the stale Bearer keeps
    // riding on the login page's own probes and background fetches until its
    // /auth/me validation converges, and auth listeners never fire.
    // Each step is independently guarded (test stubs may omit dispatchEvent).
    try { localStorage.removeItem("vmr_token"); localStorage.removeItem("vmr_user"); } catch {}
    try { notifyAuthChange(); } catch {}
    loc.assign(`/login?next=${encodeURIComponent(loc.pathname + loc.search)}`);
  } catch { /* non-browser stub */ }
}

export async function fetchApi<T = any>(path: string, init?: RequestInit & { json?: any }): Promise<T> {
  const headers: Record<string, string> = { ...authHeaders(), ...(init?.headers as Record<string, string>) };
  let body = init?.body;
  if (init?.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.json);
  }
  const res = await fetch(`${getApiBase()}${path}`, { ...init, credentials: "include", headers, body });
  bounceToLoginOn401(res.status);
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    // The server's machine-readable fields ride along on the error. Purely
    // additive: `message`/`status` are unchanged, but a caller can now tell
    // a REFUSAL (a duplicate task, a terminal finding) from a failure without
    // re-fetching. Dropping them is what made every refusal look like a
    // generic "409 Conflict" in the console.
    let code: string | undefined;
    let details: unknown;
    try {
      const j = await res.json();
      if (j?.error) msg = typeof j.error === "string" ? j.error : JSON.stringify(j.error);
      if (typeof j?.code === "string" && j.code.trim()) code = j.code.trim();
      if (j?.details !== undefined && j?.details !== null) details = j.details;
    } catch { /* non-JSON error body */ }
    const err = new Error(msg) as Error & { status?: number; code?: string; details?: unknown };
    err.status = res.status;
    if (code) err.code = code;
    if (details !== undefined) err.details = details;
    throw err;
  }
  if (res.status === 204) return undefined as unknown as T;
  return res.json().catch(() => undefined as unknown as T);
}

// Raw-response sibling for non-JSON payloads (CSV export, evidence bundle
// download): same base URL, auth headers, credentials:include and shared
// 401 → /login bounce — callers keep their ok/content-type checks.
export async function fetchRaw(path: string, init?: RequestInit): Promise<Response> {
  const headers: Record<string, string> = { ...authHeaders(), ...(init?.headers as Record<string, string>) };
  const res = await fetch(`${getApiBase()}${path}`, { ...init, credentials: "include", headers });
  bounceToLoginOn401(res.status);
  return res;
}
