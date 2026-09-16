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
function resolveApiBase(): string {
  try {
    const rt = typeof window !== "undefined" ? String((window as any).__VMR_API_URL || "").trim() : "";
    if (rt) return rt.replace(/\/$/, "");
  } catch { /* ignore */ }
  return (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");
}

export const API = resolveApiBase();

export function getToken(): string | null {
  return typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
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
export async function fetchApi<T = any>(path: string, init?: RequestInit & { json?: any }): Promise<T> {
  const headers: Record<string, string> = { ...authHeaders(), ...(init?.headers as Record<string, string>) };
  let body = init?.body;
  if (init?.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.json);
  }
  const res = await fetch(`${API}${path}`, { ...init, credentials: "include", headers, body });
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const j = await res.json();
      if (j?.error) msg = typeof j.error === "string" ? j.error : JSON.stringify(j.error);
    } catch { /* non-JSON error body */ }
    const err = new Error(msg) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }
  return res.json().catch(() => undefined as unknown as T);
}
