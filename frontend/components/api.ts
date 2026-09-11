// Central API client — single source of truth for the backend base URL,
// auth headers and error-shaped fetches. Replaces 20+ per-page duplicates
// of `process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1"`.
//
// Keeps the trailing-slash normalization that most call sites already
// applied (`${API}/path` concatenation style stays valid everywhere).

export const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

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
export async function fetchApi<T = any>(path: string, init?: RequestInit & { json?: any }): Promise<T> {
  const headers: Record<string, string> = { ...authHeaders(), ...(init?.headers as Record<string, string>) };
  let body = init?.body;
  if (init?.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.json);
  }
  const res = await fetch(`${API}${path}`, { ...init, headers, body });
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
