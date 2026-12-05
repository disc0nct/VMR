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

export type AssetExposure = {
  exposure: number;
  internetFacing: boolean;
  source: "operator" | "observed";
  listeningPorts: number;
  runningServices: number;
};

export type RiskModel = { enabled: boolean; version: "v1" | "v2" };

export type DeviceContextPayload = {
  id: string;
  hostname?: string;
  criticality: number;
  group: string;
  owner: string | null;
  environment: string | null;
  internetFacing: boolean | null;
  portsAt?: string | null;
  assetExposure?: AssetExposure;
  riskModel?: RiskModel;
};

export type DeviceContextUpdate = Pick<DeviceContextPayload, "criticality" | "group" | "owner" | "environment" | "internetFacing">;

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

/* ------------------------------------------------------------------ *
 * The successful-response contract
 *
 * A 2xx is not a success until the BODY is usable. The old success path was
 * `res.json().catch(() => undefined)`, so an HTML error page from a reverse
 * proxy, a truncated reply, or a `text/plain` "OK" from a misrouted request
 * resolved to `undefined` and every caller dereferenced it. That transport is
 * what manufactures this campaign's "the console reported a healthy empty
 * state" findings: `d.users || []` turns an unusable body into an empty table,
 * and an empty table is indistinguishable from a real answer.
 *
 * The contract, in three parts:
 *   1. `fetchApi<T>()` — the route promises a JSON body. A body that is not
 *      parseable JSON, is JSON `null`, carries a non-JSON content type, or is
 *      a bodiless 204/205 REJECTS with API_CONTRACT_ERROR_CODE. There is no
 *      longer any `undefined` success for a JSON route.
 *   2. `fetchNoContent()` — reserved for a route DECLARED 204-only. It accepts
 *      204/205 (and a 2xx with an empty body) and REJECTS a body it did not
 *      expect, so a 204-only route that quietly starts answering with a payload
 *      is caught instead of silently ignored. Verified against the backend: no
 *      route in `backend/src/modules/*` emits 204 today, so this helper is
 *      deliberately wired to NOTHING until one is declared.
 *   3. `requireArrayField()` / `requireArrayBody()` — the minimum shape a route
 *      promises, checked at the call boundary so a `{}` body becomes an error
 *      state and never an empty list.
 *
 * The typed error carries the HTTP status and content type and NEVER the body
 * itself: a proxy error page can carry a session cookie or an internal URL, and
 * an error toast is the wrong place to reprint it.
 * ------------------------------------------------------------------ */

/** The stable `code` every API-contract rejection carries. */
export const API_CONTRACT_ERROR_CODE = "INVALID_API_RESPONSE";

export type ApiContractError = Error & {
  /** The HTTP status the transport DID answer with, when it reported one. */
  status?: number;
  code: typeof API_CONTRACT_ERROR_CODE;
  details?: { reason: string; httpStatus: number | null; contentType: string; path: string };
};

/** The tail every transport-level contract message carries. */
const CONTRACT_TAIL = "A proxy error page or truncated reply, not an empty result.";
/** The tail a SHAPE failure carries — the API answered, just not with the data. */
const SHAPE_TAIL = "A proxy error page, a truncated reply or a changed route — not an empty result.";

function responseStatus(res: unknown): number | null {
  const s = (res as { status?: unknown } | null)?.status;
  return typeof s === "number" && Number.isFinite(s) ? s : null;
}

/** "" when the transport reported no content type at all — never guessed. */
function responseContentType(res: unknown): string {
  try {
    const headers = (res as { headers?: { get?: (k: string) => string | null } } | null)?.headers;
    if (!headers || typeof headers.get !== "function") return "";
    return String(headers.get("content-type") || "").trim();
  } catch {
    return "";
  }
}

/**
 * "API returned 200 (text/html)" — the transport's OWN answer, as the lead of
 * a message. The media type is trimmed to its type/subtype so the operator
 * reads "text/html" rather than the full header line; `details` keeps the
 * literal value.
 */
function answeredWith(res: unknown): string {
  const status = responseStatus(res);
  const contentType = responseContentType(res);
  const mediaType = contentType ? contentType.split(";")[0].trim() : "";
  return `API returned ${status === null ? "an unreadable response" : status}${mediaType ? ` (${mediaType})` : ""}`;
}

/**
 * JSON, and the registered structured-suffix variants Express never emits but
 * a gateway in front of it might: `application/json`, `text/json`,
 * `application/problem+json`, `application/vnd.api+json`.
 */
function isJsonContentType(contentType: string): boolean {
  return /(?:^|[/+])json\b/i.test(contentType);
}

/** The TYPE of a value, never its content — an error message must not echo a body. */
function describeJsonShape(value: unknown): string {
  if (value === undefined) return "nothing";
  if (value === null) return "null";
  if (Array.isArray(value)) return "a list";
  if (typeof value === "object") return "an object";
  return `a ${typeof value}`;
}

function contractError(message: string, reason: string, path: string, httpStatus: number | null, contentType: string): ApiContractError {
  const err = new Error(message) as ApiContractError;
  if (httpStatus !== null) err.status = httpStatus;
  err.code = API_CONTRACT_ERROR_CODE;
  err.details = { reason, httpStatus, contentType, path };
  return err;
}

/** True for any rejection produced by this contract (transport or shape). */
export function isApiContractError(e: unknown): boolean {
  return !!e && typeof e === "object" && (e as { code?: unknown }).code === API_CONTRACT_ERROR_CODE;
}

/**
 * One sentence an operator can act on, for any failed API call. A contract
 * rejection keeps its own diagnostic message; a refusal keeps the server's; a
 * transport failure says exactly that and never guesses which one it was.
 */
export function describeApiFailure(e: unknown, fallback = "The request failed."): string {
  if (isApiContractError(e)) return String((e as Error).message || fallback);
  const err = e as { status?: number; message?: string } | null;
  if (err && typeof err.status === "number") {
    const msg = String(err.message || "").trim();
    return msg ? `Failed (${err.status}): ${msg}` : `Failed (${err.status})`;
  }
  return fallback;
}

/**
 * The list a route promises under `field`, or a contract error.
 *
 * A MISSING key is a failure, not an empty list: `{}` from a broken transport
 * is exactly the body that used to render a healthy empty table. An explicit
 * empty list (`{ users: [] }`) is a real answer and passes.
 */
export function requireArrayField<T = any>(body: unknown, field: string, path: string): T[] {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw contractError(
      `The response does not match the contract: expected a JSON object carrying a "${field}" list, got ${describeJsonShape(body)} (${path}). ${SHAPE_TAIL}`,
      `no "${field}" list in the body`,
      path, null, "",
    );
  }
  const value = (body as Record<string, unknown>)[field];
  if (!Array.isArray(value)) {
    throw contractError(
      `The response does not match the contract: expected "${field}" to be a list, got ${describeJsonShape(value)} (${path}). ${SHAPE_TAIL}`,
      `"${field}" is not a list`,
      path, null, "",
    );
  }
  return value as T[];
}

/** A route whose whole body is the list (GET /lifecycle/horizons). */
export function requireArrayBody<T = any>(body: unknown, path: string): T[] {
  if (!Array.isArray(body)) {
    throw contractError(
      `The response does not match the contract: expected a JSON list, got ${describeJsonShape(body)} (${path}). ${SHAPE_TAIL}`,
      "the body is not a list",
      path, null, "",
    );
  }
  return body as T[];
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

// The non-2xx envelope, shared by fetchApi and fetchNoContent so the two can
// never drift on what a refusal looks like to a caller.
async function httpError(res: Response): Promise<Error & { status?: number; code?: string; details?: unknown }> {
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
  return err;
}

function requestInit(init?: RequestInit & { json?: any }): { headers: Record<string, string>; body: BodyInit | null | undefined } {
  const headers: Record<string, string> = { ...authHeaders(), ...(init?.headers as Record<string, string>) };
  let body = init?.body;
  if (init?.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.json);
  }
  return { headers, body };
}

// A caller-supplied `init.signal` reaches `fetch` (the `...init` spread below),
// and that is the supported way to cancel a request the console no longer
// wants - specifically the superseded reads in `lib/latest-request.ts`. It is a
// load-bearing consequence of the spread, so it is pinned by a test rather than
// left as an accident: `lib/latest-request.test.ts` asserts against THIS
// function, with a real `fetch` binding, that the signal object it hands over is
// the one `fetch` receives, and that aborting it rejects the request.
//
// A signal alone is NOT a correctness mechanism. Cancelling a request that has
// already answered changes nothing, and a response the caller ignored is still a
// response - so a page that wants "only the newest answer may write state" must
// ALSO version its writes. Aborting prevents wasted work; versioning prevents
// the wrong answer; they fail differently and neither stands in for the other.
export async function fetchApi<T = any>(path: string, init?: RequestInit & { json?: any }): Promise<T> {
  const { headers, body } = requestInit(init);
  const res = await fetch(`${getApiBase()}${path}`, { ...init, credentials: "include", headers, body });
  bounceToLoginOn401(res.status);
  if (!res.ok) throw await httpError(res);
  // 204/205 must carry no body, so a JSON route answering with one has stopped
  // being the route this client knows. Verified against the backend: nothing
  // in `backend/src/modules/*` emits 204, so no legitimate caller is here.
  if (res.status === 204 || res.status === 205) {
    throw contractError(
      `${answeredWith(res)} — this route promises a JSON body but the server answered with no content (${path}). ${CONTRACT_TAIL}`,
      "no content from a route that promises a JSON body",
      path, responseStatus(res), responseContentType(res),
    );
  }
  // A content type that is present and is not JSON is the transport telling us
  // the body is not what it claimed (a proxy's HTML 200, a misrouted text/plain
  // "OK"). Refusing on the header alone gives the operator the DIAGNOSIS
  // instead of a bare "unexpected token < in JSON".
  const contentType = responseContentType(res);
  if (contentType && !isJsonContentType(contentType)) {
    throw contractError(
      `${answeredWith(res)} — this route promises a JSON body (${path}). ${CONTRACT_TAIL}`,
      `non-JSON content type ${contentType}`,
      path, responseStatus(res), contentType,
    );
  }
  let parsed: unknown;
  try {
    parsed = await res.json();
  } catch {
    throw contractError(
      `${answeredWith(res)} — the body was not valid JSON (${path}). ${CONTRACT_TAIL}`,
      "body is not valid JSON",
      path, responseStatus(res), contentType,
    );
  }
  // `null` parses, so only the catch used to catch it — and every caller then
  // read `null.devices`. The backend never answers a success with `null`
  // (checked: no `res.json(null)` / bare `res.json()` in any route), so this
  // is drift, not a contract.
  if (parsed === null || parsed === undefined) {
    throw contractError(
      `${answeredWith(res)} — the body was JSON null (${path}). ${CONTRACT_TAIL}`,
      "body is JSON null",
      path, responseStatus(res), contentType,
    );
  }
  return parsed as T;
}

/**
 * For a route DECLARED 204-only. Resolves `{ ok: true }` on 204/205 (or a 2xx
 * whose body is empty — some gateways rewrite 204 to 200) and REJECTS a body
 * the route was never supposed to send, so a silent contract change on either
 * side of the wire is an error rather than a shrug.
 *
 * Deliberately wired to nothing today: verified across
 * `backend/src/modules/*` that no route emits 204, so the honest answer to
 * "which endpoint is 204-only?" is none. A route that adopts 204 gets this
 * helper, and `fetchApi` then rejects it if it ever starts sending JSON again.
 */
export async function fetchNoContent(path: string, init?: RequestInit & { json?: any }): Promise<{ ok: true }> {
  const { headers, body } = requestInit(init);
  const res = await fetch(`${getApiBase()}${path}`, { ...init, credentials: "include", headers, body });
  bounceToLoginOn401(res.status);
  if (!res.ok) throw await httpError(res);
  if (res.status === 204 || res.status === 205) return { ok: true };
  const contentType = responseContentType(res);
  let text = "";
  try { text = await res.text(); } catch { text = ""; }
  if (text.trim() !== "") {
    throw contractError(
      `${answeredWith(res)} — this route is declared 204-only but the server sent a body (${path}). The body is unreadable to a caller that was promised no content.`,
      `unexpected body on a 204-only route`,
      path, responseStatus(res), contentType,
    );
  }
  return { ok: true };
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
