/* VMR runtime API base override — served as /runtime-config.js.
 *
 * Docker/on-prem operators: point the built console at any backend WITHOUT
 * rebuilding the frontend by editing (or volume-mounting) this ONE file:
 *
 *   window.__VMR_API_URL = "https://vmr-backend.example.com:3001/api/v1";
 *
 * Empty string (default below) = use the build-time NEXT_PUBLIC_API_URL.
 * Trailing slashes are trimmed by the client. This file is public on purpose
 * (it carries no secrets — just the backend's address). Reload the console
 * page after editing — the value is read once at app startup.
 */
window.__VMR_API_URL = "";
