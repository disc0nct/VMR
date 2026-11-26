# Frontend docs

This directory holds the feature docs for the Next 16 console in `frontend/`
(VMR Console, port 3000). Everything here describes the client: the App Router
routes, the API client, the UI system, and what the pages do.

| File | Covers |
|---|---|
| [`routes.md`](routes.md) | The App Router routes: `frontend/app/**` + `page.tsx` + purpose |
| [`api-client.md`](api-client.md) | `components/api.ts`: base URL resolution, auth headers, runtime override, response contract |
| [`ui-system.md`](ui-system.md) | HeroUI v3 compounds, Tailwind v4 tokens, `components/ui.tsx`, `components/widgets.tsx`, shell + RBAC |
| [`../deployment.md`](../deployment.md) | Windows launchers, Docker profiles, `setup-onprem.sh` |
| [`../security.md`](../security.md) | Auth model, credentials, mTLS, PKI, vault, CSRF/CSP, origin allow-lists |
| [`../testing.md`](../testing.md) | Verification architecture (backend + frontend + Go + contract suites) |
| [`../architecture.md`](../architecture.md) | Repo map, flows, data model, runtime topology |
| [`../README.md`](../README.md) | Docs directory map — start here |

Pages are referenced by route (`/findings`) or by file path (`frontend/app/findings/page.tsx`).
