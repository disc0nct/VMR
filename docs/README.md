# Docs — VMR (Vulnerability Management & Remediation, on-prem)

| Topic | File | Covers |
|---|---|---|
| Frontend | [`frontend/README.md`](frontend/README.md) + [`frontend/`](frontend/) | The console: routes, API client, UI system |
| Security | [`security.md`](security.md) | Auth model, credentials, mTLS, PKI, vault, CSRF/CSP, origin allow-lists, deploy contract |
| Deployment | [`deployment.md`](deployment.md) | Windows launchers, Docker profiles, `setup-onprem.sh` |
| Testing | [`testing.md`](testing.md) | Verification architecture (backend + frontend + Go + contract suites) |
| Architecture | [`architecture.md`](architecture.md) | Repo map, stack, data model, runtime topology, cross-language contracts, invariants |
| API & OpenAPI | [`api/README.md`](api/README.md) + [`api/openapi.json`](api/openapi.json) | Route map, generated OpenAPI 3.1 contract (213 operations), cross-language wire contracts |
| Database | [`database.md`](database.md) | Dual-provider schema rules, Prisma models, PostgreSQL parity gate |
| Workers | [`workers.md`](workers.md) | Background worker registry, cadences and jobs |
| Flows | [`flows/`](flows/) | End-to-end flow narratives (inventory, remediation, audit chain, posture) |
| Library internals | [`lib/README.md`](lib/README.md) | `backend/src/lib/` derivations, operations and security helpers |
| Install | [`install.md`](install.md) | Operator-facing install runbook |
| Runbook | [`runbook.md`](runbook.md) | Operations runbook |
| Ops runbooks | [`runbook-mtls-ca.md`](runbook-mtls-ca.md) | mTLS CA operations |
| ADR | [`adr/`](adr/) | What shipped, what is stubbed |
| Decisions | [`decisions/`](decisions/) | What is TRUE — guard-referenced decisions |
| Audits | [`audits/`](audits/) | Findings ledger (authoritative Status column) |
| Plans | [`superpowers/plans/`](superpowers/plans/) | Remediation task definitions |
| Field tests | `field-test-*.md`, `docs/playbooks/` | Validation playbooks + regression runs |

## Where design truth lives

Four questions, four places (see [`architecture.md`](architecture.md#where-design-truth-lives)):

- **`docs/audits/`** — "What is known to be wrong?" (findings ledger)
- **`docs/adr/`** — "What did we ship, what is still stubbed?"
- **`docs/decisions/`** — "What is TRUE, and how would we know if it stopped being true?"
- **`docs/superpowers/plans/`** — "What is the remediation task?"
