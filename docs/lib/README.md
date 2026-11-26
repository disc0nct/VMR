# `docs/lib/` — backend library reference

Reference map of `backend/src/lib/*.ts` (non-test files), grouped the way
`docs/architecture.md` groups `lib/` (§ "`lib/` is grouped by responsibility").
Each group gets its own page below; each page lists purpose, key exports,
invariants and related files. Only what the code contains is stated here.

## Groups

| Page | Group | Files |
|---|---|---|
| [database.md](database.md) | Database boundary | `db.ts`, `prisma.ts`, `json-field.ts`, `denormalize.ts` |
| [derivations.md](derivations.md) | Single derivations | `statuses.ts`, `finding-package.ts`, `finding-risk.ts`, `risk.ts`, `version.ts`, `windows-os.ts`, `policy.ts`, `tenant.ts`, `agent-binary.ts`, `finding-index.ts` |
| [security.md](security.md) | Security | `pki.ts`, `mtls.ts`, `csp.ts`, `csrf.ts`, `vault.ts`, `vault-transit.ts`, `session.ts`, `totp.ts`, `cap.ts`, `idempotency.ts`, `errors.ts`, `deploy-contract.ts`, `net.ts`, `realtime.ts`, `oidc.ts` |
| [wire-contracts.md](wire-contracts.md) | Wire contracts | `command-envelope.ts`, `result-proof.ts`, `artifact-manifest.ts`, `command-store.ts`, `remediation-contract.ts` |
| [operations.md](operations.md) | Operations | `operation-run.ts`, `audit-chain.ts`, `agent-mirror.ts`, `msu-urls.ts`, `msu-store.ts`, `msu-job.ts`, `msu-fetch.ts`, `msu-egress.ts`, `offline-pkg-sources.ts`, `liveness.ts`, `encoding.ts`, `hash.ts`, `cache.ts`, `file-digest.ts`, `connectors.ts`, `redis-shared.ts`, `playbooks.ts` |

Read order for a cross-cutting feature (e.g. a remediation dispatch):
wire-contracts → database → security (pki/command-envelope) → operations.
