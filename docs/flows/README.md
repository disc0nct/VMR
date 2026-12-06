# Flows — index

Operational flows inside the VMR backend. Read the flow doc that matches the question.

| Doc | Covers |
|---|---|
| [`inventory.md`](inventory.md) | Agent POSTs an inventory payload → software upsert, alias-correlation findings, Trivy ingest, resolvers (version-compare, scanner-absence), auto-verify, auto-remediation triggers; the async ingest queue |
| [`remediation.md`](remediation.md) | Task lifecycle: create → dispatch (`dispatchTaskCore`) → signed envelope → delivery (local long-poll authoritative, Redis optional second hop) → agent result (`/remediations/:id/result`) → receipt verification, proof, evidence, breaker, SLA. Includes the command store, timeouts, auto-retry, AWX path |
| [`audit-chain.md`](audit-chain.md) | `appendAudit` / `appendAuditDurable` hash chain, verification, durability boundary, outbox of consumers |
| [`posture.md`](posture.md) | Posture audit requests → signed commands → report ingest → verify; posture remediations: propose → approve → dispatch → applied → verified |
| [`ai-ask.md`](ai-ask.md) | Pointer → tenant re-resolve → policy → server-owned prompt → pinned egress → provider → normalized SSE; read-only persistence boundary |
| `database.md` (sibling of this file, `docs/`) | The SQLite/Postgres duality, Prisma models, and all `OperationRun` kinds |

Cross-cutting primitives: `lib/operation-run.ts` (resumable operation runs + outbox),
`lib/command-store.ts` + `lib/command-envelope.ts` (signed command envelopes),
`lib/result-proof.ts` (device-signed result proofs), `lib/audit-chain.ts` (hash chain
verification), `lib/keyset` (`worker/keyset-cursor.ts`) for walks, `lib/policy.ts`
(`policyScoped`/`policiesScoped`) for policy reads.
