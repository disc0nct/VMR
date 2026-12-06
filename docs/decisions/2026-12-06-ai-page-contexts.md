# Page pointers widen AI context without widening trust

Date: 2026-12-06
Status: Accepted — operator request after the assistant answered "no context" on pages with no finding/device pointer
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/modules/ai/context.ts` (page resolvers, enriched projections),
`backend/src/modules/ai/schemas.ts`, `backend/src/modules/ai/types.ts`,
`frontend/components/page-context.tsx` (pathname-derived fallback pointer),
`frontend/components/ai-assistant.tsx`, `frontend/lib/ai-types.ts`
Pinned by: `backend/src/modules/ai/context.test.ts` (page aggregates, tenant isolation,
role gating, policy tiers), `frontend/components/page-context.integration.test.tsx`
(fallback derivation), `frontend/components/ai-assistant.test.tsx`

```json
{
  "decision": "A page pointer {type:'page', id:<allowlisted route>} joins finding/device pointers. The client supplies only the route key; the server resolves tenant-scoped aggregates for that route, role-gated by the route's own allowlist. A record pointer always wins over the page fallback. Policy tiers are unchanged in meaning: off = zero bytes, metadata_only = aggregates/counts/registries, full = aggregates plus bounded detail lists.",
  "pageRoutes": ["/", "/findings", "/devices", "/scans", "/remediations", "/posture", "/eol", "/reports", "/policies", "/users", "/audit", "/integrations", "/settings"],
  "unchanged": [
    "clients never supply record data, evidence, system prompts, provider URLs or keys",
    "tenant scope is resolved server-side for every read; foreign-tenant records stay 404",
    "off/metadata_only/full caps (8000/24000) and truncation reporting",
    "secrets, raw evidence/command output, host IPs and enrollment material never enter context at any tier",
    "context-preview remains a field-name manifest with no values, no-store, ungated by assistantEnabled"
  ],
  "boundaries": [
    "Page aggregates are snapshots computed at request time (Reports reuses computeSummaryData for the 30d window); audit integrity verification is never run for a context snapshot",
    "Detail lists are take-capped (5-20 rows) and redacted through the same safeText projection; list truncation additionally applies via fitModelText",
    "Device metadata gained OS/criticality/group/lifecycleState and exact per-status finding counts; hostname, agent facts, posture detail and software count remain full-tier"
  ]
}
```

## Why

Before this change the assistant was context-less on every page except a
selected finding/device, so ordinary questions ("how many critical findings
do we have?", "what's our SLA compliance?", "which hosts are past EOL?")
answered "unknown" even though the same console pages displayed the
answers. The grounding rule is correct; the context feeding it was too
narrow. Page pointers widen coverage without widening trust: the client
still supplies only a bounded key, data is still resolved server-side
under the caller's tenant, and the route's own role allowlist gates the
more sensitive pages (Users is SuperAdmin-only, as its route is).

## Check a change against this

- Does a new context source take any datum from the client beyond the
  pointer key? Then it violates this decision.
- Does a page resolver read outside the caller's tenant, skip the route
  role gate, or emit a secret/raw-output/IP field at any tier? Violation.
- Does a detail list lack a take cap or the safeText projection? Violation.

## Automation gap

Page resolver outputs are pinned by `context.test.ts` for the dashboard,
findings, devices, reports, settings, and users-gate paths. The remaining
page resolvers (scans, remediations, posture, eol, policies, audit,
integrations) share the same helpers and tenant/role plumbing but are not
each individually asserted; a resolver that returned another tenant's
aggregates would only be caught if a test seeded that shape. Named here
rather than implied.
