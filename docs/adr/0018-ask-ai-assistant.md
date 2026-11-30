# ADR 0018 — Ask AI floating assistant (read-only, BYOK, pointer-only)

Date: 2026-11-28
Status: Accepted — implemented; Task 11 verification and independent quality pass complete (2026-11-28); Part A context-preview follow-up added 2026-11-28; Part B opt-in encrypted threads added 2026-11-29; Part C configurable usage-cost estimates added 2026-11-30
Scope: `docs/superpowers/specs/2026-11-27-ask-ai-assistant-design.md`
Plan: `docs/superpowers/plans/2026-11-27-ask-ai-assistant.md`
Decision record: `docs/decisions/2026-11-27-ai-assistant-credentials-and-egress.md`

This ADR is the delivery and verification record. The linked decision record is
authoritative for the security contract; this ADR does not restate or supersede
it.

## Phase 1 — Provider catalog, pinned egress, and streaming adapters

Delivered: the provider preset catalog (including NVIDIA NIM), OpenAI-compatible
and Anthropic request/response profiles, incremental SSE parsing, typed
sanitized provider errors, per-request DNS/IP pinning, exact local-origin
allowlisting, redirect refusal, timeout/byte caps, caller abort, and the
production-refused in-process test fixture. The existing public-destination
transport gained a bounded streaming sibling rather than reusing its buffered
response path.

Remains stubbed: real external-provider egress was not exercised locally; tests
use explicit transports or the guarded fixture. Proxy-aware pinned egress is a
deliberate non-goal, so the direct path does not inherit `HTTPS_PROXY`.

## Phase 2 — Persistence, credentials, and tenant configuration

Delivered: `AiCredential`, `AiTenantConfig`, and `AiUsageDaily` in both Prisma
schemas and both migration trees; secret-box v2 envelopes with AI-specific AAD;
key/endpoint scope binding; secret-free metadata and audit; key-ring rotation
with compare-and-swap; tenant-scoped feature policy; and usage-only completion
persistence. No default server-side chat history was added; opt-in owner threads
arrived in Part B below.

Remains stubbed: native PostgreSQL migration execution is unverified locally
because no PostgreSQL URL or Docker daemon is available. The provider-gated test
skipped explicitly and CI must execute that half. KMS/HSM integration,
distributed vault locking, and automatic key rotation remain outside this phase.

## Phase 3 — Context, prompt, routes, and controls

Delivered: pointer-only finding/device context re-resolved under the caller's
tenant; `off`, `metadata_only`, and explicit-admin `full` projections; bounded
and redacted context; server-owned navigation/remediation knowledge; normalized
`meta`/`delta`/`done`/`error` SSE; RBAC; rate/concurrency limits; soft token-cap
preflight; backpressure; no-domain-write behavior; and the operator kill switch.
Four feature flags are backend-enforced; `actionChipsEnabled` is
server-controlled and console-enforced.

Remains stubbed: `VMR_AI_MAX_OUTPUT_TOKENS`,
`VMR_AI_USER_REQUESTS_PER_MIN`, and `VMR_AI_TENANT_MAX_CONCURRENT` are forwarded
and documented but intentionally inert. The current fixed limits remain active.
The token cap is soft and bounded in-flight concurrency can overshoot it.

## Phase 4 — Console assistant, settings, and deterministic actions

Delivered: the persistent non-modal assistant; a credential cockpit with an
active-source summary, segmented scope, aligned Provider/Model controls, model
metadata, collapsible team endpoint settings, live feedback/verification, and a
persistent actions/delete-confirmation footer; a chat experience with a
context-transparency capsule, deterministic quick starts and follow-ups,
per-answer provenance, copy/regenerate, local transcript export, inline
recovery, a finding-drawer Ask AI handoff, and a Settings usage summary; quick
model switching; provider-backed model dropdown with manual fallback; five
Settings controls at that phase (six with Part B history); finding/device pointer wiring; deterministic role-filtered
action chips; plain-text rendering; Stop/retry/clear lifecycle; keyboard/focus
behavior; sanitized errors; and mobile viewport bounds.

Remains stubbed: no known feature stub in the console path. Provider quality,
local-model hardware, and cloud-provider retention terms remain operator
responsibilities. Model output remains advisory and can still be wrong.

## Phase 5 — Operations, deployment, and documentation

Delivered: optional backend-only `VMR_AI_*` forwarding with empty defaults,
optional vault-ring forwarding, no model-server service or new mandatory
production secret, runbook/security/architecture/testing documentation, the
credential/egress decision record, collected Playwright coverage, and this ADR.
Credential/config/model-management routes remain available under
`VMR_AI_DISABLED=1`; the kill switch disables chat/test and assistant visibility.

Remains stubbed: the Bash installer idempotency suite could not run because WSL
has no installed distribution. Docker CLI is unavailable. The independent
`audit-paging.spec.ts` zero-request failure and the TLS smoke's low-entropy
`VAULT_MASTER_KEY` fixture failure remain pre-existing baselines, not hidden or
reclassified as passes.

## Part A follow-up — context preview and deterministic citations (2026-11-28)

Design: `docs/superpowers/specs/2026-11-28-ai-context-citations-threads-design.md`,
Part A. Plan: `docs/superpowers/plans/2026-11-28-ai-context-citations-threads.md`
(Tasks 1–4).

Delivered: a server-resolved `GET /ai/context-preview` manifest (pointer, label,
effective policy, truncation flag, included field names, and server-built
grounding links; never values) with `404 AI_CONTEXT_NOT_FOUND` for
unknown/foreign records; `Cache-Control: no-store` before authentication so
every outcome is non-cacheable; the shared model-discovery 10/user/minute
bucket; and no provider call, durable write, or audit row. Chat SSE `meta` now
carries the exact per-turn `contextPreview` (or `null`). The console debounces
one preview read per pointer/policy change while open and configured, aborts
superseded reads, distinguishes a stale request from a completed mismatched
manifest, renders named field groups and `Grounded in` links, labels truncated
manifests as approximate, keeps per-answer citations from that answer's meta,
never parses model text for links, and includes grounding in the transcript
export. `isAiContextPreview` refuses unsafe hrefs and malformed manifests.

Pinned by: `backend/src/modules/ai/context.test.ts`,
`backend/src/modules/ai/routes.test.ts`,
`backend/src/modules/ai/schemas.test.ts`,
`frontend/components/ai-assistant.test.tsx`,
`frontend/lib/ai-stream.test.ts`,
`frontend/tests/ai-panel.spec.ts`.

Remains explicit: the preview route is not gated by `assistantEnabled` or
`VMR_AI_DISABLED`; it is a read-only manifest and the console does not call it
while the assistant is hidden. The shared 10/user/minute bucket can surface
`Preview unavailable` under rapid navigation by design (no client retry/poll).
Live truncation in the guarded browser fixture is browser-fulfilled because the
fixture record is far below the model-window cap; backend truncation is covered
by unit tests. Truncation is carried only on the manifest
(`contextPreview.truncated`); the old top-level SSE `meta.truncated` field was
removed as an untyped, unused duplicate. `AiMeta.contextPreview` is required, so
the frontend and backend deploy together; a split rollout rejects every stream
as `AI_INVALID_STREAM`.

### Verification log (Part A, Task 4)

- Backend: `prisma:generate:sqlite` pass; `test:provision` **33/33 migrations, 39
  tables, 0 missing**; typecheck pass; full Vitest **419 files / 3,864 passed, 6
  skipped, 0 failed**; production build pass; migration drift **33 applied, all
  33 on-disk migrations present**.
- Frontend: typecheck pass; ESLint **0 errors** (pre-existing warning baseline);
  full Vitest **95 files / 1,367 tests passed**; production `next build` pass
  with `NEXT_PUBLIC_API_URL=http://localhost:3001/api/v1`.
- Contracts: documentation **24/24**; production deployment **14/14**.
- Rebuilt live stack (fixture transport, no deployment credential): collected
  `ai-panel.spec.ts` **1 passed (33.9 s)** covering finding/device previews,
  per-answer citations, context-off, truncation, and 390×844 bounds; manual
  browser check confirmed the no-provider disclosure (`No provider is
  configured. Nothing will be sent with your next message.`) and screenshots
  were refreshed. Stack stopped; ports 3000/3001 free.
- Revert proofs (byte-exact restores checked by SHA-256): the stale-preview
  distinction failed without the `previewRequestedFor` branch; the transcript
  `(Off)` assertion failed when the header used the configured policy; the
  foreign-device 404 arm failed (200) when the device read dropped its tenant
  filter.

## Part B follow-up — opt-in encrypted conversation threads (2026-11-29)

Design: `docs/superpowers/specs/2026-11-28-ai-context-citations-threads-design.md`,
Part B. Plan: `docs/superpowers/plans/2026-11-28-ai-context-citations-threads.md`
(Tasks 5–8).

Delivered: `AiThread`/`AiThreadMessage` in both Prisma schemas and twin
migrations; tenant `historyEnabled` default **false**; secret-box v2 title and
message encryption with `ai-thread:` AADs and rotation participation; owner-only
list/detail/delete with no admin or tenant-wide listing; 100-row keyset-paginated
list; 500-row/1 MiB detail budget and 500-message write ceiling; pre-provider user + hidden assistant
reservation, leased at `max(10 minutes, provider timeout + drain + 60 s)`;
startup/hourly reservation reaping before a strict 30-day `updatedAt` retention
sweep; `done.persisted`; and stored per-turn `contextPreviewJson` manifests with
strict read/write validation. The console adds a sixth admin-only
**Conversation history** switch, a History view with loading/empty/error and
`nextCursor` pagination, resume, confirmed delete, per-conversation save opt-in,
explicit creation-failure draft retention, saved/not-saved state from
`done.persisted`, stored citations on resumed answers, current-pointer behavior
for new prompts, and mobile focus containment. History remains off by default;
existing memory-only chat is unchanged.

Pinned by: `backend/src/modules/ai/threads.test.ts`,
`backend/src/modules/ai/routes.test.ts`,
`backend/src/worker/ai-thread-retention.test.ts`,
`backend/tests/ai-thread-reservation-migration.test.ts`,
`backend/tests/ai-thread-context-preview-migration.test.ts`,
`frontend/components/ai-assistant.test.tsx`,
`frontend/components/ai-feature-settings.test.tsx`,
`frontend/lib/use-ai-chat.test.tsx`,
`frontend/lib/ai-stream.test.ts`,
`frontend/tests/ai-panel.spec.ts`.

Explicit boundaries: a tenant flag is not consent to persist every chat; the
per-conversation opt-in is required. No admin transcript exists. Disabling the
tenant flag stops new creates/appends/mode turns, preserves owner reads/deletes,
and does not erase data; a turn already reserved before the flag changed still
finishes and persists. One in-flight turn per thread, two rows per turn, 500
physical messages maximum. Detail is the newest messages within 500 rows and
1 MiB estimated plaintext, ascending, with `truncated` naming omitted older
turns. Thread text is absent from audit/log/analytics payloads. A
post-stream storage failure retains the delivered answer and reports
`persisted:false`; it is never silently retried as a memory-only write. On a
normal/retry saved turn a user Stop reports not saved, while an error renders
**Not saved — the last turn failed.** even if a partial answer remains.
Regenerate is the exception: its error/Stop restores the previous saved answer
and shows **Saved — previous answer was kept.** (or the not-saved variant when
that prior answer was unsaved). A resumed thread whose last visible turn is an
unanswered user row offers Retry. Disabling tenant history during an in-flight
saved turn keeps the association until that turn settles, then clears it,
avoiding a false not-saved claim for a turn the backend may persist; a later
local send clears retained saved-error context. Saved Retry/Regenerate sends `threadMode` with `threadId`
and no message/history: retry reuses the stored user row and creates one answer,
regenerate leases/replaces the existing assistant row and keeps/restores the
old answer on failure, persistence failure or Stop. A saved
`done.persisted:false` normal/retry turn offers Retry; regenerate persistence
failure restores the previous saved answer/manifest and reports **New answer
not saved; previous answer kept.** Both preserve one user and one answer locally
and after reload. Terminal `AI_THREAD_TURN_IN_PROGRESS`,
`AI_THREAD_TURN_STATE`, and `AI_THREAD_LIMIT` refuse a repeated mode retry and
offer **Reopen conversation** or **New chat**;
normal/retry shows “Retry was refused — the saved conversation was not changed.”
while regenerate restores and keeps the previous saved answer. Reopen failures
are surfaced inside the error card. Provider/transport/incomplete-stream errors
still offer Retry, and a resumed thread ending on an unanswered user row offers
Retry in the transcript. Local memory-only retry keeps its replace-and-resend
behavior.

### Backend Low-fix follow-up (2026-11-29)

Delivered: one `AI_THREAD_LIMIT` 409 for the 500-message write ceiling on both
normal sends and retry, with `AI_THREAD_TURN_IN_PROGRESS` for a live reservation
and `CONFLICT` only for a lost assistant-reservation fill or a non-empty
`DELETE ?ifEmpty=1` cleanup refusal. A turn authorized and
reserved before `historyEnabled` is disabled is still allowed to complete and
persist; new creates/appends/mode turns refuse while owner reads/deletes remain.
Thread detail now resolves the visible count, reads newest-first in 100-row keyset
pages, charges `ceil(textEnc.length/2)` before decryption, keeps the newest
message even when it alone exceeds the budget, and stops at 500 rows or 1 MiB.
Only retained rows are decrypted, display order stays ascending, and `truncated`
reports omitted older turns.

Accepted minor: a mode turn reserves before the exact token-budget assertion
because its prompt/history must be read under the owner lock. If the cap refuses
the request, the outer cleanup releases the lease before SSE/provider work; the
request may bump `updatedAt` but never calls the provider or leaves a placeholder.
Native PostgreSQL execution remains unverified locally. Pinned by
`backend/src/modules/ai/threads.test.ts` and
`backend/src/modules/ai/routes.test.ts`; the evidence report is
`.superpowers/sdd/2026-11-28-ai-context-citations-threads/followup-3-backend-report.md`.

## Part C — Configurable usage and cost estimates (2026-11-30)

Delivered: `AiUsageDaily.requests` for completions recorded from this release;
tenant-scoped `AiModelPrice` rows; an aggregate-only `GET /ai/usage?from=&to=`
with inclusive UTC days, a 366-day ceiling, `byDay`/`byModel`/tenant-only
`byUser`/`totals`/`prices`, and a configurable estimated cost; and admin-only
`GET`/`PUT`/`DELETE /ai/pricing` with audited upserts/deletes. Rates are
micro-USD per million tokens, products and rounding use `BigInt`, and no
fractional dollars are accumulated. A model without a tenant rate is reported
as `costMicroUsd:null` and counted in `unpricedRequests`; an explicit zero rate
is priced at zero. No vendor price is shipped or seeded. The dashboard is
aggregate-only: it reads no prompts, answers, thread titles/text, context
values, credentials, or provider keys. Costs are estimates, not an invoice.
Pricing/usage responses are non-cacheable on every outcome.

This supersedes the original Part B exclusion of "billing/pricing
calculations": configurable cost estimation is now in scope, while
invoice-grade billing, provider price feeds, and automatic rate updates remain
out. Pinned by `backend/src/modules/ai/usage.test.ts`,
`backend/src/modules/ai/routes.test.ts`, and
`backend/tests/ai-postgres-migration.test.ts`. Native PostgreSQL execution
remains unverified locally.

### Verification log (Part B, Task 8)

- Frontend full Vitest: **95 files / 1,387 tests passed**, 0 failed
  (184.56 s).
- Focused assistant suite: **79/79 passed**; typecheck exit 0.
- ESLint: **0 errors**, 1,610 warning-only findings (the repository's
  warning-by-design API/`any` baseline; no new production warning).
- Production frontend build with
  `NEXT_PUBLIC_API_URL=http://localhost:3101/api/v1`: pass, build id
  `ybrOTHzMDeGyKXh9wPRH7`.
- Backend production build reproduced the verified Task 7b `dist/main.js`
  SHA-256 `8A668BE21859DF59ACE91D76EA344579D3722C4F582A7ADB6750DBCFD77D0A37`;
  no backend source changed in Task 8.
- Contracts: documentation **24/24**, production deployment **14/14**, both
  exit 0.
- Rebuilt isolated live stack on 3100/3101 with the guarded fixture:
  collected `ai-panel.spec.ts` **2/2 passed (47.8 s)**. The preserved assistant
  flow passed in 39.3 s; the history flow passed in 7.6 s after exercising
  disable/default-off, enable, first saved send, `done.persisted`, list,
  reload/resume with stored citations, 390×844 focus/trap/back, confirmed
  delete, and empty history. No external provider or non-VMR origin was
  contacted. Screenshots and logs are in
  `.superpowers/sdd/2026-11-28-ai-context-citations-threads/`; only the two
  owned PIDs were stopped and 3100/3101 were free afterward.
- Revert proofs: the two new race tests failed before their fixes (late resume
  hydrated the transcript after Back; deleting a listed thread left the deleted
  `nextCursor` and did not reload page one), then passed after the changes. The
  history suite also failed on the pre-history build at the missing sixth
  Settings toggle before implementation.
- Self-review browser corrections: removed history-row title clipping, kept the
  header on one line, and compacted the save opt-in after the first full browser
  run showed finding quick starts pushed below the transcript. The final
  39.3 s preserved-flow pass and screenshots confirm the corrected layout.

## Verification log (Task 11)

- Backend SQLite generation/provisioning: pass; 33/33 migrations, 37 model
  tables, required seed rows, and two hash-verified MSU fixtures.
- Backend typecheck and production build: pass.
- Backend full Vitest: **419 files passed; 3,821 tests passed, 6 skipped, 0
  failed**. The first run exposed a test-only substring false positive
  (`Tenant` inside `AiTenantConfig`); `tests/e2e/gate-db.test.ts` now compares
  the exact enumerated missing-model list and the full rerun is green.
- Migration drift: **33 applied, all 33 on-disk migrations present**.
- Explicit T01–T10 release gate: **10/10 passed**.
- Postgres: temp-output Prisma client generated with 37 models including all
  three AI models; SQLite migration behavior passed; native Postgres test
  explicitly skipped for lack of a server.
- Frontend: typecheck pass; ESLint **0 errors / 1,575 warning-only baseline**;
  **95 files / 1,290 tests passed**; production Next build passed with
  `NEXT_PUBLIC_API_URL=http://localhost:3001/api/v1`.
- Agent: `go vet ./...` pass; `go test ./... -count=1` pass; Linux and Windows
  cross-builds pass with installed `go1.27.4 windows/amd64`.
- Contracts: documentation **24/24**, production deployment **13/13**, Compose
  exposure **14/14**, Compose bootstrap **20/20**.
- Revert proof: prior explicit task RED/revert evidence was inventoried across
  every new/changed regression-test group. A fresh integrated revert removed
  the layout assistant mount, made the collected AI spec fail at the Analyst
  FAB, then restored byte-exact SHA-256/git blob/diff stat and passed 1/1.
- Rebuilt-browser checks: compiled `dist/main.js` + `next start` served fresh
  code; Playwright MCP verified signed-out absence, Analyst presence,
  settings/models, real finding/device pointers and chips, fixture chat,
  held-stream Stop freeze, sanitized error, scoped Escape/focus, toggle
  off/on, and 390×844 bounds. The collected AI spec passed in 28.3s.
- Real NVIDIA NIM verification: a live key discovered 23 provider models,
  exposed `nvidia/nemotron-3.5-super-vl-120b-a12b` in the dropdown, saved it,
  and completed a real chat with the exact reply `NVIDIA-OK`. The temporary
  personal credential was deleted afterward and the stack stopped.
- Independent quality pass: the first review found H1/H2 plus five lower
  findings; fixes were verified with two scoped re-reviews. The final verdict
  was APPROVED with no unresolved High/Medium findings. All known baselines
  remained explicit and unchanged.
- Cleanup: fixture credential/tasks/device/finding removed, tenant settings
  restored, `/audit/verify` returned valid, browser tabs closed, and the live
  stack stopped with ports 3000/3001 free.

## Files changed

Summary: 122 feature/verification paths — 52 modified tracked paths excluding
the pre-existing `agent/dist/trivy/trivy-meta.json` user change, 69 new paths,
and this ADR. The full path-level inventory and exact command output are in
`.superpowers/sdd/ask-ai-floating-assistant/task-11-report.md`.

- Backend: `src/modules/ai/**`, pinned streaming support in
  `src/lib/public-destination.ts`, AI error/logging/rate-limit/vault/main
  integrations, both schemas and migration trees, and backend regression tests.
- Frontend: assistant/settings/page-context/action/SSE/chat modules,
  findings/device/settings/layout wiring, shared hook-host support, and
  behavioral/Playwright tests.
- Contracts/deployment: CI collection, root Playwright config, Compose/env
  examples, and executable deployment tests.
- Documentation: architecture, database, security, runbook, deployment,
  testing, module/flow docs, decision record, design/plan, `AGENTS.md`, and ADR.
- No new runtime dependency, plaintext production credential, secret env-file
  edit, source-text-only production test, or Task 11 write to `agent/dist`.

## Residual concerns and rollout

1. Prompt injection can still produce incorrect advice; the model has no tools
   and cannot mutate VMR domain state.
2. Cloud providers apply their own retention terms. `off` suppresses record
   context, not the user's message or provider traffic.
3. The token cap is soft; the pinned direct path does not inherit `HTTPS_PROXY`;
   local-model availability and vault-key escrow remain operator responsibilities.
4. Native Postgres execution and the Bash installer suite need CI/tooling that
   is unavailable on this Windows host.
5. The independent audit-paging zero-request failure and TLS smoke's unchanged
   low-entropy fixture remain follow-ups outside Ask AI.
6. The independent quality pass found H1/H2 and five lower findings; all were
   fixed and the final scoped re-review returned APPROVED with no unresolved
   High/Medium finding. Native Postgres execution and unavailable host tooling
   remain explicit limitations above, not product passes.
7. Context preview/citations and opt-in encrypted threads passed their final
   whole-plan review with no unresolved Critical/High/Medium findings. The
   ceiling/in-progress distinction, the mid-turn history-disable decision, the
   thread-detail byte budget, and the console empty-thread cleanup (atomic
   `DELETE ?ifEmpty=1` plus a cleanup-pending gate) were delivered in the
   Low-fix follow-ups. No Low follow-up remains. None was a correctness,
   privacy, or authorization defect.

Rollout: deploy migrations with `VMR_AI_DISABLED=1`; verify/escrow the vault
master/ring keys; configure an allowlisted local provider first; enable an
admin/analyst pilot; review context policy and provider retention before cloud
use. Tenant admins can disable features without redeploy, and
`VMR_AI_DISABLED=1` remains the instant chat/test rollback. No schema rollback is
required; keep ciphertext backups and separately escrowed keys intact.
