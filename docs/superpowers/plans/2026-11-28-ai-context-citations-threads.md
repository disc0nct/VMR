# AI Context Preview, Citations, and Persistent Threads — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Do not commit unless the user asks.

**Goal:** Add a server-owned context preview with deterministic citations, then opt-in encrypted persistent threads.

**Architecture:** Part A extends the existing server-side context resolver with a values-free manifest and a read-only preview route, then carries the same manifest in per-turn SSE metadata and renders it in the assistant. Part B adds tenant-scoped encrypted thread storage, explicit per-thread opt-in, an incremental chat persistence path, retention, and a history UI. The browser still sends only pointers; it never supplies record context or prompts.

**Tech Stack:** Node >=22.19.0, Express 4, Prisma 5 (SQLite + PostgreSQL), TypeScript, Zod, Next 16, React 19, HeroUI v3, secret-box v2. No new runtime dependencies.

**Spec:** `docs/superpowers/specs/2026-11-28-ai-context-citations-threads-design.md`

**Status:** Implemented and independently approved 2026-11-29. No unresolved Critical/High/Medium findings; four Low follow-ups are recorded in ADR 0018. No commits were created.

## Global Constraints

- Node >=22.19.0; no new runtime dependency.
- Both Prisma schemas and both migration trees must stay in sync; never use `db push`.
- The browser sends only `{type,id}` pointers; never record JSON, system prompts, provider URLs, or keys.
- No model text may create links, actions, or HTML. Citations are server-derived.
- Context preview returns field names and deterministic links, never a second copy of context values, evidence JSON, command output, credentials, or host IPs.
- Thread text and title are sealed with secret-box v2 and included in key rotation.
- `historyEnabled` defaults false. Even when enabled, a user must opt in per thread.
- Threads are owner-only and tenant-scoped; no admin browsing of another user's threads.
- AI remains read-only: no remediation/finding/policy/scan/agent-command writes.
- Use `withDurableWrite`/`withDbWrite` correctly; never hold a DB transaction across a provider call.
- Backend tests use the provisioned per-run test DB with `fileParallelism: false`; stop the live stack before Vitest.
- Frontend tests use `frontend/lib/hook-host.ts`; no source-text assertions.
- Every new regression test must be proven against a revert.
- Sources are UTF-8; use edit/write tools, not PowerShell rewrite commands.
- No commits unless the user asks.

---

## Part A — Context Preview and Citations

### Task 1: Preview manifest in the context resolver

**Files:**
- Modify: `backend/src/modules/ai/types.ts`
- Modify: `backend/src/modules/ai/context.ts`
- Test: `backend/src/modules/ai/context.test.ts`

**Interfaces:**
- Produces:
```ts
export interface AiGroundingLink {
  kind: 'finding' | 'device' | 'evidence' | 'task';
  id: string;
  label: string;
  href: string;
}
export interface AiContextPreview {
  pointer: { type: 'finding' | 'device'; id: string };
  label: string;
  policy: AiContextPolicy;
  truncated: boolean;
  fields: string[];
  grounding: AiGroundingLink[];
}
```
- `ResolvedContext` gains `preview: AiContextPreview`.

- [ ] **Step 1: Write failing context tests**

Add tests in `context.test.ts`:
- metadata finding preview contains `cveId`, `packageName`, `installedVersion`, `fixedVersion`, `cvss`, `severity`, `kev`, `epss`, `status`; does not contain `hostname`, `description`, `evidence`, `remediationTasks`.
- full finding preview contains `hostname`, `os`, `description`, `evidence.kind`, `remediationTasks`, but no raw evidence JSON or command output.
- device preview contains `type`, `findings`, and (full only) `hostname`/`os`.
- truncated context reports `truncated: true`.
- foreign/tenant ids still throw `AI_CONTEXT_NOT_FOUND`.
- finding grounding has `kind:'finding'`, `href` with `deviceId` and CVE query.
- device grounding has `kind:'device'`, `href:'/devices/<id>'`.
- no preview field contains a context value or secret sentinel.

- [ ] **Step 2: Run RED**

Run:
```bash
npx vitest run src/modules/ai/context.test.ts --fileParallelism false --reporter=verbose
```
Expected: FAIL because `ResolvedContext.preview` is absent.

- [ ] **Step 3: Implement the manifest**

In `types.ts`, add the two interfaces. In `context.ts`:
```ts
function flattenFieldNames(value: JsonObject, prefix = ''): string[] {
  const out: string[] = [];
  for (const [key, child] of Object.entries(value)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (Array.isArray(child)) {
      if (child.length > 0) {
        out.push(path);
        if (child[0] && typeof child[0] === 'object' && !Array.isArray(child[0])) {
          out.push(...flattenFieldNames(child[0] as JsonObject, path));
        }
      }
    } else if (child && typeof child === 'object') {
      out.push(path);
      out.push(...flattenFieldNames(child as JsonObject, path));
    } else {
      out.push(path);
    }
  }
  return [...new Set(out)];
}
```
Build `fields` from the projected `data` object after `fitModelText`. Build grounding links:
- finding: select `id`, `deviceId`, `vulnerability.cveId`, `evidencePkg`.
- device: `id`, `hostname`.
Use `encodeURIComponent` for query values. Cap at 5 links. Return `preview` on `ResolvedContext`.

- [ ] **Step 4: Run GREEN**

Run the same focused command; expected PASS.
Then run `npx tsc -p tsconfig.check.json --noEmit`.

- [ ] **Step 5: Revert proof**

Temporarily remove the `preview` return, run the focused file, observe failure, restore byte-exact, rerun green.

---

### Task 2: Preview endpoint and SSE metadata

**Files:**
- Modify: `backend/src/modules/ai/schemas.ts`
- Modify: `backend/src/modules/ai/routes.ts`
- Modify: `backend/src/modules/ai/main.ts` only if the no-store alias needs a new exact path
- Test: `backend/src/modules/ai/routes.test.ts`
- Test: `backend/src/modules/ai/schemas.test.ts`

**Interfaces:**
- Consumes: `resolveAiContext`, `AiContextPreview`.
- Produces: `GET /ai/context-preview?type=finding|device&id=<id>` → `{ preview: AiContextPreview }`.
- `AiMeta` gains `contextPreview: AiContextPreview | null`.

- [ ] **Step 1: Write failing route/schema tests**

- `contextPreviewQuerySchema` accepts only `finding|device` + bounded id, rejects extra/invalid values.
- anonymous request → 401, Viewer/Auditor → 403.
- finding preview returns fields/grounding and `Cache-Control: no-store`.
- foreign tenant id → 404 `AI_CONTEXT_NOT_FOUND`.
- policy `off` → preview with empty fields, no DB value read.
- no provider transport call.
- deployed `mainApp` tests include `/api/v1/ai/context-preview` no-store on 401/403/200/404 and alias paths.
- chat SSE meta includes the turn's preview; a stale pointer cannot attach the old preview.

- [ ] **Step 2: Run RED**

```bash
npx vitest run src/modules/ai/routes.test.ts src/modules/ai/schemas.test.ts --fileParallelism false --reporter=verbose -t "context preview|preview"
```
Expected: FAIL.

- [ ] **Step 3: Implement**

Add `contextPreviewQuerySchema`. Add route before `/chat`:
```ts
router.get('/context-preview', asyncHandler(async (req: AuthRequest, res) => {
  const query = contextPreviewQuerySchema.parse(req.query);
  const config = await getEffectiveAiConfig(actorOf(req).tenantId);
  const resolved = await resolveAiContext(actorOf(req), query, config.effectiveContextPolicy);
  const preview = resolved?.preview ?? { pointer: query, label: 'No context', policy: config.effectiveContextPolicy, truncated: false, fields: [], grounding: [] };
  res.set('Cache-Control', 'no-store').json({ preview });
}));
```
Rate-limit using the existing models bucket at 10/user/min. Add the exact path to the global no-store matcher in `backend/src/main.ts` if the route can be terminated by global auth/rate limiting. Extend the SSE `meta` payload with `contextPreview: context?.preview ?? null`.

- [ ] **Step 4: Run GREEN**

Run the focused command, then the AI suite and backend typecheck.

- [ ] **Step 5: Revert proof**

Remove the route, observe 404, restore. Remove `contextPreview` from meta, observe the test fail, restore.

---

### Task 3: Frontend preview and deterministic citations

**Files:**
- Modify: `frontend/lib/ai-types.ts`
- Modify: `frontend/components/ai-assistant.tsx`
- Test: `frontend/components/ai-assistant.test.tsx`
- Test: `frontend/lib/use-ai-chat.test.tsx`

**Interfaces:**
- Consumes: `AiContextPreview`, `AiGroundingLink` from the API.
- `AiMeta` gains `contextPreview: AiContextPreview | null`.
- `ChatMessage` assistant entries gain `preview?: AiContextPreview | null` (or the per-turn meta already carries it).

- [ ] **Step 1: Write failing tests**

- preview fetch is debounced and scoped to pointer/policy; stale fetch cannot overwrite a new pointer.
- loading shows `Checking context…`; failure shows `Preview unavailable`, never fabricated fields.
- preview fields render as named groups and the `truncated` warning appears.
- `Grounded in` links render for finding/device/evidence/task from the **server** preview; model text containing a fake URL never becomes a link.
- per-answer citations use that answer's preview after a model/context change.
- context-off shows no fields and a clear "nothing will be sent" message.
- transcript export includes per-answer `Grounded in` links.

- [ ] **Step 2: Run RED**

```bash
npx vitest run components/ai-assistant.test.tsx lib/use-ai-chat.test.tsx --reporter=verbose -t "preview|ground|context"
```
Expected: FAIL.

- [ ] **Step 3: Implement**

Add `isAiContextPreview` to `ai-types.ts`. In `ai-assistant.tsx`:
- a `useEffect` debounced `fetchApi('/ai/context-preview?...')` when open, configured, pointer, and policy change;
- `previewState: 'idle'|'loading'|'ok'|'failed'`;
- render fields/links in the existing `Context sent` disclosure;
- render per-answer `Grounded in` from the message's meta, not the current preview;
- add Markdown links in `buildTranscript` from grounding only.
Use `target="_blank" rel="noreferrer"` for links or Next `Link` for internal paths. Do not parse answer text.

- [ ] **Step 4: Run GREEN**

Focused tests, typecheck, lint, full frontend suite, production build.

- [ ] **Step 5: Live verification**

Rebuild the guarded-fixture stack. Verify finding/device previews, fields, links, context-off, truncation, mobile, and screenshots. Stop the stack.

---

### Task 4: Part A docs and quality gate

**Files:**
- Modify: `docs/modules/ai.md`
- Modify: `docs/architecture.md` (AI flow)
- Modify: `docs/decisions/2026-11-27-ai-assistant-credentials-and-egress.md` only if the preview changes a decision
- Modify: `docs/adr/0018-ask-ai-assistant.md`
- Update AGENTS AI invariants if the preview/citation boundary adds a durable rule

- [ ] **Step 1:** Document the preview manifest, field-name-only rule, grounding links, no-store route, and no model-generated citations.
- [ ] **Step 2:** Add real test pins to the decision record if needed.
- [ ] **Step 3:** Run documentation contract, production deployment contract, full frontend/backend suites, and an independent UI/security review.
- [ ] **Step 4:** Revert-prove the critical preview and citation tests.

---

## Part B — Persistent Threads

### Task 5: Schema, tenant capability, and encryption primitives

**Files:**
- Modify: `backend/prisma/schema.prisma`
- Modify: `backend/prisma/schema.sqlite.prisma`
- Create: `backend/prisma/migrations/20261128190000_ai_threads/migration.sql`
- Create: `backend/prisma/postgres-migrations/20261128190000_ai_threads/migration.sql`
- Modify: `backend/src/modules/ai/types.ts`
- Modify: `backend/src/modules/ai/config.ts`
- Modify: `backend/src/modules/ai/crypto.ts`
- Test: `backend/src/modules/ai/config.test.ts`
- Test: `backend/src/modules/ai/crypto.test.ts`

**Interfaces:**
- `AiTenantConfig` gains `historyEnabled: boolean` default false.
- New `aiThreadAad(tenantId,userId,threadId,messageId)` → `ai-thread:<tenant>:<user>:<thread>:<message>`.
- `sealAiThreadText` / `openAiThreadText`.
- `rewrapAiThreadMessages` included in rotation counts.

- [ ] **Step 1:** Write failing schema/config/crypto tests (default false, tenant scoping, AAD validation, v2-only, rotation counts, tamper failure).
- [ ] **Step 2:** Add both schemas/models and migrations. Add inverse relations. Add `historyEnabled` to config types/defaults and the Settings update path.
- [ ] **Step 3:** Implement thread AAD/seal/open and rotation. Extend `rewrapAllSecrets` counts.
- [ ] **Step 4:** Run `npx prisma generate` for both schemas, migration deploy on the isolated DB, focused tests, and tsc.
- [ ] **Step 5:** Revert-prove encryption and `historyEnabled` default tests.

---

### Task 6: Thread store and routes

**Files:**
- Create: `backend/src/modules/ai/threads.ts`
- Test: `backend/src/modules/ai/threads.test.ts`
- Modify: `backend/src/modules/ai/routes.ts`
- Test: `backend/src/modules/ai/routes.test.ts`

**Interfaces:**
- `createAiThread(actor)`, `listAiThreads(actor)`, `getAiThread(actor,id)`, `deleteAiThread(actor,id)`.
- Owner/tenant scoping; `historyEnabled` required for create/write; 404 on foreign ids.
- Titles derived from the first user prompt (max 80 chars), sealed at rest.

- [ ] **Step 1:** Write failing tests for create/list/get/delete, cross-user/tenant 404, disabled history 403/409, encrypted title, no admin listing.
- [ ] **Step 2:** Implement store with `withDurableWrite` and `withDb`.
- [ ] **Step 3:** Add routes:
  - `POST /ai/threads`
  - `GET /ai/threads`
  - `GET /ai/threads/:id`
  - `DELETE /ai/threads/:id`
- [ ] **Step 4:** Add `Cache-Control: no-store` on all thread reads; no message text in audit.
- [ ] **Step 5:** Run focused tests, route deployed-chain tests, full AI suite, tsc.

---

### Task 7: Chat persistence and retention

**Files:**
- Modify: `backend/prisma/schema.sqlite.prisma`, `backend/prisma/schema.prisma`
- Create: `backend/prisma/migrations/20261129020000_ai_thread_reservations/migration.sql`
- Create: `backend/prisma/postgres-migrations/20261129020000_ai_thread_reservations/migration.sql`
- Modify: `backend/src/modules/ai/schemas.ts`
- Modify: `backend/src/modules/ai/routes.ts`
- Modify: `backend/src/modules/ai/threads.ts`
- Create: `backend/src/worker/ai-thread-retention.ts`
- Modify: `backend/src/main.ts` (worker import)
- Test: `backend/src/modules/ai/routes.test.ts`, `threads.test.ts`
- Test: `backend/src/worker/ai-thread-retention.test.ts`

**Interfaces:**
- `chatRequestSchema` accepts optional `threadId`.
- `AiThreadMessage` gains nullable `reservedAt`/`expiresAt` and an `expiresAt` index.
- A persisted turn reserves both slots atomically: user row + hidden encrypted assistant placeholder with a lease (`max(10min, timeout + drain + 60s post-provider grace)`); fill it before best-effort telemetry.
- Startup/hourly reaping deletes expired placeholders before admission; completion clears the lease and fills text/meta; stop/error/failure deletes it.
- Message `createdAt` values are monotonic per thread from the latest physical message, independent of parent retention time.
- `DELETE` retains no rows; retention worker removes threads with `updatedAt < now - 30d`.
- SSE `done` includes `{persisted:true|false}` if a thread was requested.

- [ ] **Step 1:** Write failing tests for disabled history, foreign thread, pre-provider write failure (fail closed), post-stream persistence, stop/error behavior, concurrent admission at 496, placeholder invisibility/fill/cleanup, crash/restart reaping, same-millisecond ordering, retention boundary, and no message text in audit.
- [ ] **Step 2:** Add both schema columns/index and twin migrations; implement durable lease reservation/reaping and monotonic message timestamps with `withDbWrite`/`withDurableWrite`; never hold a transaction across `streamChat`.
- [ ] **Step 3:** Implement startup + hourly retention/reaping worker (self-scheduled import, no new dependency) with idempotent deletes and count-only logs.
- [ ] **Step 4:** Run focused, full backend, migration drift/parity, tsc, and build.
- [ ] **Step 5:** Revert-prove retention, reservation, reaping, and persistence tests.

---

### Task 7b: Persist per-turn citation manifests

**Files:**
- Modify: `backend/prisma/schema.sqlite.prisma`, `backend/prisma/schema.prisma`
- Create: `backend/prisma/migrations/20261129030000_ai_thread_context_preview/migration.sql`
- Create: `backend/prisma/postgres-migrations/20261129030000_ai_thread_context_preview/migration.sql`
- Modify: `backend/src/modules/ai/threads.ts`, `backend/src/modules/ai/routes.ts`
- Test: `backend/src/modules/ai/threads.test.ts`, `backend/src/modules/ai/routes.test.ts`

**Interfaces:**
- `AiThreadMessage.contextPreviewJson String?` stores the exact `AiContextPreview` manifest for that assistant turn.
- `AiThreadAssistantMetadata` gains `contextPreview: AiContextPreview | null`.
- Owner detail returns parsed `contextPreview`; malformed stored JSON fails closed as unreadable thread data.
- No context values are persisted in this field; only field names/display labels/grounding links.

- [ ] **Step 1:** Write failing tests that a persisted assistant turn round-trips its exact preview, null stays null, malformed JSON fails closed, and old rows remain readable with null preview.
- [ ] **Step 2:** Add both schema columns and twin migrations; serialize/parse the manifest in the thread store and pass it from the chat route.
- [ ] **Step 3:** Run focused thread/routes/AI tests, full backend, migration parity/drift, typecheck/build.
- [ ] **Step 4:** Revert-prove preview persistence and parsing.

---

### Task 8: Frontend history and rollout docs

**Files:**
- Modify: `frontend/lib/ai-types.ts`
- Modify: `frontend/components/ai-feature-settings.tsx`
- Modify: `frontend/components/ai-assistant.tsx`
- Modify: `frontend/components/ai-assistant.test.tsx`
- Modify: `frontend/components/ai-feature-settings.test.tsx`
- Modify: `frontend/tests/ai-panel.spec.ts`
- Modify: `docs/modules/ai.md`, `docs/architecture.md`, `docs/security.md`, `docs/runbook.md`, `AGENTS.md`, ADR/decision records

**Interfaces:**
- Settings sixth toggle `Conversation history`; default off; 30-day retention copy.
- `History` appears only when enabled. List/load/delete own threads.
- `Save this conversation` opt-in creates a thread; subsequent sends include `threadId`.
- Loading a thread must not send a historical pointer automatically.

- [ ] **Step 1:** Write failing hook-host/browser tests for the toggle, thread list, resume, delete, opt-in, disabled history, tenant isolation UI, and mobile focus.
- [ ] **Step 2:** Implement frontend history without changing the default memory-only chat.
- [ ] **Step 3:** Add the Settings toggle and usage/retention copy.
- [ ] **Step 4:** Document the invariant change: history is opt-in, encrypted, 30-day retention, owner-only.
- [ ] **Step 5:** Full backend/frontend/contract/browser verification; independent security/UI review; final report.

---

## Self-Review Checklist

- [ ] Every Part A spec requirement maps to Task 1–4.
- [ ] Every Part B spec requirement maps to Task 5–8.
- [ ] No placeholders/TBDs.
- [ ] Type names match across tasks (`AiContextPreview`, `AiGroundingLink`, `historyEnabled`, `threadId`, `persisted`).
- [ ] Preview uses field names only, never values.
- [ ] Citations are server-derived only.
- [ ] Threads are off by default, encrypted, owner-only, and retention-swept.
- [ ] No backend writes outside AI thread/config/audit/usage.
- [ ] No commit unless explicitly requested.
