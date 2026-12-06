# AI — read-only Ask AI assistant, provider credentials, model discovery, and tenant controls

**Router:** `backend/src/modules/ai/routes.ts`  
**Mount:** `/api/v1/ai`  
**Decision:** [`docs/decisions/2026-11-27-ai-assistant-credentials-and-egress.md`](../decisions/2026-11-27-ai-assistant-credentials-and-egress.md)  
**Flow:** [`docs/flows/ai-ask.md`](../flows/ai-ask.md)

## Purpose and trust boundary

The browser sends a bounded `{type,id}` finding/device/page pointer, conversation text, an allowlisted page path, and a session id. It never sends record JSON, evidence, a system prompt, a provider URL for chat, or a provider key. The server re-resolves the pointer under the authenticated caller's tenant, applies the tenant context policy, builds the server-owned prompt, and calls the selected provider through the pinned egress guard. The preview route returns a field-name and display-label manifest, never a second copy of the context values.

AI is advisory. It has no route or service path that creates or changes findings, remediation tasks, policies, scans, agent commands, or command receipts. A completion can persist `AiUsageDaily` token/request accounting; the aggregate-only usage view derives estimated costs only from administrator-entered tenant rates, and credential/config/pricing mutations persist their dedicated rows and a secret-free audit event in one durable transaction. Conversation history is **off by default**: when a tenant enables `historyEnabled`, a user may opt in per conversation, and only then are encrypted owner-scoped thread rows persisted.

All routes require a valid user session and one of `Analyst | Operator | TenantAdmin | SuperAdmin`. `VMR_PUBLIC_READ=true` does not open AI routes. `Viewer` and `Auditor` receive `403 AI_FORBIDDEN`; unauthenticated requests receive `401`.

## Key routes

Paths below are relative to `/api/v1/ai`.

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | `/config` | Tenant flags, selected `contextPolicy`, `features.contextEnabled` (the server derives the effective policy), monthly cap, operator-disabled state, vault key source, and non-secret resolved provider/model/source | Analyst+ |
| PUT | `/config` | Partial update of the six feature flags, context policy, or monthly token cap; audited with before/after values | TenantAdmin/SuperAdmin |
| GET | `/credentials` | Personal and team credential metadata, enabled state, provider/model/network mode, `keyRef`, and last four key characters; never ciphertext or plaintext | Analyst+ |
| PUT | `/credentials/me` | Create/update the caller's personal provider/model/key; personal rows cannot set an endpoint or network mode | Analyst+ |
| DELETE | `/credentials/me` | Delete the caller's personal credential; idempotent 204 | Analyst+ |
| PUT | `/credentials/tenant-default` | Create/update the team provider/model/key and optional custom endpoint/network mode | TenantAdmin/SuperAdmin |
| DELETE | `/credentials/tenant-default` | Delete the team credential; idempotent 204 | TenantAdmin/SuperAdmin |
| POST | `/test` | Minimal no-record-context completion; optional `credentialScope=me|tenant-default` selects an exact saved row, including a disabled row; 3/user/min | Analyst+; team scope admin-only |
| GET | `/models` | Discover chat models through the saved/resolved credential; `scope=auto|me|tenant-default`, optional `refresh=1`; 10/user/min; `Cache-Control: no-store` on success and every earlier refusal/error | Analyst+; team scope admin-only |
| GET | `/context-preview` | Server-resolved manifest for `type=finding|device|page&id=…` (for `page`, `id` is the allowlisted route): pointer, display label, effective policy, truncation flag, included field **names**, and deterministic grounding links. No context values. 10/user/min shared with `/models`; `Cache-Control: no-store` on every outcome; unknown/foreign record is `404 AI_CONTEXT_NOT_FOUND` | Analyst+ |
| POST | `/chat` | Bounded message/history plus optional context pointer and owner `threadId`; optional `threadMode=retry|regenerate` with `threadId` reads the stored turn and omits client message/history; normalized SSE `meta`, `delta`, `done`, `error`; `meta.contextPreview` carries that turn's manifest; a thread request adds `done.persisted`; 10/user/min and 60/tenant/min | Analyst+ |
| GET | `/threads` | Own threads newest first, keyset-paginated with `nextCursor`; metadata only | Analyst+; owner scope |
| POST | `/threads` | Create an own empty thread, or seed its title with optional `firstPrompt`; requires `historyEnabled` | Analyst+; owner scope; admin config |
| GET | `/threads/:id` | Own thread detail with the newest messages within the 500-row and 1 MiB budget, `messageCount` for the full visible total, and `truncated` when older turns were omitted; foreign/unknown is 404 | Analyst+; owner scope |
| DELETE | `/threads/:id` | Delete an own thread and cascade its messages; 204; `?ifEmpty=1` deletes only a thread with zero messages/reservations and answers 409 `CONFLICT` otherwise; absent/other values keep the unconditional delete; foreign, unknown and already-deleted ids share one 404 | Analyst+; owner scope |
| GET | `/usage` | Aggregate-only usage/cost for an inclusive UTC range (`from`/`to`, default current month start → today); own scope, or tenant scope with `byUser` for admins; `byDay`, `byModel`, `prices`, and configurable estimated costs | Analyst+; tenant aggregate admin-only |
| GET | `/pricing` | Tenant-scoped model rate rows | TenantAdmin/SuperAdmin |
| PUT | `/pricing` | Upsert one model rate from dollar-per-1M inputs; audited | TenantAdmin/SuperAdmin |
| DELETE | `/pricing` | Idempotently delete one tenant model rate; audited when present | TenantAdmin/SuperAdmin |

Before SSE headers, errors use the repository's flat `{error,code}` envelope. After headers, failures use a sanitized SSE `error` event. Chat responses use `Cache-Control: no-cache, no-transform`, `Connection: keep-alive`, and `X-Accel-Buffering: no`; a comment heartbeat is sent every 15 seconds. Client disconnect aborts upstream work, and downstream backpressure is bounded. `/models`, `/context-preview`, and every `/threads` outcome set `Cache-Control: no-store` before authentication, so success, validation, 401/403, 404, rate-limit, and upstream-error responses are all non-cacheable.

## Credentials and endpoint scope

Resolution order is **enabled personal row → enabled team row → optional `VMR_AI_*` environment fallback → `409 AI_NOT_CONFIGURED`**. A present but unreadable durable row fails closed and never falls back to the environment.

- `scopeKey` is the non-null unique sentinel `tenant:<tenantId>` or `user:<tenantId>:<userId>`.
- A personal row cannot carry `baseUrl` or `networkMode`. Personal custom/local credentials inherit an enabled, matching team endpoint. A tenant key is never paired with a personal URL.
- Only TenantAdmin/SuperAdmin can set a team endpoint. A custom team provider requires a base URL; changing away from a custom/overridden endpoint restores the new preset unless the admin explicitly supplies a replacement. The credential console shows the base-URL field only for the custom provider; preset providers keep their endpoint read-only.
- Cloud providers require a key. Local providers may be keyless and then send no Authorization header.
- Blank `apiKey` on update preserves the existing secret. Changing provider decrypts with the old AI AAD and re-seals under the new provider AAD.
- `keyRef` is random, non-secret, preserved across updates, and used for model-list cache identity.

The full stored team endpoint is returned only to TenantAdmin/SuperAdmin. Audit metadata is stricter: `ai.credential_saved` and `ai.credential_deleted` never contain `baseUrl`, `baseUrlHost`, ciphertext, or plaintext, including when an admin performs the change.

## Provider catalog and model discovery

| Provider id | Request profile | Default base URL | Network |
| --- | --- | --- | --- |
| `openai` | `openai` | `https://api.openai.com/v1` | cloud |
| `anthropic` | `anthropic` | `https://api.anthropic.com/v1` | cloud |
| `gemini` | `openai-compatible` | `https://generativelanguage.googleapis.com/v1beta/openai` | cloud |
| `ollama` | `openai-compatible` | `http://127.0.0.1:11434/v1` | local |
| `vllm` | `openai-compatible` | `http://127.0.0.1:8000/v1` | local |
| `lmstudio` | `openai-compatible` | `http://127.0.0.1:1234/v1` | local |
| `openrouter` | `openai-compatible` | `https://openrouter.ai/api/v1` | cloud |
| `nvidia` | `openai-compatible` | `https://integrate.api.nvidia.com/v1` | cloud |
| `opencode-go` | `openai-compatible` | `https://opencode.ai/inference/go/openai/v1` | cloud |
| `opencode-console` | `openai-compatible` | `https://opencode.ai/inference/openai/v1` | cloud |
| `custom` | `openai-compatible` | tenant-admin supplied | operator-controlled |

NVIDIA NIM uses the hosted `integrate.api.nvidia.com` endpoint and a bearer `NVIDIA_API_KEY`; model ids retain the catalog namespace (for example `nvidia/<model>` or `meta/<model>`). Self-hosted NIM uses the existing custom/vLLM local path, not the hosted preset.

`GET /models` accepts no browser-supplied key or URL. It uses the saved/resolved credential and the same pinned transport as chat, calls `GET {baseUrl}/models`, normalizes `{id,label,contextWindow,maxOutput,deprecated}`, filters obvious non-chat entries, and bounds pagination/response bytes. Anthropic follows `after_id` pagination with a 20-page ceiling. A custom endpoint without a model-list API returns an empty list so the operator can use manual entry.

Results are cached for five minutes under `keyRef` plus provider/base URL, or a non-secret caller/provider/base URL identity for environment fallback. Plaintext keys are never cache keys. `refresh=1` bypasses a successful cache entry. The settings dropdown preserves a saved model that disappears from the provider list and always offers **Custom model ID…** for new releases, custom endpoints, and discovery failures. Discovery in the credential console is scope-local: the Personal tab uses the saved personal credential and the Team tab uses the saved team credential. A scope with no saved key keeps **Refresh models** disabled and never borrows the other scope's key; saving a key enables discovery for that scope. A first save may omit the model (key-only): the row persists with an empty model so discovery can run and the operator can pick from the discovered list, chat resolution skips model-less rows (falling through to team/env), and a blank model on update preserves the stored model.

## Tenant feature controls

The first five flags are backend-enforced. `actionChipsEnabled` is a
server-controlled flag that the console enforces locally.

| Flag | Enforcement point and effect |
| --- | --- |
| `assistantEnabled` | Backend-enforced for chat/test and reflected by the console: hides the bubble; `/chat` and `/test` return `AI_DISABLED`. Credential/config management remains available in Settings. |
| `contextEnabled` | Backend-enforced: forces effective context policy to `off` without erasing the selected policy. |
| `navigationHelpEnabled` | Backend-enforced: omits the server-owned VMR navigation reference from the prompt. |
| `remediationGuidanceEnabled` | Backend-enforced: omits the server-owned remediation workflow reference from the prompt. |
| `historyEnabled` | Backend-enforced: allows thread creation, normal appends and mode turns. **Default false.** Even when true, every conversation remains memory-only until the user opts in. Disabling it stops new creates/appends/mode turns but leaves owner reads/deletes available so data is not trapped; a turn already reserved under the flag finishes and persists. The console hides History. |
| `actionChipsEnabled` | Server-controlled/console-enforced: the console clears/hides the deterministic page-action registry; model output can never create an action. |

Only TenantAdmin/SuperAdmin can change these flags, and every change is audited through `withDurableWrite`. `VMR_AI_DISABLED=1` is an operator-only, read-only kill switch: `enabled = !operatorDisabled && assistantEnabled`, so it wins over every tenant setting for chat/test and hides the assistant. Credential/config management and model discovery remain separate management routes. Changing it requires an operator environment change and backend restart. While `assistantEnabled` is off, the console disables and dims the five dependent switches (their saved values remain) and explains that the master switch must be turned on first; credential management, the context policy, and the token cap stay usable.

## Usage and estimated cost

`GET /usage` is an **aggregate-only** view. It never returns raw usage rows, prompts, answers, thread text, context values, credentials, or provider keys. It accepts inclusive UTC `from`/`to` dates (`YYYY-MM-DD`), defaults `to` to today and `from` to the first of `to`'s month (or the current UTC month when `to` is absent), and rejects impossible dates, reversed ranges, and ranges over 366 days with `400 VALIDATION`. TenantAdmin/SuperAdmin receive the tenant scope plus the per-user table; every other role receives only its own scope and `byUser: []`.

The response contains `totals`, ascending `byDay`, `byModel` ordered by total tokens descending, tenant-only `byUser`, and the tenant's `prices`. `requests` counts completions recorded from this release onward; historical rows written before the counter existed remain `0` and are never inferred. `estimatedRequests` counts requests in groups whose provider usage was estimated; `byModel.estimated` carries the same existing provider/character-estimate flag.

Rates are **micro-USD per million tokens** (`$3.00/1M = 3_000_000`). Prompt and completion products are computed with `BigInt`, rounded once to integer micro-USD, and never accumulated as floating-point dollars. An explicit zero rate is priced at zero. A model with no tenant rate is **not free**: `byModel.costMicroUsd` is `null`, its requests contribute to `unpricedRequests`, and day/total `costMicroUsd` contains only the priced portion. Pricing **management** (`/pricing`) is TenantAdmin/SuperAdmin-only, tenant-scoped, audited as `ai.pricing_updated` / `ai.pricing_deleted`, and capped at `$2000` per 1M tokens with at most six decimal places; `/usage` embeds the tenant's non-secret rate rows in both scopes. No vendor price is seeded or hardcoded. Costs are **estimates, not an invoice**.

`/usage` and every `/pricing` outcome set `Cache-Control: no-store` before authentication, including 401/403, validation, and upstream/database failures.

## Context policy

| Policy | Record bytes sent to the provider |
| --- | --- |
| `off` | Zero record-context bytes. The user's message and server-owned system/reference prompt still go to the selected provider. |
| `metadata_only` (default) | CVE/package/installed/fixed versions, CVSS/severity, KEV/EPSS, and finding status. No hostname, description, evidence, IP, or command output. |
| `full` | Adds hostname/OS, bounded CVE description, curated evidence fields, and linked-task summaries. Raw evidence JSON, command output, tokens, MFA/enrollment material, and host IPv4/IPv6 remain excluded. |

**Page contexts (`type=page`).** When no finding/device publisher is active, the console derives a page pointer from the pathname (allowlisted routes only; a record pointer always wins). The server resolves tenant-scoped aggregates per page, role-gated by the route's own allowlist in `VMR_ROUTES`: Dashboard/Findings fleet counts (totals, open, risk bands, KEV, overdue, by-status), Devices (online/stale, OS/criticality/lifecycle distributions, agent versions), Scans (by-status, last-24h), Remediations (by-status/action, failed-24h), Posture (grade distribution, average score, check counts from latest audits), Lifecycle (by-state counts, accepted exceptions), Reports (the canonical 30d summary projection — compliance, findings, remediation rates, OS risk matrix), Policies (name/type/enabled registries), Users (role counts; SuperAdmin-only route), Audit (event count/recency and degraded flag — integrity verification itself is never run for a context snapshot), Integrations (ticket-link counts and configured provider names from vault keys, never values), and Settings (effective AI feature state plus allowlisted platform toggles). `metadata_only` carries these aggregates; `full` adds bounded detail lists (top/recent records, capped at 5–20 rows, redacted through the same `safeText` projection). Finding/device pointers were enriched in the same pass: risk score, SLA/first-seen/KEV-due dates at both tiers; task exit codes and timestamps, vulnerability aliases, device agent/posture/software facts at `full`.

Selecting `full` is an explicit TenantAdmin/SuperAdmin opt-in. Context is JSON data inside a random per-request boundary, with `<`, U+2028, and U+2029 escaped. Metadata/full envelopes are bounded to 8,000/24,000 serialized UTF-16 code units and report truncation on the per-turn manifest (`meta.contextPreview.truncated`); the top-level SSE meta does not duplicate the flag.

## Context preview and deterministic citations

`GET /context-preview?type=finding|device|page&id=<id>` re-resolves the pointer through the same tenant-scoped resolver and returns `{ preview }`:

| Field | Meaning |
| --- | --- |
| `pointer` | The `{type,id}` the manifest describes. |
| `label` | Bounded, redacted display label (for example CVE/package or hostname). This is console display metadata, not a context value. |
| `policy` | The server's effective `off`, `metadata_only`, or `full` policy. |
| `truncated` | Whether the context envelope was reduced to fit the model-window cap. |
| `fields` | Normalized **field names only** such as `cveId`, `packageName`, `evidence.kind`, or `remediationTasks.id`. No values, evidence JSON, command output, credentials, or host IPs. An array contributes its own name even when empty, plus the union of child names across **every** element (lists are already bounded by the projection). |
| `grounding` | Server-built links to the resolved records; see below. |

`off` returns `{pointer, label: "No context available", policy: "off", truncated: false, fields: [], grounding: []}` without reading the record. The same truthful fallback is used when no database is configured (demo mode), matching chat `meta` (`contextPolicy: "off"`, `context: null`, `contextPreview: null`) instead of claiming `metadata_only`. An unknown or foreign-tenant finding/device is `404 AI_CONTEXT_NOT_FOUND`. The route makes no provider call, durable write, or audit row. It shares the 10/user/minute model-discovery bucket, so ten preview reads also exhaust model discovery for that user for the minute. **The preview route is not gated by `assistantEnabled` or `VMR_AI_DISABLED`**: it is a read-only manifest, and the console only requests it while the assistant is visible.

Grounding links are deterministic and built only from the tenant-scoped resolved row:

- finding → `/findings?deviceId=<deviceId>&q=<cveId>`, falling back to the package name when no CVE is available;
- device → `/devices/<id>`;
- evidence → `/devices/<deviceId>#evidence`;
- task → `/remediations?task=<id>` (tasks are selected only under `full`);
- page → the allowlisted route itself plus closely related console pages (kind `page`).

The primary record is first, `kind:id` duplicates are removed, and at most five links are returned. Every path/query value is percent-encoded; labels pass the same redaction/cap as model text and are bounded to 160 bytes. Model output is never parsed for links, and the browser never supplies one.

The chat SSE `meta` event carries `contextPreview`: exactly the manifest for that turn, or `null` when no context was sent, `includeContext` was false, or the policy was `off`. The console:

- reads the preview only while the panel is open, a provider is configured, context is on, and a pointer exists;
- debounces by 250 ms and re-reads only when the pointer type/id or effective policy changes (no polling);
- aborts a superseded read and treats a stale response as loading, while a completed manifest that names a different pointer is `Preview unavailable`;
- renders named field groups, the server's field names verbatim, and `Grounded in` links (never values);
- labels both fields and links **approximate** when `truncated` is true, because the server may keep links to related records whose fields were dropped by truncation;
- attaches `Grounded in` to each answer from that answer's own `meta.contextPreview`, and includes it in the transcript export.

Assistant answers render as Markdown in the console (headings, emphasis, lists, tables, fenced code, and links) through a React-element renderer, and user messages stay plain text. Raw HTML is escaped, remote Markdown images are not loaded (the alt text is shown), and links are restricted to relative, HTTP(S), and mailto targets; nothing is injected with `dangerouslySetInnerHTML`.

**Deploy the frontend and backend together.** `AiMeta.contextPreview` is required and the frontend stream validator rejects a `meta` frame without it. A new frontend against a pre-preview backend fails every chat with `AI_INVALID_STREAM`; there is no compatible split rollout and no schema migration to coordinate.

## Conversation history (opt-in, encrypted, owner-only)

History is a tenant capability plus a per-conversation user opt-in. The default chat is unchanged memory-only chat: no thread row, no stored prompt/answer, and no server history. A tenant admin enables `historyEnabled` in Settings; the assistant then renders **History** and **Save this conversation**. The first saved send creates the thread with the prompt as its derived title, then sends `/chat` with `threadId`. If creation fails, the draft stays in the composer and no provider request is made; the console never silently downgrades that send to memory-only.

Ownership and disclosure:

- Every thread query is scoped by the authenticated `tenantId + userId`. There is no admin or tenant-wide thread list, and a foreign, unknown, or already-deleted id is the same `404` with no existence distinction.
- Thread titles and message text are secret-box v2 envelopes. Title AAD is `ai-thread:<tenantId>:<userId>:<threadId>`; message AAD is `ai-thread:<tenantId>:<userId>:<threadId>:<messageId>`. Rotation includes thread rows and stays incomplete if any cannot be rewrapped.
- Thread text never enters logs, audit payloads, analytics, or worker messages. Thread create/delete audit rows are metadata-only (`messageCount`), and a corrupt ciphertext or malformed stored manifest fails closed as `503 AI_KEY_STORAGE_UNAVAILABLE`.
- Retention is **30 days from `updatedAt`**, swept hourly with a strict `< now - 30 days` predicate, so a thread exactly at the boundary survives until the next pass. Deleting a thread cascades its messages immediately. A tenant disabling history does not erase existing owner data.

List, detail, and message bounds:

- `GET /threads` returns at most `AI_THREAD_LIST_LIMIT=100` rows ordered by `updatedAt desc, id desc`. `nextCursor` is the last row id; follow it until `null`. A malformed, foreign, or unknown cursor is `400 VALIDATION`, never a silent restart from the first page.
- `GET /threads/:id` returns the newest messages within `AI_THREAD_DETAIL_MESSAGE_LIMIT=500` and `AI_THREAD_DETAIL_BYTE_LIMIT=1,048,576` estimated plaintext bytes, in ascending display order. It reads newest-first in 100-row keyset pages, charges `ceil(textEnc.length/2)` before decrypting, always keeps at least the newest message, and decrypts only retained rows. `messageCount` reports the full visible total; `truncated` is true when older turns were omitted. There is no detail continuation in this phase.
- The same 500-message constant is the hard write ceiling. A normal send reserves two rows (user + assistant), so a 499- or 500-message thread receives `409 AI_THREAD_LIMIT` **before provider work**; retry reserves one assistant placeholder and fails at 500 with the same code. `AI_THREAD_TURN_IN_PROGRESS` is the separate live-reservation refusal. `CONFLICT` is reserved for a completion whose assistant reservation was lost; it does not mean the thread is full. At most one in-flight turn exists per thread.
- An already-reserved turn finishes and persists even if a tenant admin disables `historyEnabled` mid-turn. New thread creation, normal appends and mode turns then refuse with `403 AI_FORBIDDEN`; owner reads/deletes remain available.
- A user row and an empty assistant placeholder commit together before SSE headers or provider work. The placeholder is hidden from list/detail counts and reads, carries `reservedAt`/`expiresAt`, and uses a lease of at least 10 minutes (or the effective provider timeout plus downstream drain and a 60-second post-provider grace). Successful completion fills the same row and clears the lease; stop, provider error, and post-stream fill failure delete the placeholder while retaining the user row.
- Startup runs the reservation reaper immediately, then hourly before retention, so an unclean process kill cannot block a thread until the 30-day boundary. Message timestamps are monotonic from the latest physical row timestamp, independent of parent retention time.
- A pre-provider persistence failure fails closed. A post-stream persistence failure sends `done.persisted:false`. For a normal/retry turn the streamed answer remains visible as not saved and the console offers Retry; for regenerate it restores the previous saved answer and manifest, keeps that answer marked saved, and shows **New answer not saved; previous answer kept.** It never claims the new answer was saved.

Console behavior and stored citations:

- History has explicit loading, empty, retryable error, and paginated list states. A row shows title, updated date, and message count; resume hydrates the transcript; delete requires an inline confirmation and returns an active thread to a new local chat.
- Each stored assistant message carries the exact per-turn `AiContextPreview` manifest as JSON text in `contextPreviewJson` (SQLite and PostgreSQL both store scalar text). The server validates the strict manifest shape on read and write; legacy rows with `NULL` remain readable. Resumed answers render their original field names and grounding links, never a re-resolution against changed records.
- Loading a historical thread does not send a prompt or reuse a historical pointer. New prompts use the current page pointer; the old answer's citations stay attached to that answer.
- The `Save this conversation` switch is a per-conversation opt-in. A saved state is shown from `done.persisted`: on a normal/retry turn, `false` — including a user **Stop** — means the last answer is visible only in this tab, and an assistant error renders **Not saved — the last turn failed.** even when a partial answer remains. Regenerate is the exception: a provider/transport error or Stop restores the previous saved answer and shows **Saved — previous answer was kept.** (or “Previous answer kept — it was not saved.” when that prior answer was itself unsaved). A resumed saved thread ending on an unanswered user turn shows Retry in the transcript. New chat starts a fresh local or saved conversation according to the current opt-in; deleting the active thread clears it and returns to local chat. Disabling tenant history clears an idle association immediately; an in-flight saved turn keeps its association until it settles, then clears, so re-enabling starts fresh rather than reattaching a phantom thread or mislabelling a turn the backend may have persisted. Any subsequent local send clears retained saved-error context.
- Saved-thread **Retry** appears after a failed saved turn or when a saved normal/retry turn reports `done.persisted:false`. The client sends `{threadId, threadMode:"retry"}` with the current context pointer/page path but **no message or history**. The server reuses the stored user row, emits one streamed answer, and the console keeps exactly one user message plus one answer without a duplicate local prompt. **Regenerate is not offered for an unsaved last answer.**
- Saved-thread **Regenerate** appears only when a saved answer exists. The client sends `{threadId, threadMode:"regenerate"}` with no message/history. The server leases and replaces the existing assistant row in place; the console keeps the old answer visible until a replacement draft arrives and shows exactly one answer. Error, persistence failure or Stop restores/keeps the old saved answer and stored manifest. Stop returns the local status to **done**, so Regenerate remains available. No new user or assistant row is created.
- Mode turns read the last stored turn and bounded history server-side; they never replay a historical pointer and never trust client text. Retry requires an unanswered user turn, regenerate requires a final assistant turn, and any pending reservation blocks the request.
- Terminal mode errors `AI_THREAD_TURN_STATE`, `AI_THREAD_TURN_IN_PROGRESS`, and `AI_THREAD_LIMIT` do not offer a repeated mode Retry. The console always offers **Reopen conversation** (reloads owner detail to resync; a failed reload is shown inside the error card) or **New chat**. A saved **mode retry** shows "Retry was refused — the saved conversation was not changed."; a normal terminal saved send shows "The saved conversation was not changed."; regenerate is the exception: its previous answer/manifest is restored and remains saved while the terminal actions are offered. Provider, transport and incomplete-stream errors keep Retry. Stable copy: `AI_THREAD_TURN_IN_PROGRESS` → “A turn is already in progress for this saved conversation.”; `AI_THREAD_TURN_STATE` → “That saved turn can no longer be retried.”; `AI_THREAD_LIMIT` → “This saved conversation has reached its 500-message limit.” The raw code remains under Error details.
- Local/memory-only Retry and Regenerate keep their existing replace-and-resend behavior. Only a saved thread sends `threadMode`.
- `/threads` makes no provider call and no prompt is generated by list/detail/delete. Thread text is never copied into client analytics, localStorage, or runtime logs.

## Egress, logging, and test transport

- Public AI endpoints require HTTPS and the selected preset's fixed host or an operator-managed custom hostname in `VMR_AI_EGRESS_ALLOWLIST`.
- Every request resolves and pins the destination IP at call time, re-checks the peer, disables redirects, and enforces timeout/response-byte caps. The direct path does not inherit `HTTPS_PROXY` and never falls back to an unvalidated proxy.
- Local mode requires exact `VMR_AI_ALLOW_LOCAL_EGRESS=1` and an exact scheme/host/port origin in `VMR_AI_LOCAL_ORIGINS`. Metadata/link-local destinations remain blocked.
- Provider keys, prompts, responses, and raw provider errors are not logged or audited. The console CSP contains only its own origin and the build-time VMR API origin, never a provider origin.
- `VMR_TEST_AI_FIXTURE=1` selects the in-process scripted transport and is refused in production. Tests use that fixture or an explicitly injected transport; they do not contact a provider.

## Related files

- `backend/src/modules/ai/{routes,threads,credentials,crypto,config,context,prompt,knowledge,providers,egress,models,openai,anthropic,sse,rate-limit,usage,test-fixture}.ts`
- `backend/src/worker/ai-thread-retention.ts` (reservation reaping and thread retention)
- `backend/src/lib/public-destination.ts`, `backend/src/lib/secret-box.ts`, `backend/src/lib/vault.ts`
- `frontend/components/{ai-assistant,ai-settings-modal,ai-feature-settings,page-context}.tsx`
- `frontend/lib/{ai-types,ai-stream,use-ai-chat,ai-actions,sse}.ts`
- `backend/prisma/schema.sqlite.prisma`, `backend/prisma/schema.prisma`, and migrations `20261127182946_ask_ai`, `20261128190000_ai_threads`, `20261129020000_ai_thread_reservations`, `20261129030000_ai_thread_context_preview`, `20261130000000_ai_usage_pricing` in both migration trees
- Operator setup: [`docs/runbook.md`](../runbook.md), section 12
