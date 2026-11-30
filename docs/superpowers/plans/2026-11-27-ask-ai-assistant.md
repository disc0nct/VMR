# Ask AI — Floating Assistant (BYOK) Implementation Plan

> **For agentic workers:** Use `subagent-driven-development` (recommended) or `executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Do not commit unless the user asks.

**Status:** revised 2026-11-27; implementation executed 2026-11-27–28  
**Execution note (2026-11-28):** Tasks 0–11 are complete and review-clean. Full backend/frontend/agent/contract verification, rebuilt-browser checks, ADR 0018, the independent quality pass, and all quality-fix re-reviews are complete. A real NVIDIA NIM model-list/chat verification also passed using `nvidia/nemotron-3.5-super-vl-120b-a12b`. The detailed checkboxes below preserve the original implementation plan rather than serving as the completion ledger.  
**Goal:** Add an omnipresent, read-only "Ask AI" assistant to VMR with multi-provider BYOK, encrypted credentials, server-resolved page context, and safe streaming chat.  
**Architecture:** The browser sends a context pointer, never context data or a system prompt. The backend re-resolves the record under the caller's JWT/tenant, applies the tenant's egress policy, calls one of two provider wire adapters, and returns a normalized SSE stream. The AI module has no fleet/domain write path; its only persisted side effects are usage telemetry and audit events.  
**Tech Stack:** Node >=22.19.0, Express 4, Prisma 5 (SQLite + PostgreSQL), TypeScript, Zod, Node fetch/undici with a pinned transport, `rate-limiter-flexible`, Next 16, React 19, HeroUI v3, Tailwind v4. No new runtime dependencies.  
**Spec:** Original feature request in this conversation plus the four locked decisions below.

---

## Steps

- [ ] **Task 0:** Baseline, isolated worktree, and test-harness preflight
- [ ] **Task 1:** Provider catalog, request profiles, and SSRF-safe egress guard
- [ ] **Task 2:** OpenAI-compatible and Anthropic streaming adapters with normalized chunks
- [ ] **Task 3:** Prisma models, both migrations, and tenant/user credential resolution with secret-box v2 envelopes
- [ ] **Task 4:** Server-side context resolver, policy enforcement, and prompt/knowledge contract
- [ ] **Task 5:** AI routes, feature-flag enforcement, normalized SSE, rate/concurrency limits, token usage, and redacted durable audit
- [ ] **Task 6:** Frontend page-context provider and normalized SSE client
- [ ] **Task 7:** Accessible assistant panel, BYOK settings modal, and Settings feature toggles
- [ ] **Task 7b:** NVIDIA NIM preset plus provider-backed model discovery and dropdown (post-Task 7 delta)
- [ ] **Task 8:** Findings/device context wiring and deterministic action chips
- [ ] **Task 9:** Test-only provider fixture, Playwright smoke, and mandatory live-browser verification
- [ ] **Task 10:** Architecture/decision/module/flow/runbook docs, env/Docker wiring, and AGENTS.md invariants
- [ ] **Task 11:** Full verification, revert-proof tests, and independent quality pass

---

## Global Constraints

- Node is **>=22.19.0**. Use the Node fetch/undici runtime through the pinned AI transport; do not add an LLM SDK, LangChain, LiteLLM, or a Python sidecar.
- Persisted fields go into **both** `backend/prisma/schema.prisma` and `backend/prisma/schema.sqlite.prisma`; ship a SQLite migration. Never use `db push`.
- Credential/config mutations use `withDurableWrite` so the mutation and audit append commit atomically. Seal/validate before the transaction; never hold a transaction across a provider call. Errors use the flat `{ error, code }` contract and the closed `ErrorCode`/`CODE_STATUS` map.
- Backend tests use the provisioned per-run `test.db`; stop the live stack first; keep `fileParallelism: false`; use `requireDb()` rather than adding silent skips.
- Frontend behavioural tests use `frontend/lib/hook-host.ts`. **No source-text assertions and no SSR-only smoke tests.**
- Every new regression test must be proven against a revert. Negative claims need a positive control in the same test.
- Sources are UTF-8; use edit/write tools, never PowerShell `Get-Content`/`Set-Content` rewrites.
- The AI module has no fleet/domain write path: no `dispatchTaskCore`, `maybeAutoRemediate`, task creation, agent commands, policy changes, or finding mutations. Only usage telemetry and audit events may be persisted.
- No API key, prompt, model response, or raw provider error is written to logs, audit, analytics, or server-side chat history.
- AI feature flags are tenant-scoped, audited, and editable only by TenantAdmin/SuperAdmin. `assistantEnabled`, `contextEnabled`, `navigationHelpEnabled`, and `remediationGuidanceEnabled` are backend-enforced; `actionChipsEnabled` is server-controlled/console-enforced. `VMR_AI_DISABLED=1` overrides every setting for chat/test and cannot be enabled from the UI.
- Public AI egress is HTTPS and IP-pinned on every request; local egress requires an operator-managed exact-origin allowlist. No redirects and no unvalidated proxy fallback.
- All new UI/API behaviour requires live OpenChamber browser verification before completion.
- Start implementation in an isolated worktree. The current checkout has unrelated user work (`agent/dist/trivy/trivy-meta.json`); do not overwrite it.

---

## Locked Decisions

| Decision | Choice |
|---|---|
| Provider abstraction | Hand-rolled layer: **two response parsers** (OpenAI-compatible, Anthropic) and **three request profiles** (`openai`, `openai-compatible`, `anthropic`). No framework. |
| BYOK scope | **Tenant default + per-user override.** One credential per scope. |
| Egress posture | **Local-first.** Tenant policy is `off \| metadata_only \| full`; new tenants default to `metadata_only`. |
| Capability | **Read-only advisory.** Action chips are deterministic client/server UI, never model-generated commands. |
| Feature controls | **Tenant-admin settings toggles** for assistant, page context, navigation help, remediation guidance, and action chips. `VMR_AI_DISABLED=1` remains an operator override. |

### Deliberate non-goals

Tool/function calling, automatic remediation, RAG over runbooks, persistent cross-session memory, model-generated action execution, citations, multimodal input, billing/pricing calculations, Azure/Bedrock adapters, and Postgres-only optimisations.

---

## Architecture and Trust Boundaries

```text
Browser
  │  POST /ai/chat { message, history?, context?: {type,id}, pagePath?, sessionId? }
  ▼
AI router ── auth + role policy + rate/concurrency limits
  │
  ├─ resolve credential: user override → tenant default → env fallback
  ├─ resolve context: tenant-scoped DB read + off/metadata_only/full policy
  ├─ build server-owned prompt + static VMR navigation/remediation knowledge
  ▼
Egress guard ── URL/DNS/IP validation, network mode, redirects disabled
  ▼
Provider adapter ── OpenAI-compatible OR Anthropic
  ▼
Normalized VMR SSE ── meta / delta / done / error
  ▼
Browser ── plain-text rendering, deterministic action chips, existing gated flows
```

**Secret path:** API key → `sealEnvelope()` with AI-specific AAD → `AiCredential.secretEnc` → `openEnvelope()` only inside credential resolution/provider setup → Authorization header. The existing `getSecret()`/`setSecret()` plaintext cache is not used for AI credentials; the vault rotation path is extended to cover the new rows.

**No write path:** `POST /ai/chat` may write usage telemetry, but it cannot create or mutate findings, policies, scans, remediation tasks, or agent commands. A behavioural route test sends "dispatch this remediation" and proves no task/command row is created.

---

## File Map

| Path | Responsibility |
|---|---|
| `backend/src/modules/ai/types.ts` | Provider/credential/chat/chunk types and error codes |
| `backend/src/modules/ai/providers.ts` | Provider presets, base URLs, request profiles, network defaults |
| `backend/src/modules/ai/egress.ts` | URL, DNS, IP, redirect, and network-mode validation |
| `backend/src/modules/ai/sse.ts` | Incremental upstream SSE parser |
| `backend/src/modules/ai/openai.ts` | OpenAI-compatible request/stream adapter |
| `backend/src/modules/ai/anthropic.ts` | Anthropic Messages request/stream adapter |
| `backend/src/modules/ai/models.ts` | Provider model discovery, normalization, pagination, and cache |
| `backend/src/modules/ai/errors.ts` | Sanitised typed upstream errors |
| `backend/src/modules/ai/crypto.ts` | AI-specific AAD + v2 envelope seal/open + AI rewrap pass |
| `backend/src/modules/ai/credentials.ts` | Scope rules, resolution order, encryption, env fallback |
| `backend/src/modules/ai/config.ts` | Tenant policy defaults and reads |
| `backend/src/modules/ai/context.ts` | Tenant-scoped context resolution and field allowlists |
| `backend/src/modules/ai/prompt.ts` | Server-owned system prompt and safe context envelope |
| `backend/src/modules/ai/knowledge.ts` | Static VMR navigation + remediation workflow reference |
| `backend/src/modules/ai/schemas.ts` | Zod request/response schemas and limits |
| `backend/src/modules/ai/rate-limit.ts` | Per-user/tenant request and concurrency limits |
| `backend/src/modules/ai/usage.ts` | Token-cap preflight, daily accounting, estimates |
| `backend/src/modules/ai/routes.ts` | AI router and normalized SSE endpoint |
| `backend/src/main.ts` | Mount AI router with explicit `authRequired` + matching role gate |
| `backend/src/lib/public-destination.ts` | Add pinned streaming dial, byte cap, and local-origin policy seam |
| `backend/src/lib/vault.ts` | Include AI envelopes in key rotation |
| `backend/src/lib/http-logging.ts` | Redact provider-key headers |
| `backend/src/lib/errors.ts` | Add stable AI error codes/status mappings |
| `backend/src/middleware/rateLimit.ts` | Redis upgrade path for AI request limiters |
| `frontend/components/page-context.tsx` | Global pointer-only page context provider/hook |
| `frontend/lib/sse.ts` | Pure incremental SSE frame parser |
| `frontend/lib/ai-stream.ts` | `fetchRaw` transport + UTF-8 stream reader |
| `frontend/lib/use-ai-chat.ts` | Chat state, `LatestRequest` invalidation, abort/stop lifecycle |
| `frontend/lib/ai-types.ts` | Shared browser-side AI types |
| `frontend/lib/ai-actions.ts` | Deterministic role/context action-chip mapping |
| `frontend/components/ai-assistant.tsx` | Persistent FAB + non-modal chat panel + chat state |
| `frontend/components/ai-feature-settings.tsx` | Settings section: feature toggles, context policy, token cap, operator banner |
| `frontend/components/ai-settings-modal.tsx` | BYOK/team endpoint/credential Modal |
| `frontend/components/rbac.tsx` | Add fail-closed `use_ai_assistant` capability |
| `frontend/app/layout.tsx` | Mount `PageContextProvider` and persistent assistant inside `AuthProvider` |
| `frontend/app/findings/page.tsx` | Publish selected finding pointer |
| `frontend/app/devices/[id]/page.tsx` | Publish device pointer |
| `frontend/app/settings/page.tsx` | AI Assistant section, feature toggles, and credential-modal link |

---

## Data Model

Add to both Prisma schemas. `day` is a `YYYY-MM-DD` string to avoid dialect-specific date types.

```prisma
model AiCredential {
  id          String   @id @default(cuid())
  tenantId    String
  tenant      Tenant   @relation(fields: [tenantId], references: [id], onDelete: Cascade)
  userId      String?          // null = tenant default
  user        User?    @relation(fields: [userId], references: [id], onDelete: Cascade)
  scopeKey    String   @unique // tenant:<id> | user:<tenant>:<user>
  provider    String
  model       String
  baseUrl     String?          // null = preset default or inherited team endpoint
  networkMode String?          // cloud | local; inferred for presets
  secretEnc   String?          // secret-box v2 envelope; nullable for keyless local models
  keyRef      String   @unique // random non-secret correlation id for audit/UI
  labelLast4  String?
  enabled     Boolean  @default(true)
  createdAt   DateTime @default(now())
  updatedAt   DateTime @updatedAt
  @@index([tenantId, userId])
  @@index([tenantId, enabled])
}

model AiTenantConfig {
  tenantId                  String   @id
  tenant                    Tenant   @relation(fields: [tenantId], references: [id], onDelete: Cascade)
  assistantEnabled          Boolean  @default(true)
  contextEnabled            Boolean  @default(true)
  navigationHelpEnabled     Boolean  @default(true)
  remediationGuidanceEnabled Boolean @default(true)
  actionChipsEnabled        Boolean  @default(true)
  contextPolicy             String   @default("metadata_only") // off | metadata_only | full
  monthlyTokenCap           Int?
  updatedAt                 DateTime @updatedAt
}

model AiUsageDaily {
  tenantId        String
  tenant          Tenant   @relation(fields: [tenantId], references: [id], onDelete: Cascade)
  userId          String
  user            User     @relation(fields: [userId], references: [id], onDelete: Cascade)
  day             String
  provider        String
  model           String
  promptTokens    Int @default(0)
  completionTokens Int @default(0)
  estimated       Boolean @default(false) // true if any contribution was estimated
  @@id([tenantId, userId, day, provider, model])
  @@index([tenantId, day])
}
```

Add the inverse relation fields to `Tenant` (`aiCredentials`, `aiTenantConfig`, `aiUsageDaily`) and `User` (`aiCredentials`, `aiUsageDaily`) in both schemas so deletion cascades remove AI data.

### Credential and endpoint rules

- `scopeKey` is a non-null sentinel (`tenant:<id>` or `user:<tenant>:<user>`) with `@unique`; it enforces one credential per scope on both databases and avoids the nullable-`userId` unique-index trap.
- A **personal** credential may choose a preset provider/model/key. Its `baseUrl` must be null. For `custom` or a non-default local endpoint, it inherits the matching tenant-default endpoint.
- Only **TenantAdmin/SuperAdmin** may set a non-null `baseUrl` or `networkMode`, and only on the tenant-default credential. This prevents an Analyst from turning the backend into an SSRF probe.
- `keyRef` is generated once on create and preserved across key/provider rotation for audit correlation. Blank `apiKey` on update preserves the existing secret; a non-empty key is trimmed, sealed as a secret-box v2 envelope, and replaces `labelLast4`.
- Cloud providers require a non-empty key on create; blank is accepted only for keyless local providers or an update that preserves an existing secret. Provider changes decrypt with the old AAD and re-seal under the new AAD; the UI requires save-and-test before the new provider is used. Local providers may be keyless: `secretEnc` and `labelLast4` stay null and no Authorization header is sent.
- Each credential has an `enabled` switch in Settings. Disabling it removes that row from resolution and falls through to the next source; the change is audited. Resolution order: enabled personal row → enabled tenant-default row → `VMR_AI_*` env fallback → `409 AI_NOT_CONFIGURED`. A present but unreadable durable row fails closed and never falls back to env. `ResolvedCredential.keyRef` is populated from the durable row for non-secret model-list caching; env fallback leaves it undefined.
- Use `secret-box.ts` `sealEnvelope`/`openEnvelope` through a thin AI crypto helper. Each secret gets a fresh DEK wrapped by the active KEK; AAD is `ai:<tenantId>:<scopeKey>:<provider>`. Use `openEnvelope` directly so legacy hex cannot be accepted as an AI credential.
- Extend `rewrapAllSecrets()` (or add a dedicated AI rewrap pass called by the same rotation route) to include `AiCredential.secretEnc`; rotation must not report success while AI rows remain on an old key id.
- A personal credential can never pair a personal URL with the tenant default key. Credential and endpoint resolve as one unit: tenant key → tenant-configured host only; personal key → preset or inherited team endpoint only.
- The existing production contract already requires `VAULT_MASTER_KEY` before listen; AI inherits that requirement. Add no new mandatory secret and no launcher-gate change. Wrong/missing master key fails closed with `AI_KEY_STORAGE_UNAVAILABLE` or `AI_CREDENTIAL_UNREADABLE`; never fall back to plaintext.

---

## Provider Catalog

| Provider id | Request profile | Default base URL | Network |
|---|---|---|---|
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
| `custom` | `openai-compatible` | tenant-admin supplied | required |

Request differences:

- `openai`: `max_completion_tokens`, `stream_options.include_usage`, no `temperature` by default (reasoning-model compatibility).
- `openai-compatible`: `max_tokens`, `stream_options.include_usage` where the preset enables it. Ollama currently supports both.
- `anthropic`: `max_tokens`, top-level `system`, `x-api-key`, `anthropic-version` (centralised constant, currently `2026-10-21`).
- OpenCode presets send `User-Agent: vmr-ai-assistant/<version>` and `x-opencode-session: <sessionId>`.
- No request includes `tools`, `functions`, or `tool_choice`.

Model IDs are chosen from a provider-reported dropdown and persisted as validated strings; a manual model-ID option remains available for custom endpoints, new releases, and providers that do not expose a model-list API. The settings UI links to current provider model documentation. OpenCode external clients must use paid/Go models; free-tier chat models can return 403. NVIDIA uses hosted NIM at `https://integrate.api.nvidia.com/v1` with `Authorization: Bearer <NVIDIA_API_KEY>`; model IDs use the catalog namespace (for example `nvidia/<model>` or `meta/<model>`). Self-hosted NIM containers use the existing `custom`/`vllm` local path, not the hosted preset. Built-in local presets require `VMR_AI_ALLOW_LOCAL_EGRESS=1` and an exact origin in `VMR_AI_LOCAL_ORIGINS`; custom cloud endpoints require the host in `VMR_AI_EGRESS_ALLOWLIST`. Tenant admins cannot widen these operator-managed lists.

### Model Discovery

`GET /ai/models` uses the saved/resolved credential and the same pinned egress guard; the browser never sends a provider key or arbitrary model-list URL. The backend calls `GET {baseUrl}/models` with the provider's normal auth headers, normalizes results to `{id,label,contextWindow,maxOutput,deprecated}`, filters obvious non-chat entries, and caches the list for five minutes under a non-secret credential key (`keyRef`, or a user/provider/baseUrl key for env fallback).

| Provider | Model-list behavior |
|---|---|
| OpenAI / Gemini / NVIDIA / OpenRouter / Ollama / vLLM / LM Studio / OpenCode | OpenAI-compatible `data[]` list; use `name`/`display_name` and `limit.context`/`limit.output` when present. |
| Anthropic | `GET /v1/models` with `anthropic-version`; follow `after_id`/`has_more`/`last_id` pagination with a bounded page count. |
| Custom | Try `GET {baseUrl}/models`; if unsupported, return a typed empty/manual-fallback result rather than failing credential save. |

The dropdown includes a **Custom model ID…** entry and preserves an existing selection even when the provider stops listing it. Model discovery is rate-limited, timeout-bounded, response-size-capped, and never logs keys or raw provider bodies.

---

## API Contract

All routes require `authRequired` plus the role set behind the frontend fail-closed `use_ai_assistant` capability (`Analyst|Operator|TenantAdmin|SuperAdmin`). `VMR_PUBLIC_READ` never makes AI public. Phase 0 deliberately follows the repo's global non-GET `WRITE_ROLES` gate; Viewer/Auditor do not see the bubble and receive 403 on AI routes. Adding read-only-role access later requires an explicit, tested exemption rather than a UI-only mismatch.

| Method | Path | Role |
|---|---|---|
| GET | `/ai/config` | Analyst+; returns `{enabled, operatorDisabled, features, contextPolicy, monthlyTokenCap, keySource, resolvedProvider}` |
| PUT | `/ai/config` | TenantAdmin/SuperAdmin; accepts feature flags + context policy + token cap |
| GET | `/ai/credentials` | Analyst+; returns `mine` + `tenantDefault` metadata only |
| PUT | `/ai/credentials/me` | Analyst+ |
| DELETE | `/ai/credentials/me` | Analyst+ |
| PUT | `/ai/credentials/tenant-default` | TenantAdmin/SuperAdmin |
| DELETE | `/ai/credentials/tenant-default` | TenantAdmin/SuperAdmin |
| POST | `/ai/test` | Analyst+; 3/min; minimal no-context completion |
| GET | `/ai/models` | Analyst+; 10/min; provider-backed model dropdown data |
| POST | `/ai/chat` | Analyst+ |
| GET | `/ai/usage` | own usage; tenant aggregate for TenantAdmin/SuperAdmin |

Credential metadata never includes ciphertext or plaintext; `baseUrlHost` is returned only to TenantAdmin/SuperAdmin. `keySource` is `ring | master | lab`; the UI must not use `isVaultConfigured()` as an AI feature gate and must show a lab-key warning outside production.

`GET /ai/models` accepts only an optional credential scope (`auto | me | tenant-default`); it never accepts a provider URL or API key from the browser. It uses the saved/resolved credential, returns normalized model metadata, and falls back to manual model entry when the provider does not support discovery.

### Tenant Feature Controls

`features` is tenant-scoped and audited. The first four flags below are backend-enforced; `actionChipsEnabled` is server-controlled/console-enforced:

- `assistantEnabled`: hides the bubble and makes `/ai/chat` + `/ai/test` return `AI_DISABLED`; credential/config management remains available from Settings.
- `contextEnabled`: forces effective context policy to `off` while preserving the selected `contextPolicy` for re-enable.
- `navigationHelpEnabled`: omits the static navigation reference from the prompt.
- `remediationGuidanceEnabled`: omits the static remediation workflow reference from the prompt.
- `actionChipsEnabled`: server-controlled/console-enforced; the console hides/clears the client action registry, and no model output can create a chip.

`enabled = !operatorDisabled && features.assistantEnabled`. `operatorDisabled` comes from `VMR_AI_DISABLED=1`, is read-only in the UI, and wins over every flag. Every flag change is audited with before/after values through `withDurableWrite`.

`pagePath` is validated against the static VMR route allowlist; unknown paths are ignored rather than interpolated into the prompt.

`POST /ai/chat` body:

```ts
{
  message: string;                         // 1..4000 chars
  history?: { role: "user" | "assistant"; content: string }[]; // <=20, each <=4000
  context?: { type: "finding" | "device"; id: string };
  includeContext?: boolean;                // default true
  pagePath?: string;                       // <=512, query/hash stripped
  sessionId?: string;                      // <=128; generated per browser conversation
}
```

Normalized SSE:

```text
event: meta
data: {"provider":"...","model":"...","source":"user|tenant|env","contextPolicy":"metadata_only","context":{"type":"finding","id":"...","label":"CVE-..."},"requestId":"..."}

event: delta
data: {"text":"..."}

event: done
data: {"usage":{"promptTokens":123,"completionTokens":45,"estimated":false},"finishReason":"stop"}

event: error
data: {"code":"AI_PROVIDER_TIMEOUT","message":"The provider timed out. Try again."}
```

Headers: `Content-Type: text/event-stream`, `Cache-Control: no-cache, no-transform`, `Connection: keep-alive`, `X-Accel-Buffering: no`. Before headers, failures use the flat JSON error contract; after headers, failures use the SSE `error` event. Send a comment heartbeat every 15s. Abort upstream on `res.on("close")`. Respect `res.write()` backpressure. Never expose raw provider SSE or error bodies.

Error codes: `AI_DISABLED`, `AI_NOT_CONFIGURED`, `AI_KEY_STORAGE_UNAVAILABLE`, `AI_CREDENTIAL_UNREADABLE`, `AI_FORBIDDEN`, `AI_CONTEXT_NOT_FOUND`, `AI_EGRESS_DENIED`, `AI_LOCAL_EGRESS_DISABLED`, `AI_RATE_LIMITED`, `AI_CONCURRENCY_LIMITED`, `AI_TOKEN_CAP`, `AI_PROVIDER_AUTH`, `AI_PROVIDER_RATE_LIMIT`, `AI_PROVIDER_TIMEOUT`, `AI_PROVIDER_UNAVAILABLE`, `AI_CONTENT_FILTERED`, `AI_UPSTREAM_INVALID`, `AI_UPSTREAM_TOO_LARGE`.

---

## Context and Prompt Contract

### Policies

- `off`: no record context is sent to the model.
- `metadata_only` (default): CVE id, package name, installed/fixed versions, CVSS/severity, KEV/EPSS, finding status. **No hostname, description, evidence, IP, or command output.**
- `full`: adds hostname, OS, CVE description, curated evidence fields, and linked-task summaries. Still excludes raw `evidenceJson` command output, tokens, MFA secrets, enrollment material, and host IPv4/IPv6 addresses.

Caps: message 4,000 chars; history 20 turns; metadata context 8,000 chars; full context 24,000 chars; upstream response 256 KB; default output 1,024 tokens, hard ceiling 4,096; wall-clock timeout 120s. Truncation is explicit and reported in `meta`.

### Prompt structure

1. Fixed server-owned system prompt: VMR terminology, read-only rule, no tool use, ground claims in supplied context, say when unknown, never invent CVEs/packages/commands, never suggest bypassing approvals/maintenance windows, remind the user to verify vendor guidance.
2. Static VMR navigation reference, filtered by role and omitted when `navigationHelpEnabled=false`.
3. Static remediation workflow reference (statuses, KEV two-approval rule, evidence verification, maintenance windows, kernel-package handling), omitted when `remediationGuidanceEnabled=false`.
4. Context envelope as **data**, using a per-request random delimiter and `<` escaped as `\u003c` in JSON to prevent tag breakout.
5. Validated conversation history and latest user message.

The model never receives the API key, tenant id, user email, JWT, or arbitrary client system prompt.

### UI output

Model output is plain text (`whitespace-pre-wrap`, `break-words`), never `dangerouslySetInnerHTML` and never auto-linked HTML. Action chips come from `frontend/lib/ai-actions.ts` based on pointer + role, not from model text. Chat history lives in browser memory only and is cleared on reload/logout.

---

## Task 0 — Baseline, Worktree, and Preflight

**Files:**
- Create `docs/superpowers/specs/2026-11-27-ask-ai-assistant-design.md`
- Create `docs/superpowers/plans/2026-11-27-ask-ai-assistant.md`

- [ ] Record `git status` and the current dirty file; do not modify it.
- [ ] Create a worktree using the `using-git-worktrees` skill and move the execution session there.
- [ ] Copy the approved design and this plan into the two repo docs above before coding; do not copy the nonexistent `.superpowers/sdd` binding-correction path.
- [ ] Confirm Node `>=22.19.0`; install from the repository root only with `npm ci` (never inside a workspace).
- [ ] Stop the live stack before backend vitest: `.\stop-windows.ps1`.
- [ ] Run and record the baseline backend checks from `backend/`:
  - `npm run prisma:generate:sqlite`
  - `npx tsc -p tsconfig.check.json --noEmit`
  - `npx vitest run --fileParallelism false`
  - `npx tsc -p tsconfig.json`
- [ ] Run and record the baseline frontend checks from `frontend/`:
  - `npx tsc --noEmit`
  - `npx eslint .`
  - `npx vitest run`
  - `npx next build`
- [ ] Record pre-existing failures separately; do not fix unrelated issues or raise skip/lint baselines.

---

## Task 1 — Provider Catalog and Egress Guard

**Files:**
- Create `backend/src/modules/ai/types.ts`
- Create `backend/src/modules/ai/providers.ts`
- Create `backend/src/modules/ai/egress.ts`
- Create `backend/src/modules/ai/errors.ts`
- Modify `backend/src/lib/public-destination.ts`
- Test `backend/src/modules/ai/providers.test.ts`
- Test `backend/src/modules/ai/egress.test.ts`
- Extend `backend/src/lib/public-destination-inspection.test.ts`
- Create `backend/src/lib/public-destination-streaming.test.ts`

**Interfaces:**

```ts
export type ProviderId = "openai" | "anthropic" | "gemini" | "ollama" | "vllm" |
  "lmstudio" | "openrouter" | "nvidia" | "opencode-go" | "opencode-console" | "custom";
export type RequestProfile = "openai" | "openai-compatible" | "anthropic";
export type NetworkMode = "cloud" | "local";

export interface ResolvedCredential {
  source: "user" | "tenant" | "env";
  provider: ProviderId;
  model: string;
  baseUrl: string;
  networkMode: NetworkMode;
  apiKey?: string;
  last4?: string;
  keyRef?: string;            // non-secret cache/audit correlation id
}
export interface CredentialInput {
  provider: ProviderId;
  model: string;
  baseUrl?: string;
  networkMode?: NetworkMode;
  apiKey?: string;
}
export interface CredentialMetadata {
  id: string;
  keyRef: string;
  scope: "me" | "tenant-default";
  provider: ProviderId;
  model: string;
  baseUrlHost?: string;
  networkMode: NetworkMode;
  last4?: string;
  source: "user" | "tenant" | "env";
}
export interface ProviderPreset {
  id: ProviderId;
  label: string;
  requestProfile: RequestProfile;
  defaultBaseUrl?: string;
  networkMode?: NetworkMode;
  includeUsage: boolean;
}
export interface AiEgressPolicy {
  cloudHostAllowlist?: string[];
  localOrigins: string[];       // exact scheme/host/port, operator-managed
  allowLocalEgress: boolean;
  timeoutMs: number;
  maxResponseBytes: number;
}
export function requestAiUrl(
  url: string,
  init: RequestInit,
  policy: AiEgressPolicy,
  networkMode: NetworkMode,
  provider: ProviderId
): Promise<Response>;
```

- [ ] Write failing catalog tests: unique ids, valid presets, required profiles, exact OpenCode/Gemini/Ollama/OpenRouter/NVIDIA URLs.
- [ ] Write failing egress tests: HTTPS-only public cloud, exact local-origin allowlist, metadata/link-local blocked in both, URL credentials/query/hash and `//`/`@` path tricks rejected, joined request URL stays on the validated origin, public-at-save/private-at-call DNS rebinding blocked, custom cloud host rejected unless operator-allowlisted, no redirects, and streaming byte cap.
- [ ] Extend `public-destination.ts` with a pinned **streaming** request sibling that returns a web-standard `Response`/body stream; the existing buffered `requestPinnedPublicUrl` cannot safely carry an unbounded LLM stream. Reuse its resolver, IP pinning, peer re-check, and test transport seam.
- [ ] Implement cloud requests through the pinned streaming dialer on every call. The effective host allowlist is the selected preset's fixed host plus the operator list; `custom` has no implicit host. Implement local requests only when `allowLocalEgress` is true and the exact origin is in `localOrigins`; resolve/pin local hostnames per request and permit private/loopback only for that exact origin. A tenant/user cannot widen either env allowlist.
- [ ] Require HTTPS for every public host. Set `maxRedirections: 0`/`redirect: "error"`, enforce timeout + total response bytes, and abort on client disconnect.
- [ ] Document the Phase 0 proxy limitation: the pinned direct path does not inherit `HTTPS_PROXY`; never silently fall back to an unvalidated proxy.
- [ ] Run `npx vitest run src/modules/ai/providers.test.ts src/modules/ai/egress.test.ts src/lib/public-destination-inspection.test.ts src/lib/public-destination-streaming.test.ts --reporter=verbose` and confirm each fails before implementation and passes after.

---

## Task 2 — Streaming Adapters

**Files:**
- Create `backend/src/modules/ai/sse.ts`
- Create `backend/src/modules/ai/openai.ts`
- Create `backend/src/modules/ai/anthropic.ts`
- Create `backend/src/modules/ai/models.ts`
- Test `backend/src/modules/ai/sse.test.ts`
- Test `backend/src/modules/ai/openai.test.ts`
- Test `backend/src/modules/ai/anthropic.test.ts`
- Test `backend/src/modules/ai/models.test.ts`

**Interface:**

```ts
export interface ChatMessage { role: "user" | "assistant"; content: string }
export interface ChatRequest {
  system: string;
  messages: ChatMessage[];
  maxTokens: number;
  signal: AbortSignal;
  sessionId?: string;
}
export type ChatChunk =
  | { type: "text"; text: string }
  | { type: "usage"; promptTokens: number; completionTokens: number; estimated: boolean }
  | { type: "finish"; reason: string };

export type ProviderTransport = (
  url: string,
  init: RequestInit,
  egress: AiEgressPolicy,
  networkMode: NetworkMode,
  provider: ProviderId
) => Promise<Response>;

export function streamChat(
  request: ChatRequest,
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  transport?: ProviderTransport
): AsyncIterable<ChatChunk>;

export interface AiModelInfo {
  id: string;
  label: string;
  contextWindow?: number;
  maxOutput?: number;
  deprecated?: boolean;
}
export async function listAiModels(
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  signal?: AbortSignal
): Promise<AiModelInfo[]>;
```

- [ ] Write failing SSE parser tests with byte-split frames, multi-line `data:`, comments, `[DONE]`, unknown events, malformed JSON, and a 256 KB cap.
- [ ] Write failing OpenAI adapter tests for `max_completion_tokens` vs `max_tokens`, Authorization presence/absence, `stream_options`, delta parsing, final usage, content-filter/refusal mapping, 401/429 mapping, and abort.
- [ ] Write failing Anthropic tests for top-level `system`, `x-api-key`, version header, `message_start` input usage, `content_block_delta` text, cumulative `message_delta` output usage, ping/unknown events, and in-stream `error`.
- [ ] Write failing model-discovery tests for OpenAI-compatible lists, Anthropic pagination, non-chat filtering, custom unsupported-list fallback, cache keys that never contain plaintext, timeout/abort, and response-size caps.
- [ ] Implement the default transport through `requestAiUrl` (pinned cloud dialer or exact-origin local allowlist), not a raw provider `fetch`. In `NODE_ENV=test`, the default rejects with `AI_TEST_TRANSPORT_REQUIRED` unless an explicit fixture transport is injected. This makes accidental test egress impossible.
- [ ] Combine signals with `AbortSignal.any([request.signal, AbortSignal.timeout(timeoutMs)])`; do not retry streaming requests automatically.
- [ ] Ignore tool/function deltas; never execute them. Normalise absent usage with a conservative character-based estimate and `estimated: true`.
- [ ] Run the four test files and prove each fails when its parser/adapter/model-discovery behavior is removed.

---

## Task 3 — Persistence and Credential Resolution

**Files:**
- Modify `backend/prisma/schema.prisma`
- Modify `backend/prisma/schema.sqlite.prisma`
- Create the SQLite migration generated by `npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name ask_ai`
- Create the PostgreSQL twin under `backend/prisma/postgres-migrations/` with the same timestamp and `_ask_ai` suffix
- Create `backend/src/modules/ai/crypto.ts`
- Modify `backend/src/modules/ai/types.ts` (add `AiActor`)
- Create `backend/src/modules/ai/credentials.ts`
- Create `backend/src/modules/ai/config.ts`
- Modify `backend/src/lib/vault.ts`
- Test `backend/src/modules/ai/crypto.test.ts`
- Test `backend/src/modules/ai/credentials.test.ts`
- Test `backend/src/modules/ai/config.test.ts`
- Create `backend/tests/ai-postgres-migration.test.ts`

**Interfaces:**

```ts
export function aiCredentialAad(tenantId: string, scopeKey: string, provider: ProviderId): string;
export function sealAiCredential(plaintext: string, aad: string, ring: VaultKeyRing): string;
export function openAiCredential(ciphertext: string, aad: string, ring: VaultKeyRing): string;
export async function rewrapAiCredentials(ring: VaultKeyRing, db: PrismaClient): Promise<SecretRewrapCounts>;

// AiActor is the AI-local type matching the authenticated req.user shape.
export async function resolveAiCredential(tenantId: string, userId: string): Promise<ResolvedCredential>;
export async function upsertAiCredential(
  tenantId: string,
  actor: AiActor,
  scope: "me" | "tenant-default",
  input: CredentialInput
): Promise<CredentialMetadata>;
export async function deleteAiCredential(
  tenantId: string,
  actor: AiActor,
  scope: "me" | "tenant-default"
): Promise<void>;
```

- [ ] Write failing schema/migration tests: both schemas contain the three models and Tenant/User inverse relations; SQLite migration applies to a fresh test DB with cascade FKs; no JSON-text WHERE is introduced; the Postgres migration creates the same tables/indexes/FKs in a disposable database.
- [ ] Write failing crypto tests: AI-specific AAD, fresh DEK per seal, cross-tenant/scope/provider copy fails authentication, legacy hex is rejected, old-kid envelope rewraps under the active key, and tampered active envelope is counted as failure.
- [ ] Write failing credential tests with a second tenant fixture: user → tenant → env resolution, cross-tenant denial, personal-key privacy, `scopeKey` uniqueness, blank-key preservation, keyless local credential, ciphertext not equal to plaintext, wrong master key fails closed, and a personal URL can never receive the tenant key.
- [ ] Add models to both schemas; create the SQLite migration from `backend/` with `npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name ask_ai`, then hand-write its PostgreSQL twin in `backend/prisma/postgres-migrations/`. Run the migration-drift check against both provider histories.
- [ ] Implement `crypto.ts` around `secret-box.ts` with type-only imports for ring/count types to avoid a runtime cycle; extend the existing rotation route/pass to include AI rows and merge the counts. AI failures/conflicts participate in the existing rotation-incomplete refusal, so the old key is retained. Use compare-and-swap on `id + secretEnc` so a concurrent key update wins. No direct KEK encryption and no default `vault:default` AAD.
- [ ] Seal and validate before opening `withDurableWrite`; map key-storage failures to a typed `VmrError`, not `DB_UNAVAILABLE`. Never hold a transaction across a provider call.
- [ ] Refuse credential writes in no-DB demo mode rather than creating unaudited secrets. Use `requireDb()` in tests and the existing `testBearer`/`ensureTestUser` helpers.
- [ ] Implement endpoint inheritance, admin-only custom `baseUrl`, and the key/endpoint binding rule.
- [ ] Return `AiTenantConfig` code defaults when no row exists (all feature flags true, `metadata_only`, no token cap); do not write on GET. Test each flag's default and persistence.
- [ ] Run credential/config/crypto tests against the provisioned test DB; confirm no `dev.db` mutation and the audit chain still verifies.

---

## Task 4 — Context Resolver, Prompt, and Static Knowledge

**Files:**
- Create `backend/src/modules/ai/context.ts`
- Create `backend/src/modules/ai/prompt.ts`
- Create `backend/src/modules/ai/knowledge.ts`
- Test `backend/src/modules/ai/context.test.ts`
- Test `backend/src/modules/ai/prompt.test.ts`
- Test `backend/src/modules/ai/knowledge.test.ts`

**Interfaces:**

```ts
export type ContextPolicy = "off" | "metadata_only" | "full";
export type ContextPointer = { type: "finding" | "device"; id: string };

export interface ResolvedContext {
  pointer: ContextPointer;
  label: string;          // safe client display label
  policy: ContextPolicy;
  modelText: string;      // safe JSON envelope, or empty when off
  truncated: boolean;
}

export async function resolveAiContext(
  user: AiActor,
  pointer: ContextPointer,
  policy: ContextPolicy
): Promise<ResolvedContext | null>;

export function normalizePagePath(pagePath?: string): string | null;
export function buildSystemPrompt(role: string, pagePath?: string): string;
export function buildContextEnvelope(context: ResolvedContext, boundary: string): string;
```

- [ ] Write failing context tests for all three policies, cross-tenant 404 (including a finding whose related device is foreign), unknown id 404, unknown type 400, IPv4/IPv6 deny-list, exact full-context root/nested key sets, truncation, and no raw `evidenceJson`.
- [ ] Write failing prompt tests proving client system text is ignored, `<` is escaped, a random boundary prevents tag breakout, navigation is role-filtered, navigation/remediation sections are omitted when their feature flags are false, and `normalizePagePath` strips query/hash, accepts known routes, and rejects unknown/login paths.
- [ ] Write failing knowledge tests covering required routes, KEV two-approval risk-threshold condition (default 90), criticality-4 secure default with its explicit policy opt-out, maintenance-window, and kernel-package rules.
- [ ] Implement tenant-scoped Prisma reads for `finding` and `device` using `resolveTenantScope`/`requireTenantScope` plus an AI-owned per-resource guard; never accept record JSON from the client. A DB outage fails closed with data-unavailable, never an empty context.
- [ ] Run included free text through bounded `redactDiagnosticText` plus the AI token-pattern scrubber; keep the field allowlist authoritative.
- [ ] Implement fixed system prompt, navigation reference, remediation reference, and safe context envelope.
- [ ] Run tests and confirm the deny-list/cross-tenant tests fail if the relevant filter/where clause is removed.

---

## Task 5 — Routes, SSE, Limits, Usage, and Audit

**Files:**
- Create `backend/src/modules/ai/schemas.ts`
- Create `backend/src/modules/ai/rate-limit.ts`
- Create `backend/src/modules/ai/usage.ts`
- Create `backend/src/modules/ai/routes.ts`
- Modify `backend/src/main.ts`
- Modify `backend/src/lib/errors.ts`
- Modify `backend/src/modules/ai/errors.ts`
- Modify `backend/src/lib/http-logging.ts`
- Modify `backend/src/middleware/rateLimit.ts`
- Test `backend/src/modules/ai/routes.test.ts`
- Test `backend/src/modules/ai/rate-limit.test.ts`
- Test `backend/src/modules/ai/usage.test.ts`
- Extend `backend/src/middleware/error-shape.test.ts`

- [ ] Write failing Zod schema tests for body/history/context/page/session limits, provider/baseUrl/model/key validation, and model-discovery scope.
- [ ] Write failing `/ai/models` route tests for saved-credential resolution, role/rate limits, normalized output, unsupported-list fallback, cache isolation, and no key/URL in requests or logs.
- [ ] Write failing route tests: unauthenticated 401 even under public-read mode; Viewer/Auditor 403 and no AI capability; Analyst+ allowed; personal vs team authorization; no key 409; the four backend-enforced feature flags plus server-controlled/console-enforced `actionChipsEnabled`; `VMR_AI_DISABLED=1` overrides all flags; exact flat error codes.
- [ ] Write failing secret-leak tests with a positive control: the provider stub receives the sentinel, then plaintext key and ciphertext never appear in any response, log line, or audit `afterJson`; the audit event itself must exist.
- [ ] Write failing read-only proof: prompt asks for remediation dispatch; assert no `RemediationTask` or agent command row is created.
- [ ] Write failing stream tests using the fixture transport: `meta/delta/done/error`, client disconnect aborts upstream, heartbeat, backpressure, never-draining client timeout, post-header provider failure, total byte cap, and invalid egress config refused before SSE headers.
- [ ] Write failing usage tests: under-cap succeeds, over-cap returns 429 before fetch, actual usage upserts, absent usage is estimated. Document the cap as soft with bounded concurrency overshoot.
- [ ] Extend `ErrorCode`/`CODE_STATUS` for the stable AI codes, refactor `AiError` to extend `VmrError` so the global funnel preserves AI code/status, and add exact-status assertions; never use `>=500` as a proxy for the intended error.
- [ ] Add `x-api-key`, `api-key`, and `x-goog-api-key` to pino-http redaction. Read at most 8 KB of a provider error body and sanitise it with bounded diagnostic/token scrubbing; never place raw bodies in `VmrError.details`, logs, or client errors.
- [ ] Implement request limits (10 chat/user/min, 60 chat/tenant/min, 3 test/user/min), wire their Redis upgrade into `ensureRedisLimiters()`, and return the same `Retry-After`/`X-RateLimit-*` headers as the existing limiter.
- [ ] Implement a real concurrency semaphore (2/user, 4/tenant): Redis sorted-set token/expiry members with atomic prune/count/admit and token-only release; per-instance Map token→expiresAt entries with stale-token-safe release; acquire user→tenant, idempotent release on success/error/timeout/client close. Bound downstream drain waits so a slow reader cannot pin upstream/lease indefinitely.
- [ ] Wire credential/config routes to Task 3's already-audited `upsertAiCredential`/`deleteAiCredential`/`updateAiTenantConfig` services; do not duplicate mutation or audit logic. Route tests prove metadata-only audit and no chat-content audit.
- [ ] Apply `monthlyTokenCap` to all tenant requests regardless of key source. Implement usage preflight before provider fetch: estimate prompt tokens from the bounded request/context, add the max output reservation, and reject if monthly usage + estimate + reservation exceeds the cap. Record actual daily usage after stream completion via `withDbWrite`/short upsert, not `withDurableWrite`; `estimated` is OR-ed across contributions. Failed telemetry never erases an already-streamed answer and increments a metric.
- [ ] Mount the router with explicit `authRequired` and a router-level role check matching frontend `use_ai_assistant` (`WRITE_ROLES`); do not inherit public-read behaviour or rely on the UI to hide forbidden routes.
- [ ] Run all AI backend tests and the existing audit/DB/error-shape tests; confirm no regression in hash-chain, durable-write, or rate-limit behaviour.

---

## Task 6 — Frontend Context Provider and SSE Client

**Files:**
- Create `frontend/components/page-context.tsx`
- Create `frontend/lib/sse.ts`
- Create `frontend/lib/ai-types.ts`
- Create `frontend/lib/ai-stream.ts`
- Create `frontend/lib/use-ai-chat.ts`
- Test `frontend/lib/page-context.test.tsx`
- Test `frontend/lib/sse.test.ts`
- Test `frontend/lib/ai-stream.test.ts`
- Test `frontend/lib/use-ai-chat.test.tsx`

**Interfaces:**

```ts
export interface PageContextPointer {
  owner: string;
  type: "finding" | "device";
  id: string;
  label?: string;
}
export interface AiActionDescriptor { id: string; label: string }
export interface PageContextSnapshot {
  pointer: PageContextPointer | null;
  actions: AiActionDescriptor[];
}
export class PageContextRegistry {
  getSnapshot(): PageContextSnapshot;
  subscribe(listener: () => void): () => void;
  setPointer(pointer: PageContextPointer | null): void;
  setActions(owner: string, actions: AiActionDescriptor[], handlers: Record<string, () => void>): void;
  clearActions(owner: string): void;
  run(actionId: string): void;
}
export function useSetPageContext(pointer: Omit<PageContextPointer, "owner"> | null): void;
export function usePageContext(): PageContextPointer | null;
export function useRegisterAiActions(
  owner: string,
  actions: AiActionDescriptor[],
  handlers: Record<string, () => void>
): void;
export function useAiActionRegistry(): { actions: AiActionDescriptor[]; run: (id: string) => void };

export interface AiChatRequest {
  message: string;
  history?: { role: "user" | "assistant"; content: string }[];
  context?: { type: "finding" | "device"; id: string };
  includeContext?: boolean;
  pagePath?: string;
  sessionId?: string;
}
export interface AiMeta {
  provider: string;
  model: string;
  source: "user" | "tenant" | "env";
  contextPolicy: "off" | "metadata_only" | "full";
  context: { type: "finding" | "device"; id: string; label: string } | null;
  requestId: string;
}
export interface AiDone {
  usage: { promptTokens: number; completionTokens: number; estimated: boolean };
  finishReason: string;
}
export type AiStreamEvent =
  | { type: "meta"; data: AiMeta }
  | { type: "delta"; data: { text: string } }
  | { type: "done"; data: AiDone }
  | { type: "error"; data: { code: string; message: string } };

export interface SseEvent { event: string; data: string; id?: string }
export function drainSseFrames(buffer: string): { events: SseEvent[]; rest: string };

export function streamAiChat(
  body: AiChatRequest,
  signal: AbortSignal,
  onEvent: (event: AiStreamEvent) => void
): Promise<void>;

export function useAiChat(): {
  messages: { role: "user" | "assistant"; text: string }[];
  status: "idle" | "sending" | "streaming" | "done" | "error";
  error: { code: string; message: string } | null;
  send: (message: string) => Promise<void>;
  stop: () => void;
  clear: () => void;
};
```

- [ ] Write failing `PageContextRegistry` tests: stable snapshots/subscribe, set/clear context, rapid navigation owner-safe cleanup, stale entity replacement, declared-descriptor-only action dispatch, duplicate/undeclared ID fail-closed behavior, handler register/cleanup/run by owner, and no data beyond pointer/label is published to the server. Do not rely on hook-host React context propagation (`useContext` is stubbed there).
- [ ] Write failing pure-parser tests: `\n\n` and `\r\n\r\n`, comments, multi-line `data`, default `message` event, `[DONE]`, malformed JSON, and unknown events.
- [ ] Write failing transport tests with a controllable `ReadableStream`: Authorization comes from `fetchRaw`, `TextDecoder({stream:true})` preserves split UTF-8, abort reaches the real request, and `fetchApi` is never used for SSE.
- [ ] Write failing `useAiChat` hook-host tests: send/append/stream/complete, `meta` is non-terminal, premature EOF after `meta` errors, Stop aborts and invalidates late chunks, same-tick sends preserve transcript order/history, error preserves the prompt, clear resets state, and unmount aborts. Use `frontend/lib/a11y-model.ts` for focus/tab assertions instead of source text.
- [ ] Mount `PageContextProvider` in `app/layout.tsx` inside `AuthProvider`. It must be an ancestor of page components so `useSetPageContext` is valid.
- [ ] Implement pointer-only state, an owner-scoped client action registry, and owner-safe cleanup on pathname change/unmount. Clear/ignore the registry when `features.actionChipsEnabled=false`. Only the pointer is sent to the server; handlers never cross the wire.
- [ ] Implement the pure parser, then the thin `fetchRaw` transport. Non-2xx JSON responses become `{code,message}` error events; only `text/event-stream` is read as a stream. `EventSource` is not used because it cannot carry the Authorization header.

---

## Task 7 — Assistant Panel and Settings Modal

**Files:**
- Create `frontend/components/ai-assistant.tsx`
- Create `frontend/components/ai-settings-modal.tsx`
- Modify `frontend/components/rbac.tsx`
- Modify `frontend/app/layout.tsx`
- Modify `frontend/app/settings/page.tsx`
- Test `frontend/components/ai-assistant.test.tsx`
- Test `frontend/components/ai-feature-settings.test.tsx`
- Test `frontend/components/ai-settings-modal.test.tsx`

- [ ] Add `use_ai_assistant` to `PERM_MAP` for `Analyst|Operator|TenantAdmin|SuperAdmin` and `manage_ai_settings` for `TenantAdmin|SuperAdmin`; add labels/reasons and keep unknown actions fail-closed. Add behavioural tests for both capabilities.
- [ ] Write failing hook-host tests: FAB opens the panel, empty state, send appends a user message, fixture stream renders text, Stop both aborts and invalidates the generation via `LatestRequest`, late chunks cannot paint, error state, close returns focus, settings opens, and model HTML renders as text.
- [ ] Write failing settings tests: key field starts empty even when a credential exists, reveal toggle, save clears the key, blank update means preserve, credential enabled switch changes resolution fallback, Save and test targets the selected saved scope even when a personal credential shadows the team default or the selected row is disabled, Save and test is disabled when AI is disabled, delayed saves cannot mix scopes, omitted team URL preserves the existing endpoint, explicit clear restores the preset, model dropdown loads/filters/refreshes, manual model fallback works, existing model survives an omitted list entry, delete confirmation, team controls hidden from non-admins, each feature toggle persists, operator override is read-only, and the AI section remains visible when the bubble is disabled.
- [ ] Mount the assistant in `app/layout.tsx` inside `AuthProvider`, **not** in `Shell`. `Shell` remounts per page and would destroy conversation/stream state on navigation. Self-gate on `useAuth().user`, `usePathname() !== "/login"`, `useRole().can("use_ai_assistant")`, and the server's `/ai/config.enabled` (`!operatorDisabled && features.assistantEnabled`).
- [ ] Implement the chat panel as a non-modal `fixed` `<aside role="dialog" aria-modal="false" aria-labelledby=…>` at `z-40`. A HeroUI Modal/Drawer would inert the page and prevent the operator from copying a CVE or reading the table while chatting; a non-modal Popover dismisses on outside interaction.
- [ ] Use `aria-expanded`/`aria-controls` on the FAB; move focus to the composer on open and return it to the FAB on close. Scope Escape to the panel so one keypress cannot also close the findings Drawer.
- [ ] Put `role="status" aria-live="polite"` on a separate "Generating… / Answer complete" line, never on the growing answer text.
- [ ] On `<1023px`, make the panel a full-height non-modal sheet using `100dvh`/`--visual-viewport-height` plus `env(safe-area-inset-bottom)`. Keep the composer reachable with the mobile keyboard. Do not add a JS typewriter; if one is added later, gate it on `prefers-reduced-motion`.
- [ ] Offset the collapsed FAB above the bottom-right toast strip and keep it at `z-40`; HeroUI overlays and all toast surfaces remain `z-50`.
- [ ] Implement distinct states: not configured (Configure action, no Retry), disabled, loading meta, empty suggestions, streaming, stop, complete, error/retry with prompt preserved, context-off, and server-echoed provider/context indicator.
- [ ] Render model output as plain text with a persistent "AI can make mistakes — verify before acting" notice. No Markdown/HTML dependency and no `dangerouslySetInnerHTML`.
- [ ] Implement `Modal.Backdrop` credential settings with provider dropdown, model dropdown loaded from `GET /ai/models`, manual model-ID fallback, refresh action, advanced team endpoint, key password input, enabled switch, save/delete, and save-and-test. Save and test must target the selected saved credential scope (including a disabled row) instead of auto-resolving a different personal/team/env credential; disable it when AI is disabled. Disable all form controls during save and guard post-save hydration by scope. Omitted `baseUrl` preserves the existing endpoint; only an explicit clear resets to the provider preset, and custom providers cannot be cleared. Preserve the current model when discovery omits it; never silently select a different model. Use the existing integration-credential write-only contract; never prefill an existing key.
- [ ] Implement `AiFeatureSettings` with the five feature toggles, context policy, token cap, and read-only operator banner. Add it as a real **AI Assistant** section in `frontend/app/settings/page.tsx` and its `SECTIONS` registry. TenantAdmin/SuperAdmin can edit; Analyst/Operator see read-only state.
- [ ] Keep the personal-key form accessible from the bubble without moving it behind the SuperAdmin-only page gate. The Settings AI section remains reachable when the bubble is hidden.

---

## Task 7b — NVIDIA NIM and Model Discovery Dropdown (Post-Task 7 Delta)

This task backfills the NVIDIA and model-discovery requirements already described in the Provider Catalog, Task 1, Task 2, Task 5, and Task 7 sections. It is separate because Tasks 1–7 were implemented before the user added these requirements.

**Files:**
- Modify `backend/src/modules/ai/types.ts` (`ProviderId`, `ResolvedCredential.keyRef`, model types)
- Modify `backend/src/modules/ai/providers.ts` (NVIDIA preset + model-list metadata)
- Modify `backend/src/modules/ai/egress.ts` (NVIDIA fixed host authorization)
- Create `backend/src/modules/ai/models.ts`
- Modify `backend/src/modules/ai/routes.ts` (`GET /ai/models`)
- Modify `backend/src/modules/ai/credentials.ts` (populate non-secret `keyRef`)
- Modify `frontend/components/ai-settings-modal.tsx` (provider/model dropdowns + manual fallback)
- Test `backend/src/modules/ai/providers.test.ts`
- Test `backend/src/modules/ai/egress.test.ts`
- Test `backend/src/modules/ai/models.test.ts`
- Test `backend/src/modules/ai/routes.test.ts`
- Test `backend/src/modules/ai/credentials.test.ts`
- Test `frontend/components/ai-settings-modal.test.tsx`

**Interfaces:**

```ts
export interface AiModelInfo {
  id: string;
  label: string;
  contextWindow?: number;
  maxOutput?: number;
  deprecated?: boolean;
}
export async function listAiModels(
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  signal?: AbortSignal
): Promise<AiModelInfo[]>;
```

- [ ] Add NVIDIA NIM as `openai-compatible`, base URL `https://integrate.api.nvidia.com/v1`, cloud network mode, fixed host authorization, and provider tests.
- [ ] Add non-secret `keyRef` to resolved credential metadata for model-list caching.
- [ ] Implement model discovery via `GET {baseUrl}/models` with normal provider auth, OpenAI-compatible normalization, Anthropic pagination, non-chat filtering, custom unsupported-list fallback, timeout/abort, response cap, and five-minute cache keyed by `keyRef` or non-secret env identity.
- [ ] Add `GET /ai/models` with Analyst+ role gate, 10/min rate limit, saved-credential resolution, no client-supplied URL/key, and `Cache-Control: no-store` applied before authentication/role/validation/rate-limit/upstream responses.
- [ ] Keep full team `baseUrl` out of all audit `beforeJson`/`afterJson`; audit metadata always omits both `baseUrl` and `baseUrlHost`, with Auditor/Analyst read tests.
- [ ] Replace free-text-only model entry with a provider dropdown plus **Custom model ID…** fallback; preserve an existing selection when omitted, never silently switch models, and do not let late discovery override explicit manual-entry intent.
- [ ] Provider changes explicitly clear a previous custom/overridden endpoint when moving to a preset, or display and confirm the preserved endpoint; add custom/overridden-team → preset tests.
- [ ] Return the full custom team `baseUrl` only to TenantAdmin/SuperAdmin (or support an explicit unchanged-endpoint sentinel) so admins do not have to re-enter it on every save.
- [ ] Add a strict rate-limited force-refresh path that bypasses the five-minute model-list cache, and test that refresh reaches the provider.
- [ ] Move global config/parent/assistant refresh notification outside the Modal's scope-specific form-hydration guard so a queued scope switch cannot leave other surfaces stale after a durable save.
- [ ] Run focused backend/frontend tests, typechecks, builds, and live-browser verification of provider/model selection.

## Task 8 — Page Wiring and Deterministic Action Chips

**Files:**
- Modify `frontend/app/findings/page.tsx`
- Modify `frontend/app/devices/[id]/page.tsx`
- Create `frontend/lib/ai-actions.ts`
- Test `frontend/lib/ai-actions.test.ts`
- Test `frontend/app/findings/ai-context.test.tsx`

- [ ] Write failing action-chip tests for Analyst/Operator/TenantAdmin and finding/device pointers; Viewer/Auditor receive no assistant/chips; model text must not affect chips. Render every chip through `capabilityFor(role, action)` and the existing page handlers. The registry must start disabled and enable only after a validated `/ai/config` response; deferred/rejected config tests prove no pre-resolution actions. Device remediation uses `dispatch`, and pointer/action cleanup is verified before passive effects drain.
- [ ] Publish `{type:"finding", id:selected.id, label:cveId}` from the findings drawer state and clear it when the drawer closes.
- [ ] Publish `{type:"device", id, label:hostname}` from device detail after load and clear on unmount/not-found.
- [ ] Build deterministic descriptors with `ai-actions.ts`, then register page-local handlers with `useRegisterAiActions` only when `features.actionChipsEnabled=true`. Chips open existing `RemediateKbModal`, evidence, triage, device, or findings routes; every handler re-runs existing RBAC/approval/maintenance-window gates.
- [ ] Verify page context never includes raw finding/device JSON and no action handler is serialized or sent to the provider.

---

## Task 9 — Fixture, Playwright, and Live Browser Verification

**Files:**
- Create `backend/src/modules/ai/test-fixture.ts`
- Create `frontend/tests/ai-panel.spec.ts`
- Modify `frontend/playwright.config.ts`
- Modify `frontend/spec-collection.test.ts`
- Modify `.github/workflows/ci.yml`

- [ ] Implement an in-process scripted provider fixture in `test-fixture.ts`, activated only by explicit `VMR_TEST_AI_FIXTURE=1` and refused when `NODE_ENV=production`. It returns web-standard `Response`/`ReadableStream` OpenAI-compatible chat SSE and model-list JSON, including usage, latency, slow/error cases, and no network calls. Wire it into both `streamChat` and model discovery behind the same guard; unit tests may still inject transports directly.
- [ ] Add `frontend/tests/ai-panel.spec.ts` to the literal `testMatch` list in `playwright.config.ts` and update `spec-collection.test.ts` in the same change. Do not leave an orphaned spec or silently add it to `DEFERRED`.
- [ ] The spec must prove non-vacuity: assert the fixture's first frame arrives and the provider name is painted before asserting tokens; assert `page.on("request")` sees only the VMR API origin and no provider host.
- [ ] Reuse the existing E2E auth/fixture helpers. Seed data contains zero CVEs, so create a minimal device/finding through the existing API fixture path before asserting the context chip. Fail fast if an Analyst credential already exists; take ownership only after this run saves it. Cleanup must attempt credential, settings, task, device, and finding removal independently, aggregate failures, and report only after every attempt. Use a controllable/held stream for incremental-growth proof and assert growth before screenshots. Prove `/login` rendered before asserting bubble absence, bind sanitization sentinel absence to the user message, and avoid early-exit `grep -q` in CI Chromium assertions.
- [ ] Cover: bubble absent on `/login`, present for Analyst+, opens, context chip names the selected CVE, incremental text growth, Stop cancels and freezes the answer, not-configured shows Configure rather than Retry, settings save shows masked last4, provider error is sanitized, mobile panel stays within the viewport, and toggling each feature off/on changes both Settings state and live assistant behaviour.
- [ ] Run the repo Playwright runner in CI or after installing its pinned Chromium. On this machine the repo runner wants chromium-1243 while the Playwright MCP has chromium-1254; do not claim the repo runner passed if it could not launch. Use the MCP for mandatory local live verification.
- [ ] Perform OpenChamber/Playwright MCP verification at desktop and 390×844: log in, open the assistant, capture ~1s and completion screenshots, prove DOM text length grows, open a real finding Drawer and verify the chip updates, Stop and verify no growth for 3s plus request cancellation, trigger a toast in light/dark themes, and verify no overlap.
- [ ] Verify keyboard/focus: FAB → composer, Tab stays within the settings Modal, scoped Escape closes only the panel, focus returns to FAB, and page scroll height does not change.
- [ ] After browser work, stop the live stack before any backend vitest run.

---

## Task 10 — Docs, Deployment, and Operational Controls

**Files:**
- Modify `docs/superpowers/specs/2026-11-27-ask-ai-assistant-design.md`
- Create `docs/decisions/2026-11-27-ai-assistant-credentials-and-egress.md`
- Modify `docs/decisions/2026-11-25-secret-key-hierarchy.md`
- Create `docs/modules/ai.md`
- Modify `docs/modules/README.md`
- Create `docs/flows/ai-ask.md`
- Modify `docs/flows/README.md`
- Modify `docs/architecture.md`
- Modify `docs/database.md`
- Modify `docs/security.md`
- Modify `docs/lib/security.md`
- Modify `docs/runbook.md`
- Modify `docs/install.md`
- Modify `docs/frontend/api-client.md`
- Modify `docs/testing.md`
- Modify `docs/deployment.md`
- Modify `README.md`
- Modify `backend/.env.example`
- Modify `docker-compose.yml`
- Modify `scripts/production-deployment-contract.test.mjs`
- Modify `backend/tests/op031-env-example.test.ts`
- Modify `AGENTS.md` with the invariants below

- [ ] After the tests exist, create the decision record with the required fenced `json` block and unindented `Implemented by:` / `Pinned by:` lines naming real test files. It states: server-resolved pointer-only context, tenant policy, no fleet/domain writes, secret-box v2 + AI AAD + rotation, key/endpoint scope binding, admin-only full endpoint metadata excluded from audit, model discovery through saved credentials with non-secret cache identity and no-store on every response, no test egress, admin-only custom endpoints, HTTPS + per-request IP pinning, exact local-origin allowlist, no redirects, no raw prompt/response logs, and no provider host in console CSP.
- [ ] Add `docs/modules/ai.md` + index row and `docs/flows/ai-ask.md` + index row. Document all routes including `/ai/models`, NVIDIA NIM, provider-backed model dropdown/manual fallback, five tenant feature toggles, server enforcement, and operator kill-switch precedence. The flow is pointer → tenant re-resolve → policy → prompt → egress guard → provider → normalized SSE.
- [ ] Update `docs/architecture.md`: 16th domain router, `/api/v1/ai` mount, model count 34→37, Flow 4, optional AI env entries, and a known-boundary bullet. Update `docs/database.md` with the three models and both migration trees.
- [ ] Add an outbound-egress section to `docs/security.md`; state that `off` means zero record-context bytes (the user's message still goes to the chosen provider) and the console CSP never gains a provider origin. Update `docs/lib/security.md` with the AI AAD/rewrap and pinned-dialer contract.
- [ ] Update the runbook: OpenAI/Anthropic/Gemini/OpenRouter/NVIDIA NIM/OpenCode provider setup, model dropdown discovery and manual fallback, Ollama/vLLM/LM Studio/self-hosted NIM networking, Docker `host.docker.internal`, `NODE_EXTRA_CA_CERTS`, kill switch, usage/cap, sanitised troubleshooting, admin-only endpoint visibility vs audit secrecy, and the rule that vault keys are escrowed separately because backup env files are redacted.
- [ ] Correct the backup claim in `docs/runbook.md`, `docs/install.md`, and `AGENTS.md`: a backup does **not** contain `VAULT_MASTER_KEY`/`VAULT_KEYS`; loss requires re-entering secrets, while rotation has its existing runbook.
- [ ] Document that `setup-onprem.sh` rewrites env files on acknowledged upgrades, so console/vault configuration is the supported AI path. Document that a runtime API override must match the build-time CSP origin in `docs/frontend/api-client.md`.
- [ ] Update the secret-key-hierarchy decision to include the AI AAD/rewrap contract and pin it with the AI crypto/rotation tests.
- [ ] Add optional `VMR_AI_DISABLED`, `VMR_AI_PROVIDER`, `VMR_AI_BASE_URL`, `VMR_AI_NETWORK_MODE`, `VMR_AI_MODEL`, `VMR_AI_API_KEY`, `VMR_AI_ALLOW_LOCAL_EGRESS`, `VMR_AI_LOCAL_ORIGINS`, `VMR_AI_EGRESS_ALLOWLIST`, `VMR_AI_TIMEOUT_MS`, `VMR_AI_MAX_RESPONSE_BYTES`, `VMR_AI_MAX_OUTPUT_TOKENS`, `VMR_AI_USER_REQUESTS_PER_MIN`, and `VMR_AI_TENANT_MAX_CONCURRENT` to `.env.example`; add the missing `VAULT_KEYS`/`VAULT_ACTIVE_KEY_ID` entries because the runbook references the key ring.
- [ ] Document the optional deployment-managed `VMR_AI_*` fallback in `README.md` and `docs/deployment.md`; do not change the production-precondition table. Forward optional `VMR_AI_*` values in Compose and assert the forwarding separately. Do not add a model-server service, a new mandatory production secret, a launcher refusal, or a `NEXT_PUBLIC_*` flag.
- [ ] Add AGENTS.md invariants:
  1. AI context is server-resolved from a pointer; clients never supply context/system prompts.
  2. AI has no remediation/finding/policy/scan/agent-command write path; only usage + audit rows may be persisted.
  3. AI secrets use the secret-box v2 envelope with AI-specific AAD, are included in key rotation, are never returned/logged/audited, and are never stored in `PlatformSetting`.
  4. Custom endpoints are tenant-admin managed; public egress is HTTPS + IP-pinned per request; local egress requires an operator exact-origin allowlist; `NODE_ENV=test` never reaches a provider without an explicit fixture transport.
  5. Cloud `full` context requires explicit tenant opt-in; the console CSP never includes a provider origin.
  6. AI navigation/remediation knowledge is server-owned and must change with the shell/workflow; tests pin required routes and safety rules.
  7. AI feature toggles are tenant-scoped, audited, and TenantAdmin/SuperAdmin-only; the first four are backend-enforced and `actionChipsEnabled` is server-controlled/console-enforced. `VMR_AI_DISABLED=1` overrides them all for chat/test and assistant visibility.
- [ ] Document the guarded AI provider fixture, collected Playwright smoke, pinned Chromium requirement, and known independent audit-paging baseline failure in `docs/testing.md`.
- [ ] Run `node --test scripts/documentation-contract.test.mjs`, `node --test scripts/production-deployment-contract.test.mjs`, and the env-example test. Decision pins must exist and be test-shaped; optional AI vars must not become mandatory-secret assertions.
- [ ] Review fix: document `/config` as selected policy plus `contextEnabled` (no nonexistent effective-policy field); describe action chips as server-controlled/console-enforced while the other four toggles remain server-enforced; make the early `/ai/models` no-store matcher follow Express case-insensitive/trailing-slash aliases and prove those aliases through the deployed auth/rate-limit chain.

---

## Task 11 — Full Verification and Quality Pass

**Files:**
- Create `docs/adr/0018-ask-ai-assistant.md`

- [ ] Prove every new regression test against a revert; restore byte-exact and verify a clean feature diff afterwards.
- [ ] Run backend verification in AGENTS.md order:
  - `npm run prisma:generate:sqlite`
  - `npm run test:provision -- --ci`
  - `npx tsc -p tsconfig.check.json --noEmit`
  - `npx vitest run --fileParallelism false`
  - `npx tsc -p tsconfig.json`
  - `npx tsx scripts/check-migration-drift.ts`
  - `npx vitest run tests/e2e/t01-t10.e2e.test.ts --fileParallelism false --reporter=verbose` as the explicit 10/10 release gate.
- [ ] Validate Postgres generation/migration in a disposable checkout or temp output, then regenerate SQLite before leaving the working checkout on its normal client.
- [ ] Run the unchanged agent workspace checks: `go vet ./...`, `go test ./... -count=1`, and the Linux/Windows cross-builds; record any toolchain limitation.
- [ ] Run frontend verification:
  - `npx tsc --noEmit`
  - `npx eslint .`
  - `npx vitest run`
  - `npx next build`
- [ ] Run `node --test scripts/documentation-contract.test.mjs` and `node --test scripts/production-deployment-contract.test.mjs`; confirm optional AI vars are forwarded without becoming mandatory production secrets.
- [ ] Rebuild the live stack with `scripts/rebuild.ps1`; repeat browser verification against the rebuilt production code, not a dev server.
- [ ] Create ADR `0018` with the actual verify log, per-phase `Delivered:` / `Remains stubbed:`, files changed, and residual concerns. Link to the decision record instead of restating it, then rerun the documentation contract.
- [ ] Spawn a fresh quality-pass subagent to review security, tenant isolation, secret handling, streaming lifecycle, accessibility, tests, and docs. Resolve all critical/high findings.
- [ ] Confirm the final diff contains no unrelated changes, no new dependencies, no plaintext key, no source-text tests, and no writes to `agent/dist`.
- [ ] Final quality fixes: refuse model-discovery network egress under `NODE_ENV=test` without a fixture/injected transport; build the CI browser lane with the matching `NEXT_PUBLIC_API_URL`; serialize/transactionally merge partial tenant-config updates; tie concurrency leases to the effective timeout plus drain margin; reset assistant conversation state before paint on any account-owner change; contain focus for the full-screen mobile panel; and always attempt fixture-credential cleanup after a clean preflight even if the save response is lost.
- [ ] Final quality re-review fixes: require both executable pinned-transport halves before allowing model-discovery network access, with `{}`/resolver-only/connect-only negatives; suspend the mobile assistant focus guard for a topmost portaled dialog so AI Settings and action-modal focus works at 390px, with focus-return coverage; and add route-level proof that the configured timeout plus drain margin actually reaches the concurrency lease.

---

## Threat Model and Residual Risk

| Threat | Control |
|---|---|
| Tenant user points backend at internal metadata/service | Admin-only custom endpoints, operator local-origin allowlist, HTTPS + IP pinning on every request, redirects disabled |
| Tenant key sent to a user-controlled host | Key/endpoint resolve as one unit; personal URL can never use tenant default key |
| Cross-tenant record/key access | JWT-derived tenant, tenant-scoped queries, `scopeKey`, AI-specific AAD, 404 on foreign ids |
| Key leaks via API/log/audit/browser storage | Secret-box v2 envelope, write-only metadata, header/error redaction, whitelisted audit, no localStorage, leak tests |
| Prompt injection in CVE/evidence text | Data envelope, escaped JSON, no tools, read-only module, plain-text output, metadata-only default |
| Model hallucination causes unsafe action | Grounding prompt, disclaimer, deterministic chips, existing gates re-run |
| Cost/DoS abuse | Rate + concurrency limits, output/context caps, soft token cap, no retries, kill switch |
| Provider outage/malformed stream | Typed sanitised errors, SSE error event, size cap, abort/timeout |
| Sensitive data retention | No server chat history; local-first; visible provider/context indicator |
| User re-enables operator-disabled AI | `operatorDisabled` is derived from env, read-only in API/UI, and overrides every tenant flag |

Residual risks accepted for Phase 0: prompt injection can still produce wrong advice; cloud providers apply their own retention terms; the token cap is soft with bounded concurrency overshoot; the pinned direct egress path does not inherit `HTTPS_PROXY`; local-model availability/hardware and vault-key escrow are operator responsibilities.

---

## Rollout and Rollback

1. Deploy migrations with `VMR_AI_DISABLED=1`.
2. Verify/escrow the existing `VAULT_MASTER_KEY` (and ring keys if configured); configure an allowlisted local provider first; run `POST /ai/test`.
3. Enable for admin/analyst pilot; verify browser flows and usage.
4. Enable cloud providers only after the tenant reviews `metadata_only` vs `full` and provider retention terms.
5. Tenant admins can turn features off/on from Settings without a redeploy; `VMR_AI_DISABLED=1` remains the instant operator rollback. No schema rollback is required. Keep ciphertext backups and the separately escrowed master/ring keys intact.

---

## Definition of Done

- All requested providers — including NVIDIA NIM — have presets, model dropdown discovery, manual fallback, and contract tests; no new runtime dependency.
- A user can save/rotate/delete a personal key; a tenant admin can manage the team default, policy, and all five feature toggles from Settings; keys are never readable back and the operator kill switch always wins.
- The assistant streams normalized SSE, understands the selected finding/device, answers navigation/remediation questions, and never mutates VMR domain state.
- Tenant isolation, key/endpoint binding, pinned SSRF, secret-leak, no-domain-write, rate/concurrency/cap, abort, malformed-stream, and key-rotation tests pass.
- Both Prisma schemas and both migration trees are in sync; SQLite and disposable-Postgres tests prove the three tables; the isolated test DB is provisioned from migrations.
- Accessibility, mobile layout, plain-text rendering, and all required browser states are verified live.
- Architecture, ADR, decision doc, runbook, env examples, deployment wiring, and AGENTS.md invariants are current.
- Independent quality pass has no unresolved critical/high findings.
