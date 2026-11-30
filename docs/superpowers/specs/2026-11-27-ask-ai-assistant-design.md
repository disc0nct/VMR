# Ask AI Floating Assistant — Design Spec

**Date:** 2026-11-27  
**Status:** implemented; Task 11 verification, ADR 0018, and independent quality pass complete 2026-11-28; real NVIDIA NIM dropdown/chat verification passed  
**Plan:** `docs/superpowers/plans/2026-11-27-ask-ai-assistant.md`

## 1. Objective

Add a persistent, context-aware "Ask AI" assistant to VMR for vulnerability triage, remediation guidance, and platform navigation. Users bring their own provider key. The assistant is read-only and cannot mutate VMR domain state.

## 2. Locked Product Decisions

1. **Provider abstraction:** hand-rolled TypeScript layer with two response parsers (OpenAI-compatible and Anthropic Messages), three request profiles (`openai`, `openai-compatible`, `anthropic`), and provider-backed model discovery with manual model-id fallback. No LLM framework, Python sidecar, or new runtime dependency.
2. **BYOK scope:** tenant default plus per-user override; one active credential per scope.
3. **Data egress:** local-first. Tenant context policy is `off | metadata_only | full`, default `metadata_only`.
4. **Capability:** read-only advisory. Action chips open existing gated VMR flows; the model cannot execute actions.
5. **Feature controls:** tenant admins can toggle assistant, page context, navigation help, remediation guidance, and action chips from Settings. `VMR_AI_DISABLED=1` is a read-only operator override.

## 3. Non-goals

Tool/function calling, automatic remediation, RAG, persistent cross-session memory, model-generated commands, citations, multimodal input, billing calculations, Azure/Bedrock adapters, Postgres-only optimisations, and proxy-aware pinned egress.

## 4. Runtime Architecture

```text
Browser (pointer only)
  → AI router (JWT + role + feature flags + limits)
  → credential resolver (user → tenant → env)
  → context resolver (tenant-scoped DB read + policy)
  → server-owned prompt + static VMR knowledge
  → egress guard (HTTPS/public IP pinning or exact local allowlist)
  → provider adapter
  → normalized VMR SSE (meta/delta/done/error)
  → plain-text UI + deterministic action registry
```

The browser never sends record JSON, evidence, a system prompt, or a provider key in a URL. Provider keys are sent only in the authenticated request body to VMR (HTTPS in production), sealed at rest when durable, and attached to outbound provider requests by the backend.

## 5. Security Boundaries

### 5.1 Credential Storage

- Use `secret-box.ts` v2 envelopes: fresh DEK per secret, wrapped by the active KEK.
- AI AAD is `ai:<tenantId>:<scopeKey>:<provider>`.
- Use `openEnvelope` directly so legacy hex is not accepted.
- Store ciphertext in `AiCredential.secretEnc`; never use the plaintext `getSecret`/`setSecret` cache.
- Extend the existing key-rotation pass to AI rows. AI failures/conflicts keep the old key and produce rotation-incomplete.
- Local providers may be keyless.
- A personal endpoint can never receive the tenant default key. Key and endpoint resolve as one unit.
- Credential metadata returned to the browser excludes ciphertext/plaintext. The full stored team endpoint and `baseUrlHost` are tenant-admin-only; audit metadata excludes both endpoint fields entirely.
- AI secrets are never stored in `PlatformSetting` and never enter the generic plaintext vault cache. `rewrapAiCredentials` participates in the existing key-ring rotation pass, and any AI failure/conflict keeps rotation incomplete.

### 5.2 Egress

- Public providers require HTTPS.
- Every cloud request resolves and pins the destination IP at call time, re-checks the peer, disables redirects, and enforces timeout/response-byte caps.
- Local providers require `VMR_AI_ALLOW_LOCAL_EGRESS=1` and an exact origin in `VMR_AI_LOCAL_ORIGINS`.
- Custom cloud hosts require `VMR_AI_EGRESS_ALLOWLIST`.
- Tenant admins cannot widen operator allowlists.
- The pinned direct path does not inherit `HTTPS_PROXY` in Phase 0.
- `VMR_TEST_AI_FIXTURE=1` selects an in-process provider transport and is refused in production; tests otherwise inject an explicit transport and never contact a provider.
- The console CSP never adds a provider origin. A runtime API override must match the build-time VMR API origin allowed by that CSP.

### 5.3 Context and Prompt Safety

- Client sends `{type,id}` only. The backend re-resolves under the caller's tenant and RBAC.
- `off`: zero record-context bytes. The user's message and server-owned prompt still go to the chosen provider.
- `metadata_only`: CVE/package/version/CVSS/KEV/EPSS/status only.
- `full`: explicit TenantAdmin/SuperAdmin opt-in; adds hostname/OS/description/curated evidence and excludes raw command output, tokens, MFA/enrollment material, and host IP.
- Context is delimited with a random boundary and JSON `<` escaping.
- CVE/evidence text is untrusted data. No tools are exposed.
- Model output is plain text; no HTML rendering.

### 5.4 No Domain Writes

The AI module cannot call `dispatchTaskCore`, `maybeAutoRemediate`, create tasks, enqueue agent commands, change findings/policies/scans, or bypass approvals/maintenance windows. A completion persists token usage only. Dedicated credential/config management persists `AiCredential`/`AiTenantConfig` plus its secret-free audit event; no other AI state or server-side chat history is stored.

## 6. Data Model

Add to both Prisma schemas and both migration trees:

- `AiCredential`: tenant/user cascade relations, nullable `userId`, unique non-null `scopeKey`, provider/model/baseUrl/networkMode, nullable `secretEnc`, unique random `keyRef`, last4, enabled, timestamps.
- `AiTenantConfig`: tenant relation; five feature flags default true; `contextPolicy` default `metadata_only`; optional monthly token cap.
- `AiUsageDaily`: tenant/user cascade relations, UTC `day`, provider/model, prompt/completion tokens, estimated flag, composite id.

Add inverse relation fields to Tenant and User. `scopeKey` avoids the nullable-unique trap.

## 7. Provider Catalog

| Provider | Profile | Default base URL |
|---|---|---|
| OpenAI | openai | `https://api.openai.com/v1` |
| Anthropic | anthropic | `https://api.anthropic.com/v1` |
| Gemini | openai-compatible | `https://generativelanguage.googleapis.com/v1beta/openai` |
| Ollama | openai-compatible | `http://127.0.0.1:11434/v1` |
| vLLM | openai-compatible | `http://127.0.0.1:8000/v1` |
| LM Studio | openai-compatible | `http://127.0.0.1:1234/v1` |
| OpenRouter | openai-compatible | `https://openrouter.ai/api/v1` |
| NVIDIA NIM | openai-compatible | `https://integrate.api.nvidia.com/v1` |
| OpenCode Go | openai-compatible | `https://opencode.ai/inference/go/openai/v1` |
| OpenCode Console | openai-compatible | `https://opencode.ai/inference/openai/v1` |
| Custom | openai-compatible | tenant-admin supplied, operator allowlisted |

OpenCode requests send a custom User-Agent and `x-opencode-session`. No request includes tools/functions.

NVIDIA uses hosted NIM at `https://integrate.api.nvidia.com/v1` with bearer `NVIDIA_API_KEY`; model ids keep the catalog namespace (for example `nvidia/<model>` or `meta/<model>`). Self-hosted NIM uses the custom/vLLM local path, not the hosted preset.

### Model discovery

`GET /ai/models` uses only the saved/resolved server-side credential and the same pinned egress guard. The browser never supplies a provider key or model-list URL. The backend normalizes `{id,label,contextWindow,maxOutput,deprecated}`, bounds Anthropic pagination, filters obvious non-chat entries, and returns an empty/manual-fallback result for custom endpoints without discovery. Successful lists are cached for five minutes under non-secret `keyRef`/provider/base-URL identity (or caller/provider/base-URL identity for env fallback). Every response, including authentication, validation, rate-limit, and upstream errors, carries `Cache-Control: no-store`.

The settings dropdown preserves a saved model that is no longer listed and offers **Custom model ID…** for new releases, custom endpoints, and discovery failures.

## 8. API Contract

All routes require authentication and the Analyst/Operator/TenantAdmin/SuperAdmin role set. Viewer/Auditor receive 403 and do not see the bubble.

- `GET /ai/config`: `{enabled, operatorDisabled, features, contextPolicy, monthlyTokenCap, keySource, resolvedProvider}`.
- `PUT /ai/config`: TenantAdmin/SuperAdmin; feature flags, context policy, token cap.
- `GET /ai/credentials`: metadata only.
- `PUT/DELETE /ai/credentials/me`: personal credential.
- `PUT/DELETE /ai/credentials/tenant-default`: TenantAdmin/SuperAdmin.
- `POST /ai/test`: minimal no-context completion, 3/min; optional exact saved credential scope.
- `GET /ai/models`: provider-backed model discovery, 10/min, optional scope/refresh, always `no-store`.
- `POST /ai/chat`: normalized SSE.
- `GET /ai/usage`: own usage; tenant aggregate for admins.

`POST /ai/chat` accepts message, bounded history, context pointer, includeContext, allowlisted pagePath, and sessionId. Before SSE headers, errors are flat `{error,code}`. After headers, errors are SSE `error` events.

## 9. Feature Controls

- `assistantEnabled`: hides bubble; chat/test return `AI_DISABLED`; Settings remains reachable.
- `contextEnabled`: effective policy becomes `off`, selected policy is preserved.
- `navigationHelpEnabled`: removes navigation reference.
- `remediationGuidanceEnabled`: removes remediation reference.
- `actionChipsEnabled`: server-controlled/console-enforced; the console clears/hides the action registry. The other four flags are backend-enforced.
- Each credential also has an enabled switch; disabling falls through user → tenant → env resolution.

`enabled = !operatorDisabled && features.assistantEnabled`. All changes are audited through `withDurableWrite`.

## 10. Frontend Experience

- Assistant and PageContextProvider live in `app/layout.tsx`, not `Shell`, so conversation/stream state survives navigation.
- FAB opens a non-modal `role="dialog"` aside at `z-40`; settings uses HeroUI Modal.
- Focus moves to composer on open and returns to FAB on close. Escape is scoped to the panel.
- A separate status line is `aria-live="polite"`; the growing answer is not a live region.
- Mobile uses visual-viewport height and safe-area padding.
- Stop aborts transport and invalidates late chunks through `LatestRequest`.
- Settings has a real AI Assistant section with five toggles and credential management, provider-backed model dropdown, refresh, and manual model-id fallback.
- Findings/device pages publish pointers and register page-local action handlers. Handlers never cross the wire.

## 11. Limits and Operations

- Message 4,000 chars; history 20 turns; metadata context 8,000; full context 24,000.
- Response 256 KB; output 1,024 tokens fixed; timeout 120s.
- Rate limits: 10 chat/user/min, 60/tenant/min, 3 test/user/min, 10 model-discovery/user/min.
- Concurrency: 2/user, 4/tenant with Redis lease or per-instance fallback.
- Monthly token cap is tenant-wide and soft with bounded concurrency overshoot.
- No server-side chat history. Browser memory only.
- No API key, prompt, response, or raw provider error in logs/audit/analytics.
- Optional `VMR_AI_*` environment values are deployment-managed fallbacks after personal/team credentials. `setup-onprem.sh` rewrites env files on acknowledged upgrades, so console/vault configuration is the supported installer path.
- `VMR_AI_MAX_OUTPUT_TOKENS`, `VMR_AI_USER_REQUESTS_PER_MIN`, and `VMR_AI_TENANT_MAX_CONCURRENT` are reserved forward-compatible names only; current code uses the fixed limits above.

## 12. Delivery Phases

1. Baseline/worktree/repo docs.
2. Provider catalog + pinned egress.
3. Streaming adapters.
4. Models/migrations/credentials/rotation.
5. Context/prompt/knowledge.
6. Routes/flags/SSE/limits/usage/audit.
7. Frontend context/SSE/chat hook.
8. Assistant panel/settings/toggles/RBAC.
9. NVIDIA NIM plus provider model discovery/dropdown.
10. Page wiring/action chips.
11. Fixture/Playwright/live browser verification.
12. Docs/env/Compose/AGENTS.
13. Full verification/ADR/final quality pass.

## 13. Verification and Acceptance

- Backend tests use provisioned per-file DBs, `requireDb()`, exact flat error assertions, and positive controls.
- Frontend behavioural tests use `hook-host` and `a11y-model`; no source-text assertions or SSR-only portal smoke.
- Every new regression test is proven against a revert.
- Both SQLite and disposable Postgres migrations are verified.
- Live browser verification uses the guarded in-process provider fixture and lockfile-pinned Chromium, and covers desktop and 390×844, streaming growth, context chip, Stop cancellation, feature toggles, key masking, toast/theme collision, and keyboard/focus.
- Definition of done includes no plaintext key, no new dependency, no domain write path, no unresolved critical/high quality finding, and an ADR with the real verify log.

## 14. Rollout and Rollback

Deploy migrations with `VMR_AI_DISABLED=1`, escrow the existing vault key, configure an allowlisted local provider, and pilot with admins/analysts. Tenant admins can toggle features without redeploy. `VMR_AI_DISABLED=1` is the instant chat/test rollback after an operator environment change and backend restart; management routes remain separate, and no schema rollback is required.
