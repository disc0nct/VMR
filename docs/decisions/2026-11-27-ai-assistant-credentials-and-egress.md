# AI context is server-resolved, credentials are scope-bound, and provider egress is pinned per request

Date: 2026-11-27
Status: Accepted — implemented and covered by backend, frontend, deployment, and collected browser contracts; Part A context preview/deterministic citations added 2026-11-28; Part B opt-in encrypted threads added 2026-11-29; Part C configurable usage-cost estimates added 2026-11-30
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/modules/ai/routes.ts`,
`backend/src/modules/ai/threads.ts`,
`backend/src/modules/ai/credentials.ts`,
`backend/src/modules/ai/crypto.ts`,
`backend/src/worker/ai-thread-retention.ts`,
`backend/src/modules/ai/config.ts`,
`backend/src/modules/ai/context.ts`,
`backend/src/modules/ai/prompt.ts`,
`backend/src/modules/ai/knowledge.ts`,
`backend/src/modules/ai/models.ts`,
`backend/src/modules/ai/egress.ts`,
`backend/src/modules/ai/test-fixture.ts`,
`backend/src/lib/public-destination.ts`,
`backend/src/lib/vault.ts`,
`frontend/components/page-context.tsx`,
`frontend/components/ai-assistant.tsx`,
`frontend/components/ai-settings-modal.tsx`,
`frontend/lib/ai-types.ts`,
`frontend/lib/ai-stream.ts`,
`docker-compose.yml`
Pinned by: `backend/src/modules/ai/routes.test.ts`,
`backend/src/modules/ai/threads.test.ts`,
`backend/src/worker/ai-thread-retention.test.ts`,
`backend/src/modules/ai/credentials.test.ts`,
`backend/src/modules/ai/crypto.test.ts`,
`backend/src/modules/ai/config.test.ts`,
`backend/src/modules/ai/context.test.ts`,
`backend/src/modules/ai/prompt.test.ts`,
`backend/src/modules/ai/knowledge.test.ts`,
`backend/src/modules/ai/models.test.ts`,
`backend/src/modules/ai/egress.test.ts`,
`backend/src/lib/public-destination-streaming.test.ts`,
`frontend/components/ai-assistant.test.tsx`,
`frontend/components/ai-settings-modal.test.tsx`,
`frontend/lib/ai-stream.test.ts`,
`frontend/csp.test.ts`,
`frontend/tests/ai-panel.spec.ts`,
`scripts/production-deployment-contract.test.mjs`,
`backend/tests/op031-env-example.test.ts`

```json
{
  "id": "ai-assistant-credentials-and-egress",
  "date": "2026-11-27",
  "context": {
    "clientInput": "message, bounded history, optional finding/device pointer, includeContext, allowlisted pagePath, sessionId",
    "serverResolved": true,
    "clientRecordData": false,
    "clientSystemPrompt": false,
    "tenantScope": "the authenticated user's tenant; related device/finding/task reads must match it",
    "policies": ["off", "metadata_only", "full"],
    "defaultPolicy": "metadata_only",
    "fullPolicyOptIn": "TenantAdmin/SuperAdmin explicitly selects full",
    "offMeaning": "zero record-context bytes; the user's message and server-owned prompt still go to the selected provider"
  },
  "capability": {
    "mode": "read-only advisory",
    "tools": false,
    "domainWrites": ["remediation task", "finding", "policy", "scan", "agent command", "command receipt"],
    "completionPersistence": ["AiUsageDaily token accounting", "opt-in AiThread/AiThreadMessage after tenant historyEnabled and per-conversation user opt-in"],
    "managementPersistence": ["AiCredential", "AiTenantConfig"],
    "managementAudit": "secret-free audit in the same durable transaction",
    "serverChatHistory": {
      "default": false,
      "tenantCapability": "historyEnabled (default false)",
      "perConversationOptIn": true,
      "scope": "tenantId + userId only; no admin/tenant-wide listing",
      "encryption": "secret-box v2 title/message envelopes with ai-thread:<tenantId>:<userId>:<threadId>[:<messageId>] AAD",
      "retentionDays": 30,
      "retentionClock": "AiThread.updatedAt; hourly strict older-than sweep, messages cascade",
      "listPageSize": 100,
      "detailMessageLimit": 500,
      "detailByteLimit": 1048576,
      "detailOrder": "newest rows first, ascending result, truncated when older rows are omitted",
      "writeMessageCeiling": 500,
      "writeCeilingCode": "AI_THREAD_LIMIT",
      "inProgressCode": "AI_THREAD_TURN_IN_PROGRESS",
      "lostReservationCode": "CONFLICT",
      "midTurnHistoryDisable": "an already-reserved turn finishes and persists; new creates/appends/mode turns refuse",
      "reservationLease": "max(10 minutes, effective provider timeout + drain + 60-second grace)",
      "reservationReaper": "startup + hourly, before retention",
      "noStore": "every thread outcome, before authentication",
      "postStreamFailure": "answer retained; done.persisted=false; never claimed saved"
    },
    "usageCost": {
      "aggregateOnly": true,
      "readsPromptAnswerThreadOrCredentialText": false,
      "range": "inclusive UTC days; to defaults to today, from to the first of to's month (or the current UTC month when to is absent); maximum 366 days",
      "requestsFrom": "this release; historical rows stay 0 and are never inferred",
      "rates": "micro-USD per million tokens, administrator-entered per tenant/provider/model",
      "moneyMath": "BigInt product and sum, round once with +500000 then /1000000",
      "maxUsdPerMillion": 2000,
      "maxDecimalPlaces": 6,
      "pricingRoles": ["TenantAdmin", "SuperAdmin"],
      "pricingAudit": ["ai.pricing_updated", "ai.pricing_deleted"],
      "hardcodedVendorPrices": false,
      "missingPrice": "byModel costMicroUsd=null and requests counted in unpricedRequests; never silently zero-priced",
      "zeroRate": "explicit rate 0 is priced at zero",
      "invoice": false,
      "noStore": "every usage/pricing outcome, before authentication"
    }
  },
  "credentials": {
    "resolution": ["enabled personal", "enabled tenant default", "optional VMR_AI_* environment fallback"],
    "unreadableDurableRow": "fail closed; never fall through to environment",
    "envelope": "durable credentials use secret-box v2 with a fresh DEK; environment fallback remains process configuration",
    "aad": "ai:<tenantId>:<scopeKey>:<provider>",
    "legacyHexAccepted": false,
    "plaintextCache": false,
    "platformSettingStorage": false,
    "rotation": "rewrapAiCredentials is part of rewrapAllSecrets and uses id + old ciphertext compare-and-set",
    "scopeKey": ["tenant:<tenantId>", "user:<tenantId>:<userId>"],
    "keyEndpointBinding": "a personal URL is forbidden; a tenant key is never paired with a personal endpoint"
  },
  "endpointDisclosure": {
    "fullTeamEndpointRoles": ["TenantAdmin", "SuperAdmin"],
    "personalEndpoint": "never stored or returned",
    "auditMetadata": "secret-free id/keyRef/scope/provider/model/networkMode/last4/source/enabled/changedSecret only",
    "auditIncludesEndpoint": false,
    "auditIncludesSecretOrCiphertext": false
  },
  "modelDiscovery": {
    "route": "GET /api/v1/ai/models",
    "credentialSource": "saved/resolved server-side credential only",
    "browserUrlOrKey": false,
    "transport": "the same pinned egress guard as chat",
    "normalizedFields": ["id", "label", "contextWindow", "maxOutput", "deprecated"],
    "cacheTtlMs": 300000,
    "cacheIdentity": "keyRef plus provider/baseUrl, or non-secret caller/provider/baseUrl for environment fallback",
    "plaintextKeyInCacheIdentity": false,
    "cacheControl": "no-store on success, anonymous/forbidden/validation/rate-limit/upstream-error responses",
    "manualFallback": true
  },
  "contextPreview": {
    "route": "GET /api/v1/ai/context-preview",
    "returns": ["pointer", "label", "policy", "truncated", "fields", "grounding"],
    "fieldValuesReturned": false,
    "groundingSource": "server-derived from the tenant-scoped resolved record; never model output",
    "groundingKinds": ["finding", "device", "evidence", "task"],
    "maxGroundingLinks": 5,
    "cacheControl": "no-store on success and every earlier refusal/error",
    "rateLimit": "shared model-discovery bucket, 10/user/minute",
    "providerCall": false,
    "durableWrite": false,
    "auditRow": false,
    "chatMetaField": "contextPreview (required; exact manifest for that turn or null)",
    "deployTogether": "a pre-preview backend + preview frontend rejects every meta frame; deploy both sides"
  },
  "providers": {
    "nvidiaNim": {
      "preset": "nvidia",
      "baseUrl": "https://integrate.api.nvidia.com/v1",
      "profile": "openai-compatible",
      "selfHosted": "custom/vLLM local path, not the hosted preset"
    },
    "modelSelection": "provider-backed dropdown plus manual model id; a saved id remains selectable when discovery omits it"
  },
  "egress": {
    "customEndpointManager": "TenantAdmin/SuperAdmin",
    "publicProtocol": "https",
    "publicHosts": "selected preset fixed host or operator VMR_AI_EGRESS_ALLOWLIST",
    "ipPinning": "resolve and pin on every request; re-check the connected peer",
    "redirects": false,
    "localSwitch": "VMR_AI_ALLOW_LOCAL_EGRESS must equal 1",
    "localOrigins": "exact scheme/host/port entries in operator-managed VMR_AI_LOCAL_ORIGINS",
    "metadataAndLinkLocal": "blocked in cloud and local modes",
    "proxyFallback": false,
    "directProxyInheritance": false,
    "timeoutAndByteCap": true
  },
  "tests": {
    "liveProviderEgress": false,
    "fixture": "VMR_TEST_AI_FIXTURE=1 in-process transport only",
    "fixtureProduction": "refused with AI_TEST_TRANSPORT_REQUIRED before transport or network use",
    "unitTransport": "explicit injected transport is permitted"
  },
  "disclosure": {
    "rawPromptOrResponseLogs": false,
    "rawProviderErrorLogs": false,
    "providerOriginInConsoleCsp": false,
    "consoleCspOrigins": ["self", "build-time VMR API origin"]
  },
  "featureControls": {
    "scope": "tenant",
    "editorRoles": ["TenantAdmin", "SuperAdmin"],
    "audited": true,
    "backendEnforcedFlags": ["assistantEnabled", "contextEnabled", "navigationHelpEnabled", "remediationGuidanceEnabled", "historyEnabled"],
    "historyEnabled": "false by default; thread creation and append require it, while owner reads/deletes remain available after it is disabled",
    "actionChipsEnabled": "server-controlled flag; the console enforces page-action registry visibility",
    "operatorKillSwitch": "VMR_AI_DISABLED=1 overrides every flag for chat/test and assistant visibility; management routes remain separate"
  }
}
```

## What was decided

**The browser supplies identity, not context.** A chat request may name a finding or device, but the record is read again under the authenticated tenant. The strict schema rejects client record data and system prompts. `off`, `metadata_only`, and `full` are server-enforced projections; `full` is an explicit tenant-admin opt-in. `off` suppresses record-context bytes only — it is not a promise that the user's message stays local.

**AI has no fleet write path.** The model has no tools, and the module has no route to dispatch remediation, mutate a finding/policy/scan, or enqueue an agent command. The default completion path persists token usage only. Credential and tenant-config management are separate, explicitly audited durable writes. Conversation history is off by default; only when a tenant enables `historyEnabled` **and** the user opts in per conversation does the completion path persist encrypted owner-scoped thread rows. No admin or tenant-wide transcript exists.

**Five controls are backend-enforced; action chips are console-enforced.**
`assistantEnabled`, `contextEnabled`, `navigationHelpEnabled`,
`remediationGuidanceEnabled`, and `historyEnabled` change server behavior.
`actionChipsEnabled` is a server-controlled tenant flag, but the console is the
enforcement point that clears/hides its local deterministic action registry. All
six remain TenantAdmin/SuperAdmin-only and audited.

**History is opt-in, encrypted, owner-only, and bounded.** A saved send creates
one thread with the prompt-derived title, then appends the encrypted user message
plus a hidden leased assistant placeholder before provider work. The lease is at
least ten minutes or the effective provider timeout plus drain and a 60-second
grace; startup and hourly maintenance reap expired placeholders before deleting
threads older than 30 days. A thread is capped at 500 physical messages, list
pages at 100, and detail at the newest 500 rows within 1 MiB estimated plaintext.
Detail is read newest-first in 100-row keyset pages, stops before decrypting rows
that would exceed the byte budget (but always returns the newest row), reverses
the kept rows to ascending display order, and reports `truncated` for omitted
older turns. Every thread query is scoped by `tenantId + userId`; foreign,
unknown, and already-deleted ids share one 404. Title and message ciphertext use
the `ai-thread:` AAD chain and participate in key rotation. A pre-provider
persistence failure fails closed; a post-stream failure keeps the delivered
answer and reports `done.persisted:false`. Stored assistant rows carry only the
exact validated context manifest, so resumed citations remain historical while
new prompts use the current page pointer. Disabling `historyEnabled` stops new
creates/appends/mode turns but does not revoke a turn already reserved under the
lock: it finishes and persists, while owner reads/deletes stay available.

**Saved Retry/Regenerate is server-authoritative and single-turn.** A mode
request sends `{threadId, threadMode:"retry"|"regenerate"}` plus the current
context pointer/page path, never client message/history. Retry requires the
stored last visible turn to be an unanswered user row, reuses that row, and
creates one assistant placeholder; regenerate requires a final assistant row,
leases that row in place, and replaces text/meta/usage without adding a row. A
failure, persistence failure or Stop during regenerate clears the lease,
restores the previous saved answer/manifest, and never promotes an unsaved old
answer to saved. A saved `done.persisted:false` normal/retry turn offers Retry;
Regenerate is only offered for a saved answer. Terminal
`AI_THREAD_TURN_IN_PROGRESS`, `AI_THREAD_TURN_STATE`, and
`AI_THREAD_LIMIT` do not offer mode Retry. `CONFLICT` is reserved for a lost
assistant-reservation fill or a non-empty `DELETE ?ifEmpty=1` cleanup refusal
and is not a full-thread signal. For
normal/retry the console shows “Retry was refused — the saved conversation was
not changed.” with Reopen conversation/New chat; regenerate is the exception:
its previous saved answer is restored and kept while those resync actions are
shown. A failed Reopen is surfaced inside the error card. Provider/transport/
incomplete-stream errors keep Retry, and a resumed thread whose last visible
turn is an unanswered user row offers Retry in the transcript. Success leaves
one user and one answer locally and after reload. Local memory-only retry
remains replace-and-resend.

**Usage cost is an aggregate, opt-in-by-rate estimate.** `GET /ai/usage` is
aggregate-only and never reads prompts, answers, thread text, context values,
credentials, or provider keys. UTC days are inclusive, the range is capped at
366, tenant admins see the tenant plus per-user totals, and every other user sees
only their own scope. Token counts and request counts are server-aggregated. A
rate is entered by a TenantAdmin/SuperAdmin as dollars per 1M tokens, stored as
micro-USD per 1M (`$3.00 = 3_000_000`), and converted into cost with `BigInt`
products and one integer rounding step. No vendor price is seeded. A missing
tenant rate produces `costMicroUsd:null` for the model and counts its requests as
`unpricedRequests`; it is never silently priced at zero. An explicit zero rate is
priced at zero. The response is an estimate, not an invoice. Pricing **management**
reads/writes (`/ai/pricing`) are admin-only, tenant-scoped, audited, and
non-cacheable; `/ai/usage` embeds the tenant's non-secret rates in both scopes and
is non-cacheable on every outcome.

**A key and endpoint are one credential unit.** Personal rows cannot carry an endpoint. Custom/local personal credentials inherit only a matching enabled team endpoint, and a tenant key can never be sent to a personal URL. Only tenant admins manage team endpoints, and they cannot widen the operator's egress lists.

**Durable AI secrets are v2 envelopes with AI-specific AAD.** The optional environment fallback remains process configuration and is not persisted by AI. The payload AAD is `ai:<tenantId>:<scopeKey>:<provider>`, so moving ciphertext across tenant, scope, or provider fails authentication. AI opens only v2 envelopes, never legacy hex, and does not use the generic plaintext vault cache. Provider changes decrypt with the old AAD and re-seal under the new one. `rewrapAiCredentials` participates in the existing key-ring rotation pass; an AI failure/conflict prevents `VAULT_ROTATION_INCOMPLETE` from being treated as success.

**Admin visibility is not audit visibility.** TenantAdmin/SuperAdmin can read the full stored team endpoint. Audit events omit endpoint fields entirely, as well as plaintext, ciphertext, prompts, and responses. `keyRef` and last-four metadata are the correlation boundary.

**Model discovery uses the saved credential and is always non-cacheable at the HTTP boundary.** The browser cannot provide a model-list URL or key. Discovery uses the pinned transport, normalizes provider metadata, and caches successful results for five minutes under non-secret identity. `Cache-Control: no-store` is set before authentication and validation so anonymous, forbidden, rate-limited, malformed, and upstream-error responses are non-cacheable too. Manual model entry remains available when discovery is unsupported or stale.

**The pre-send disclosure is a manifest, not a copy of the context.** `GET /ai/context-preview` returns the resolved pointer, a bounded display label, the effective policy, the truncation flag, included field **names**, and deterministic grounding links. It returns no context values, evidence JSON, command output, credentials, or host IPs. Links are built server-side from the tenant-scoped row (primary first, deduplicated, capped at five, percent-encoded); model output is never parsed for citations. The route is non-cacheable on every outcome, shares the model-discovery 10/user/minute bucket, and makes no provider call, durable write, or audit row. It is a read-only manifest, not an assistant capability: it is not gated by `assistantEnabled` or `VMR_AI_DISABLED`, and the console only calls it while the assistant is visible. `meta.contextPreview` carries the exact manifest for each chat turn, so the frontend and backend ship together: a required meta field cannot be split across releases.

**NVIDIA NIM is a hosted preset, not a new service.** `nvidia` uses `https://integrate.api.nvidia.com/v1` and the OpenAI-compatible profile. Self-hosted NIM uses the existing custom/vLLM local path. Provider-reported models feed the dropdown, while a saved or manually entered id remains valid.

**Public egress is HTTPS and pinned per request.** The selected preset contributes exactly one implicit fixed host; `custom` contributes none. Every call resolves and pins the address, re-checks the peer, disables redirects, and applies timeout/byte caps. Local egress requires the exact operator switch and exact-origin list. Metadata/link-local targets stay blocked. The direct transport does not inherit `HTTPS_PROXY` and never falls back to an unvalidated proxy.

**Tests cannot reach a provider accidentally.** `VMR_TEST_AI_FIXTURE=1` selects an in-process scripted transport that never imports the dialer. Production refuses the fixture before transport use. Unit tests may inject an explicit transport; the collected browser smoke asserts that the console contacts only VMR origins.

**The console never gains a provider origin.** Provider calls are backend-only. The frontend CSP remains `'self'` plus the build-time VMR API origin, and a runtime API override must match that baked origin or the browser blocks it.

## What was rejected

- **Client-supplied context JSON or system prompts.** They bypass tenant re-resolution and make the prompt boundary depend on browser honesty.
- **A shared generic `SecretVault` key or plaintext cache for AI keys.** It loses tenant/scope/provider binding and creates another plaintext lifetime.
- **Pairing a tenant key with a personal or admin-supplied endpoint freely.** That is a credential-exfiltration primitive.
- **Returning the full endpoint to every AI user, or copying it into audit.** Endpoint visibility is an admin capability; audit is a separate secret-free boundary.
- **Returning context values, evidence, or model-generated links from the preview.** The manifest is a disclosure of field names and server-built links; values belong only in the prompt envelope, and citations must not depend on model text.
- **Caching a preview, calling a provider from it, or writing an audit row for it.** It is a read-only manifest with the same non-cacheable boundary as model discovery.
- **Browser-supplied model-list URLs, cache keys containing API keys, or cacheable discovery errors.** Each either widens SSRF surface or leaks credential-derived identity.
- **Following redirects, trusting save-time DNS, or silently using a proxy.** None preserves the per-request destination guarantee.
- **Treating `off` as no provider request.** It controls record context, not the user's message.
- **Model-generated actions, raw HTML rendering, or unconditional/persistent-by-default chat history.** They expand capability or retention beyond read-only advisory use. Only the explicit tenant + per-conversation opt-in path above may persist thread text.
- **A model-server Compose service, `NEXT_PUBLIC_AI_*` flag, or new mandatory production secret.** Providers remain external or operator-run; console/vault configuration is the supported path.

## Check a change against this

- A request accepts record JSON, evidence, a provider URL for chat, or a client system prompt: **reject**.
- A pointer read omits the caller's tenant, or a foreign related device makes an own-tenant finding readable: **reject**.
- `full` becomes the default or can be selected by a non-admin: **reject**.
- A completion creates/mutates a remediation task, finding, policy, scan, agent command, or receipt: **reject**.
- A completion persists prompt/response/title text without both tenant `historyEnabled` and an explicit per-conversation user opt-in: **reject**.
- A thread row is readable by another user or an admin, has no owner/tenant scope, is stored as plaintext, is absent from key rotation, has no 30-day hourly retention, or exceeds the 500-message ceiling: **reject**.
- An AI secret is plaintext, legacy hex, generic-vault AAD, stored in `PlatformSetting`, returned, logged, audited, or placed in the plaintext cache: **reject**.
- AI rows are omitted from key rotation, or rotation reports success with an AI failure/conflict: **reject**.
- A personal row stores an endpoint, or a tenant key is sent to a personal endpoint: **reject**.
- A non-admin can set a team/custom endpoint or widen an operator allowlist: **reject**.
- A non-admin receives the full team endpoint, or any audit event contains `baseUrl`/`baseUrlHost`: **reject**.
- `/ai/models` accepts a browser key/URL, uses an unpinned transport, caches by plaintext key, or omits `no-store` on an error path: **reject**.
- `/ai/context-preview` returns context values, evidence, a model-generated link, a provider-backed read, a durable write/audit row, or a cacheable response: **reject**.
- A thread endpoint returns plaintext ciphertext metadata, is cacheable, calls a provider, returns a non-owner thread, permits an admin listing, or reports a post-stream failure as saved: **reject**.
- A saved-send thread-creation failure silently sends the prompt memory-only, or loading a historical thread replays its historical pointer: **reject**.
- A saved Retry/Regenerate sends client message/history, omits `threadId`, appends a duplicate user row, or creates a second answer row: **reject**. Mode turns must use `{threadId, threadMode}` and the server's stored last turn.
- Regenerate failure/Stop/persistence failure erases the previous saved answer, leaves a duplicate answer locally or after reload, forces `persisted:true` when the previous answer was not saved, or fails to show “New answer not saved; previous answer kept.”: **reject**.
- A saved `done.persisted:false` normal/retry turn offers Regenerate instead of Retry: **reject**.
- A terminal `AI_THREAD_TURN_IN_PROGRESS`/`AI_THREAD_TURN_STATE`/`AI_THREAD_LIMIT` offers mode Retry or reports “last turn failed” instead of the refused/unchanged state and Reopen/New chat actions: **reject**.
- A full-thread normal send or retry uses `CONFLICT` instead of `AI_THREAD_LIMIT`, or a lost-reservation fill uses anything other than `CONFLICT`: **reject**.
- Thread detail decrypts beyond 500 rows or 1 MiB estimated plaintext, returns the oldest rows instead of the newest, or omits `truncated`: **reject**.
- Disabling history refuses to complete a turn already reserved under the lock, or allows new creates/appends/mode turns after disable: **reject**.
- A regenerate provider/transport error is presented as “last turn failed” or loses the previous saved answer, or a local send retains a saved-error thread id after history was disabled and re-enabled: **reject**.
- A terminal saved turn is relabelled not-saved by a hidden-panel `stop()`, a failed saved turn still reads “Saved conversation,” or a mid-flight history-disable clears the association before settlement: **reject**.
- Thread list/detail ignores `nextCursor`, reads beyond 100/500 bounds, or writes a 501st physical message: **reject**.
- A preview read bypasses the shared read bucket, polls on every render, or lets an answer's citations follow the current pointer instead of that turn's meta: **reject**.
- The frontend and backend are deployed separately while `AiMeta.contextPreview` is required: **reject**; the mismatch rejects every stream as `AI_INVALID_STREAM`.
- Removing manual model entry or a saved-but-unlisted model breaks provider setup: **reject**.
- A public request uses HTTP, follows a redirect, skips call-time IP pinning/peer verification, or uses an unvalidated proxy: **reject**.
- Local mode works without exact `VMR_AI_ALLOW_LOCAL_EGRESS=1` plus an exact origin, or admits metadata/link-local: **reject**.
- `VMR_TEST_AI_FIXTURE=1` works in production or a test reaches a provider without the fixture/injected transport: **reject**.
- A prompt, response, raw provider error, or provider origin enters logs/audit/browser CSP: **reject**.
- A tenant flag is global, editable by a non-admin, unaudited, or overrides `VMR_AI_DISABLED=1`: **reject**.
- `/ai/usage` returns raw rows or reads prompt/answer/thread/credential text, a non-admin sees tenant or per-user usage, or a usage/pricing outcome is cacheable: **reject**.
- A model without a tenant rate is reported as free instead of `costMicroUsd:null` + `unpricedRequests`, or costs accumulate in floating-point dollars: **reject**. Pinned by `backend/src/modules/ai/usage.test.ts` and `backend/src/modules/ai/routes.test.ts`.
- A price is hardcoded/seeded, a non-admin can read/write pricing, a rate exceeds `$2000/1M` or six decimals, or a pricing write/delete is unaudited: **reject**.

## Boundaries and out of scope

- No tool/function calling, model-generated commands, automatic remediation, RAG, model-generated citations or links, multimodal input, invoice-grade billing, provider price feeds, automatic rate updates, or cross-conversation model memory. Configurable administrator-entered cost estimates are Part C; opt-in 30-day owner threads are stored conversation history, not a model memory or a tenant-wide corpus.
- The monthly token cap is a soft preflight; bounded in-flight concurrency can overshoot it.
- Without Redis, rate/concurrency state is per-instance. Redis leases expire on their own if release fails.
- Proxy-aware pinned egress, KMS/HSM integration, distributed vault locking, and automatic key rotation remain separate work.
- `VMR_AI_MAX_OUTPUT_TOKENS`, `VMR_AI_USER_REQUESTS_PER_MIN`, and `VMR_AI_TENANT_MAX_CONCURRENT` are forwarded/documented as reserved names only. The current server uses fixed 1,024-token output requests, 10 chat requests/user/minute, and four concurrent completions/tenant; setting those reserved names has no effect until code and tests make them live.
