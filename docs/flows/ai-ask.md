# Flow: Ask AI completion

The authoritative path for `POST /api/v1/ai/chat`. Model discovery and save-and-test reuse the same credential and egress boundaries; see [`modules/ai.md`](../modules/ai.md) for every route.

```text
Browser
  → pointer {type,id} + bounded message/history/pagePath/sessionId
  → authenticated AI router + role/feature/rate/concurrency gates
  → credential resolution (personal → team → optional env)
  → tenant re-resolve of the pointer
  → off | metadata_only | full projection
  → preview manifest: field names + server-built grounding links (no values)
  → server-owned system prompt + static navigation/remediation knowledge
  → context envelope as untrusted JSON data
  → pinned egress guard
  → optional opt-in thread reservation (encrypted user row + leased assistant placeholder)
  → OpenAI-compatible or Anthropic adapter
  → normalized VMR SSE (meta → delta* → done | error)
  → fill/delete the assistant reservation; done.persisted when a threadId was sent
  → plain-text assistant + deterministic, locally registered action chips
```

## 1. Browser publishes a pointer, not a record

`PageContextProvider` keeps the selected finding/device pointer in memory. Findings and device pages register page-local action handlers and clear them when the pointer goes away. The chat body contains only:

- `message` (1–4,000 characters) and at most 20 bounded history turns;
- optional `context: {type: "finding" | "device", id}`;
- optional owner-scoped `threadId` after an explicit per-conversation save opt-in;
- `includeContext`, an allowlisted `pagePath`, and a browser-generated `sessionId`.

The strict request schema rejects record data, evidence, arbitrary URLs, and client system prompts. Query strings/hashes are display-only and never reach the model. Chat history is browser-memory only by default. It becomes durable only when the tenant has `historyEnabled` and the user opts in for that conversation; the first saved send creates the thread, and later sends include `threadId`. Creation failure keeps the draft and sends nothing.

## 2. Authentication and tenant controls run first

The router requires a live session and `Analyst | Operator | TenantAdmin | SuperAdmin`, even when public reads are enabled. It then:

1. Reads `AiTenantConfig` without creating a row on GET.
2. Applies `VMR_AI_DISABLED=1` before every tenant flag. The operator switch cannot be changed from the console.
3. Enforces `assistantEnabled` for chat/test. `contextEnabled`, `navigationHelpEnabled`, `remediationGuidanceEnabled`, and `historyEnabled` are also backend-enforced; the server-controlled `actionChipsEnabled` flag is enforced by the console's local registry as documented in the module page. `historyEnabled` starts false and still requires the per-conversation opt-in.
4. Consumes per-user and tenant request buckets and acquires user/tenant concurrency leases. Redis supplies shared leases/counters when configured; otherwise the limiter is explicitly per-instance.

A refused request uses the flat `{error,code}` envelope and never opens an SSE stream.

## 3. Credential and endpoint resolve as one unit

The server selects an enabled personal row, then an enabled team row, then the optional deployment environment. It refuses a cross-tenant user, an unreadable envelope, or a malformed stored row rather than falling through to a weaker source.

A personal row has no endpoint of its own. Custom/local personal credentials inherit only an enabled matching team endpoint. Team endpoint changes are TenantAdmin/SuperAdmin-only. Cloud keys are opened from secret-box v2 envelopes with AAD `ai:<tenantId>:<scopeKey>:<provider>`; local providers may be keyless.

The browser receives provider/model/source metadata, never the key or ciphertext. Full team endpoint metadata is admin-only and is excluded from audit events entirely.

## 4. The server re-resolves the pointer under the caller's tenant

For a finding, the query requires both `Finding.tenantId` and its related device tenant to match. For a device, the query requires the device tenant and scopes related findings/tasks. A foreign or missing id is `404 AI_CONTEXT_NOT_FOUND`, not a null context.

Projection is an allowlist:

| Policy | Included | Excluded |
| --- | --- | --- |
| `off` | No record context; no record read | All finding/device fields |
| `metadata_only` | CVE/package/version/CVSS/severity/KEV/EPSS/status | Host identity, description, evidence, IP, command output |
| `full` | Metadata plus hostname/OS, bounded description, curated evidence, linked-task summaries | Raw evidence JSON, command output, secrets, MFA/enrollment material, host IPv4/IPv6 |

`off` means **zero record-context bytes**. It does not mean the user's message is kept local: that message and the server-owned prompt still go to the chosen provider. `full` is an explicit tenant-admin selection, not a default or a client choice.

Free text passes bounded diagnostic/key redaction and IPv4/IPv6 scrubbing. The model envelope is valid JSON inside a fresh random boundary, with markup-sensitive characters escaped. Oversize envelopes are reduced without producing invalid JSON to 8,000/24,000 serialized UTF-16 code units, and `meta.contextPreview.truncated` reports the reduction.

### Preview manifest and citations

`GET /ai/context-preview?type=finding|device&id=<id>` re-runs the same tenant-scoped resolution for the pre-send disclosure. It returns the pointer, display label, effective policy, truncation flag, included field **names**, and deterministic grounding links (`/findings?deviceId=…&q=…`, `/devices/<id>`, `/devices/<id>#evidence`, `/remediations?task=<id>`). Values, evidence JSON, command output, credentials, and host IPs are never returned. Links are built from the resolved row, deduplicated, primary first, capped at five, and percent-encoded. `off` returns an empty manifest without reading the record; unknown/foreign records are `404 AI_CONTEXT_NOT_FOUND`.

The route is `no-store` on every outcome, shares the model-discovery 10/user/minute bucket, and makes no provider call, durable write, or audit row. The console debounces one read per pointer/policy change only while the panel is open and context is on; it never polls. `meta.contextPreview` on the chat stream is the exact manifest for that turn, and each answer's `Grounded in` links are built from that meta, never from model text. A saved assistant row stores that exact validated manifest as `contextPreviewJson`; a resumed answer renders the stored links instead of re-resolving changed records, while a new prompt still uses the current page pointer. A truncated manifest is labelled approximate because the server may retain links to records whose fields were dropped by the model-window fit. Because the meta field is required, the frontend and backend deploy together.

## 5. The prompt is server-owned

The fixed system prompt establishes read-only advisory behavior, no tools, grounding, uncertainty, and the prohibition on bypassing approvals/windows/freezes/verification. The server then adds:

1. the validated current page path, when recognized;
2. role-filtered static VMR navigation knowledge, unless disabled;
3. static remediation workflow knowledge, unless disabled;
4. the context envelope as untrusted data;
5. validated conversation history and the latest user message.

Navigation/remediation knowledge is code, not model-generated memory. Changing the shell or workflow requires changing `backend/src/modules/ai/knowledge.ts` and its tests in the same change. No request includes tools, functions, or tool choice.

## 6. Egress is validated before SSE headers

The egress policy is constructed and validated before HTTP 200/SSE headers are committed. Invalid operator timeout/byte-cap configuration therefore cannot look like a provider stream failure.

For every discovery/chat request:

- cloud mode requires HTTPS and either the selected preset's fixed host or an operator-allowlisted custom host;
- DNS is resolved at call time, the socket is pinned to that address, and the peer is re-checked;
- redirects are not followed;
- local mode requires the exact operator switch and exact origin allowlist;
- metadata/link-local targets are blocked in both modes;
- a timeout and a byte cap apply to bytes actually read;
- client disconnect aborts the upstream request.

The pinned direct transport does not inherit `HTTPS_PROXY`; proxy-aware pinned egress is a separate design. A test uses `VMR_TEST_AI_FIXTURE=1` or an injected transport, never a live provider.

## 7. Provider adapters normalize the stream

OpenAI, Gemini, NVIDIA NIM, OpenRouter, local OpenAI-compatible servers, and custom endpoints use the OpenAI-compatible parser. Anthropic uses the Messages parser. The adapter emits only text, usage, and finish-reason chunks; raw provider SSE/error bodies do not cross into VMR's stream or logs.

The route emits:

- `meta`: provider/model/source, effective context policy, non-secret context label, request id, and `contextPreview` (that turn's manifest or `null`, including its truncation flag);
- `delta`: bounded text fragments;
- `done`: token usage, estimate marker, finish reason, and `persisted` only when the request included a `threadId`;
- `error`: stable AI code and sanitized message.

A heartbeat runs every 15 seconds. `res.write()` backpressure is awaited with a bounded drain timeout; slow clients cannot queue unbounded output. Stop/client close aborts upstream, and late chunks are ignored.

## 8. Persistence and audit boundary

A successful completion records daily token totals by tenant/user/day/provider/model. Usage is best-effort after the answer boundary: a telemetry failure is counted and logged without replacing an already-streamed answer. The monthly cap is a soft preflight reservation, so bounded in-flight concurrency may overshoot it.

For a saved turn, the user message and a hidden assistant placeholder are committed before provider work under the thread's parent lock. The server enforces the 500-message ceiling and one in-flight turn, leases the placeholder at `max(10 minutes, provider timeout + drain + 60 s)`, fills it on completion, and deletes it on stop/error. A post-stream fill failure leaves the answer visible and reports `done.persisted:false`. Retry reuses the stored user row and reserves only an assistant placeholder; regenerate leases the existing assistant row in place and restores/keeps it on failure or Stop. Startup/hourly maintenance reaps expired placeholders, then deletes threads older than 30 days. Thread list pages at 100 and detail returns the newest messages within 500 rows and a 1 MiB pre-decrypt byte budget, ascending, with `truncated` for omitted older turns; every owner query is tenant+user scoped and `no-store`.

The completion path cannot create remediation tasks, command nonces/receipts, findings, scans, or policy changes. Credential/config management is a separate audited durable-write path. Opt-in thread create/delete audits contain metadata only; prompts, responses, titles, keys, ciphertext, and full endpoint URLs are excluded.

## Verification anchors

- Pointer/tenant/policy projection: `backend/src/modules/ai/context.test.ts`
- Preview route/no-store/shared bucket/SSE manifest: `backend/src/modules/ai/routes.test.ts`
- Prompt/knowledge safety: `backend/src/modules/ai/prompt.test.ts`, `backend/src/modules/ai/knowledge.test.ts`
- Route auth/flags/SSE/read-only boundary: `backend/src/modules/ai/routes.test.ts`
- Credential/AAD/rotation: `backend/src/modules/ai/credentials.test.ts`, `backend/src/modules/ai/crypto.test.ts`
- Thread ownership/encryption/pagination/ceilings/retention: `backend/src/modules/ai/threads.test.ts`, `backend/src/modules/ai/routes.test.ts`, `backend/src/worker/ai-thread-retention.test.ts`
- Pinned egress: `backend/src/modules/ai/egress.test.ts`, `backend/src/lib/public-destination-streaming.test.ts`
- Preview/citation/history console behavior: `frontend/components/ai-assistant.test.tsx`, `frontend/lib/ai-stream.test.ts`, `frontend/components/ai-feature-settings.test.tsx`, `frontend/lib/use-ai-chat.test.tsx`
- Browser fixture smoke: `frontend/tests/ai-panel.spec.ts`
