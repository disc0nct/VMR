# AI Context Preview, Citations, and Persistent Threads — Design

**Status:** Approved direction; phased implementation
**Date:** 2026-11-28
**Scope:** `backend/src/modules/ai/`, AI Prisma models, `frontend/components/ai-assistant.tsx`, AI settings

## Goal

Make the assistant trustworthy and resumable:

1. Show exactly which server-resolved fields and VMR records inform an answer, with deterministic links back to the platform.
2. Add opt-in, tenant-scoped persistent conversation threads for users who need to resume work across devices.

## Non-goals

- Model-generated citations, links, or actions.
- Tool calling, autonomous remediation, or domain writes.
- Cross-user or cross-tenant thread browsing.
- Storing thread history without an explicit tenant capability and user opt-in.

## Part A — Context preview and deterministic citations

### Contract

The server re-resolves the pointer under the caller's tenant and effective context policy. It returns a **manifest**, never a second copy of the context values:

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
  policy: 'off' | 'metadata_only' | 'full';
  truncated: boolean;
  fields: string[];
  grounding: AiGroundingLink[];
}
```

- `fields` are safe, normalized field names such as `cveId`, `packageName`, `evidence.kind`, `remediationTasks`. No values, evidence JSON, command output, credentials, host IPs, or cross-tenant data are returned.
- `grounding` links are built server-side from the resolved record:
  - finding: `/findings?deviceId=<deviceId>&q=<cveId>` (fallback query by package)
  - device: `/devices/<id>`
  - evidence: `/devices/<deviceId>#evidence`
  - task: `/remediations?task=<id>`
- Max five grounding links; primary record first.
- `off` policy returns an empty preview with the selected pointer and policy `off`.

### Endpoint

`GET /ai/context-preview?type=finding|device&id=<id>`

- Auth + AI role gate.
- Tenant-scoped via `resolveAiContext`.
- `Cache-Control: no-store`.
- No provider call, no durable write, no audit row.
- NULL/foreign/unknown record: `404 AI_CONTEXT_NOT_FOUND`.
- Rate limiting: use the existing model-discovery bucket at 10/user/minute, or a dedicated low-volume bucket if one already exists; no new infrastructure.
- Response: `{ preview: AiContextPreview }`.

### Chat SSE

`AiMeta` gains `contextPreview: AiContextPreview | null`. The preview describes the exact context used for that turn. The browser still sends only `{type,id}`; it never supplies context data.

### Frontend

- On pointer/policy change, debounce a preview fetch (~250 ms) when the assistant is open and configured.
- The `Context sent` disclosure shows:
  - policy and pointer
  - provider/model/source for the next message
  - included field names, grouped or comma-separated
  - `truncated` warning
  - `Grounded in` deterministic links
  - “Preview unavailable” if the fetch fails, never a fabricated preview
- Each completed answer gets a `Grounded in` row built from that turn's meta, not the current pointer. No model text is parsed for links.
- The transcript export includes per-answer `Grounded in` links.

## Part B — Persistent threads

### Privacy model

- New tenant capability: `historyEnabled` (`AiTenantConfig`, default **false**).
- Even when the tenant enables history, a user must opt in per thread. The default chat remains memory-only.
- Threads are owned by one user in one tenant. Admins cannot browse another user's threads.
- Thread message text and title are sealed with secret-box v2 using AAD:
  `ai-thread:<tenantId>:<userId>:<threadId>:<messageId>`
- Thread text participates in the existing AI key-rotation pass; rotation stays incomplete if any thread message cannot be rewrapped.
- Retention: 30 days from `updatedAt`, swept hourly. Users can delete their own threads immediately.
- No prompt/response logs, audit payloads, or analytics contain thread text.

### Data model

Add both Prisma schemas and both migration trees:

```prisma
model AiThread {
  id          String   @id @default(cuid())
  tenantId    String
  tenant      Tenant   @relation(fields: [tenantId], references: [id], onDelete: Cascade)
  userId      String
  user        User     @relation(fields: [userId], references: [id], onDelete: Cascade)
  titleEnc    String
  createdAt   DateTime @default(now())
  updatedAt   DateTime @updatedAt
  messages    AiThreadMessage[]
  @@index([tenantId, userId, updatedAt])
}

model AiThreadMessage {
  id              String   @id @default(cuid())
  threadId        String
  thread          AiThread @relation(fields: [threadId], references: [id], onDelete: Cascade)
  role            String
  textEnc         String
  provider        String?
  model           String?
  source          String?
  contextPolicy   String?
  contextType     String?
  contextId       String?
  contextLabel    String?
  contextPreviewJson String?
  usagePrompt     Int?
  usageCompletion Int?
  reservedAt      DateTime?
  expiresAt       DateTime?
  createdAt       DateTime @default(now())
  @@index([threadId, createdAt])
  @@index([expiresAt])
}
```

Add inverse relations to `Tenant` and `User`. No JSON columns are needed, so SQLite/Postgres JSON duality does not apply.

### API

- `POST /ai/threads` — create an empty thread; returns decrypted metadata only. Requires `historyEnabled`.
- `GET /ai/threads` — own threads, newest first; title, dates, message count.
- `GET /ai/threads/:id` — own thread with decrypted messages and metadata; 404 on foreign/unknown.
- `DELETE /ai/threads/:id` — own thread; idempotent 204.
- `POST /ai/chat` accepts optional `threadId`:
  - validates thread ownership and `historyEnabled`
  - under the parent row lock, reaps expired placeholders, enforces the 500-message ceiling, and atomically persists the user message plus an encrypted empty assistant reservation with `reservedAt`/`expiresAt`
  - the lease is at least 10 minutes and covers the effective provider timeout plus drain and a 60-second post-provider completion/cleanup grace
  - the assistant reservation is filled immediately after provider completion and before best-effort usage telemetry
  - placeholders are hidden from owner reads; successful completion fills the same row and clears the lease; stop/error deletes it
  - startup and the hourly retention worker reap expired placeholders, so an unclean process kill cannot block a thread until the 30-day thread retention boundary
  - message timestamps are monotonic per thread from the latest physical message timestamp, independent of parent retention time
  - persistence failure before provider work fails closed; failure after stream completion reports `persisted:false` in the done event and never erases the answer
- No admin/tenant-wide thread listing.

### UI

- Settings gets a sixth admin-only toggle: `Conversation history` with the 30-day retention and opt-in explanation.
- Assistant header gets `History` only when `historyEnabled` is true.
- History opens a local drawer/list: title, updated date, message count, delete.
- `Save this conversation` opt-in appears for unsaved threads. Turning it on creates a thread; subsequent turns persist.
- Each persisted assistant message stores the exact `AiContextPreview` manifest as JSON text (field names/display labels/grounding links only, never context values), so resumed threads preserve per-answer citations without re-resolving changed records.
- Opening a thread loads its messages and per-answer citations; new prompts use the current page pointer, not a stale historical pointer.
- Delete confirms and returns to a new local chat.

## Rollout

1. Ship Part A with history disabled.
2. Ship Part B schema/worker with `historyEnabled=false` default.
3. Enable for a pilot tenant, verify retention and rotation.
4. Broaden only after the security review confirms encrypted thread text and no cross-user access.

## Verification

- Backend: preview manifest, tenant/foreign leakage, policy projection, no-store, rate limit, SSE meta, thread crypto/rotation, thread isolation, opt-in, retention, stop/error persistence.
- Frontend: preview loading/failure, citations per answer, no model text parsed for links, thread list/resume/delete, settings toggle, mobile focus.
- Live: real finding/device context, preview fields and links, persistent thread resume across reload, 390×844, no provider secret in DOM/logs.
