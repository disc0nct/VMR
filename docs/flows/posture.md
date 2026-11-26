# Flow: posture

Posture has its own audit+remediation pipeline (deliberately separate from the
CVE/KB `RemediationTask` pipeline): audits are read-only measurements
(`PostureAudit`/`PostureFinding`), remediations mutate hosts and VERIFY by re-audit.

Key models: `PostureAudit`, `PostureFinding`, `PostureAuditRequest`,
`PostureRemediation`. `PostureAudit.tool` ∈ `lynis|apotrope`; `PostureFinding.status`
∈ `fail|warn`; suggestion text from auditors is display-only, never executed
(platform-reviewed catalog scripts are the mutation source).

## 1. Audit flow (operator-initiated)

1. `POST /posture/devices/:id/audit` → create `PostureAuditRequest`
   (`requested`, `requestedBy` = JWT identity) — via `withDurableWrite`, atomic.
2. `collectPostureCommands(deviceId)` (called from inventory heartbeat processing,
   up to 2 per beat): `issuePostureCommand({action: 'posture_audit', params: {}})`
   → signed envelope; marks the request `running`. Stale `running` (>30 min)
   re-arms like Scans.
3. Agent runs Lynis/Apotrope, then `POST /remediations/:id/result` →
   `handlePostureCommandResult`: proof gate (device success claims require the
   device-signed result proof via `acceptCommandResult`; failures may be posted
   unsigned) → `completeRunningRequests` — marks the request `completed` with the
   `PostureAudit` id; audit-skip notes kept in `reason`.
4. `GET /posture/devices/:id/posture` → latest audit + tooltip facts
   (`Device.postureTool/postureToolVersion` from heartbeat).

## 2. Posture remediation flow

1. **Propose** — `POST /posture/devices/:id/remediations`
   (`createRemediationSchema: {checkId}`): `checkId` must exist in
   `postureCatalogFor` (404 NOT_CATALOGUED); `withDurableWrite` verifies the check
   currently fails in the device's LATEST audit; creates `PostureRemediation`
   (`proposed`, `rationale` = auditor suggestion, `requestedBy`) with a
   propose-time catalog pin (`storedCatalogPin`: `catalogVersion` + `scriptSha`).
2. **Approve** — `POST /posture/devices/:id/remediations/:id/approve`:
   `casApprove` compare-and-set on `status ∈ {proposed}`; recomputes the current
   pin (`currentCatalogPin`) and refuses when the catalog moved (`catalogStaleConflict`
   — 410 CATALOG_STALE by design); stamps `approvedBy`; audit `posture.remediation_approved`.
3. **Dispatch** — `collectPostureRemediationCommands(deviceId)` (up to 3 per tick):
   mirrors the `dispatchTaskCore` gate stack — maintenance_window + freeze via
   `policiesScoped('maintenance_window'|'freeze', tenantId, 'union')` scoped to the
   device's group; on pass, signs `issuePostureCommand({action: rem.action, params})`
   and marks the row `dispatched` + audit `posture.remediation_dispatched`.
4. **Apply** — `handlePostureCommandResult` on the same nonce path as audits:
   proof gate, then `updateMany({ where: { id, status: 'dispatched' } })` →
   `verify_pending` (099 ok or 3010) / `failed`; late duplicates audited as
   `posture.result_late_duplicate`.
5. **Verify** — `verifyPostureRemediations()` (called after each new audit, and on
   the keyset walk): `verify_pending` rows whose `checkId` no longer appears in the
   new audit become `verified` (`verifiedAuditId` = evidence), subject to the
   two anti-false-verify bindings: tool binding (`paramsJson.auditTool` must match
   the verifying audit's tool) and completeness binding (the report has ≥1
   fail+warn entries). Still-flagged stay `verify_pending`; operator decides.
6. **Sweep** (`worker/posture-sweep.ts`):
   - `sweepPostureStuck()` — re-arm `dispatched` remediations >24h to `approved`;
     fail at 5 unanswered attempts; expire stale requests.
   - `sweepPostureRetention()` — delete `PostureAudit` >90d except the per-device
     latest and audits referenced by `PostureRemediation.verifiedAuditId`.

## 3. `sweepPostureStuck` (from modules/posture/routes.ts)

Keyset drain over `updatedAt asc` via `worker/keyset-cursor.ts`; per row the
stale window is derived from `updatedAt`, not from a stored counter; after each
page the traversal closes when `page.length < take` — `repeats` counted per pass.

## 4. `verifyPostureRemediations` details

`verify_pending` → `verified` when: binding 1 (tool match), binding 2 (completeness),
and the checkId is absent from the new audit's findings — the same absence the
"re-audit passes" contract describes in the `PostureRemediation` schema comments.

## 5. Posture tool mirror (`worker/posture-release.ts`, not scheduled)

- `checkPostureRelease()` — read-only latest-version read of the GitHub API.
- `installPostureTool(kind, version)` — explicit operator install: refuses unknown
  tool, non-version strings, non-newer versions, and same-tool-busy (downstream of
  ATOM-y staging), publishes to `postureDir()` with progress; audits
  `posture.tool_installed`.

## 6. Related surfaces

- `GET /posture/audits` & `GET /posture/devices/:id/remediations` — tenant-scoped
  reads (`scopedTenantId` fail-closed).
- `POST /posture/devices/:id/remediations/:id/reject` — terminal for undelivered rows.
- Posture sweeps are audited; posture remediation execution reuses the shared
  command-store + result-proof infra (`acceptCommandResult`), so their receipts are
  identical to remediation-task receipts.
