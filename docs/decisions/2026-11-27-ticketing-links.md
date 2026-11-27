# A ticket link is a provider-issued identity, and inbound state never closes a finding

Date: 2026-11-27
Status: Accepted
Finding: F-07 — `backend/src/modules/integration/routes.ts`,
`backend/src/modules/integration/dispatcher.ts`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/modules/integration/ticketing-links.ts`,
`backend/src/modules/integration/ticketing-actions.ts`,
`backend/src/modules/integration/routes.ts`,
`backend/src/lib/integration-credentials.ts`,
`backend/prisma/migrations/20261127002000_ticket_links/migration.sql`
Pinned by: `backend/src/modules/integration/ticketing-links.test.ts`,
`backend/src/modules/integration/ticketing-routes.test.ts`

```json
{
  "id": "ticketing-links",
  "date": "2026-11-27",
  "finding": "F-07",
  "linkIdentity": {
    "unique": ["findingId", "provider"],
    "externalKeySource": "the key the provider issued in the creation response",
    "never": "a key minted by VMR when the provider is unconfigured, unreachable, or answered without one"
  },
  "dedupe": "a retry returns the existing link; a DIFFERENT key for the same (finding, provider) is LINK_CONFLICT",
  "inbound": {
    "auth": "HMAC-SHA256 over the exact raw request body, X-VMR-Signature: sha256=<hex>",
    "secret": "TICKETING_WEBHOOK_SECRET; an absent secret answers 503 and never accepts an unsigned body",
    "idempotency": "TicketLinkEvent.deliveryId is unique; a replay is duplicate:true and changes nothing",
    "stateEffect": "the TicketLink.state is updated; the Finding lifecycle is NOT changed",
    "normalization": ["normalized envelope", "Jira issue.key + issue.fields.status.name", "ServiceNow number/sys_id/state"],
    "deliveryIdSources": ["body.deliveryId/event_id", "x-atlassian-webhook-identifier", "x-servicenow-webhook-id", "x-vmr-delivery-id"]
  },
  "outbound": {
    "comment": "Jira POST /rest/api/3/issue/:key/comment (ADF text); ServiceNow PATCH /api/now/table/incident/:sys_id {comments}",
    "close": "Jira POST /transitions with JIRA_CLOSE_TRANSITION_ID, refused BEFORE any request when it is absent; ServiceNow PATCH {state: SNOW_CLOSE_STATE|7}",
    "transport": "requestPinnedPublicUrl (validated-public dial, redirects not followed), 5s abort"
  },
  "verification": {
    "scope": "link identity, provider receipt, signature, idempotency, link state",
    "notClaimed": "that an external close means the remediation was verified",
    "authoritativeFindingLifecycle": "the findings API and its operator transitions"
  },
  "outOfScope": [
    "automatic finding lifecycle changes from external ticket state",
    "GLPI two-way sync (creation only)",
    "attachment/comment body import beyond a bounded plain-text comment",
    "a separate replay cache (database uniqueness is the cache)"
  ]
}
```

**Chosen: the link is the correlation, and the provider's key is the only key.**
`createJiraTicket`/`createServiceNowTicket` already refuse to invent a ticket
(BE-045/BE-047). This decision extends that rule to persistence: a
`TicketLink` row exists only after a real 2xx carrying a provider key, and it is
unique per `(findingId, provider)`. A retry is idempotent; a second, different
key for the same pair is a conflict rather than a silent replacement.

**Chosen: inbound state updates the link, not the finding.** Closing a
Jira/ServiceNow ticket is a statement about the ticket, not proof that a
vulnerability was remediated and verified on the host. Letting an inbound
webhook move a finding to `verified_fixed` would let an external actor (or a
misconfigured automation) make a security claim VMR never checked. The finding
lifecycle stays behind the findings API; the link carries
`open/in_progress/resolved/closed` for the console and audit.

**Rejected: a shared webhook secret with webhook registration.** Outbound
webhooks sign with `WEBHOOK_SECRET`; inbound ticketing is a different trust
direction and a different set of senders. It uses `TICKETING_WEBHOOK_SECRET`,
verified over the exact raw bytes that matched the pre-parser in `main.ts`.
Parsing and re-serializing would reject valid provider signatures on whitespace
or key order.

**Rejected: a generic Jira "close".** Jira's REST API closes through a workflow
transition id, which differs per project. The route refuses before any request
when `JIRA_CLOSE_TRANSITION_ID` is absent, rather than pretending a comment
closed the issue.

**Out of scope:** GLPI two-way (its adapter remains creation-only), attachment
sync, importing more than a bounded plain-text comment, and any automatic
finding transition. Those are separate decisions.

## Check a change against this

- A change stores a ticket key that no provider issued, or links a finding
  without a provider 2xx: **reject**.
- A change creates a second link for the same `(findingId, provider)`, or
  replaces the first: **reject**.
- A change accepts an inbound body without `TICKETING_WEBHOOK_SECRET` or
  without a valid HMAC over the raw body: **reject**.
- A change makes a replayed `deliveryId` mutate the link or add an event:
  **reject**.
- A change makes an inbound ticket state transition the finding lifecycle
  (`verified_fixed`, `dismissed`, …): **reject** — that is the claim this
  decision exists to keep out of a third-party webhook.
- A change closes a Jira ticket without `JIRA_CLOSE_TRANSITION_ID`: **reject**
  (it must be the named refusal, not a comment).
- A change lets an unconfigured provider answer 201 or persist a link:
  **reject**.
- A change removes `withDurableWrite` from link/event/audit writes: **reject**.
