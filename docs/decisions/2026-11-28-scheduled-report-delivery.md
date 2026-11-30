# Scheduled reports are per-tenant, UTC-anchored, and only claim delivery after SMTP accepts

Date: 2026-11-28
Status: Accepted
Finding: F-16 — `backend/src/modules/report/routes.ts`,
`backend/src/worker/report-scheduler.ts`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/modules/report/schedule.ts`,
`backend/src/worker/report-scheduler.ts`,
`backend/src/lib/smtp.ts`, `backend/src/modules/report/routes.ts`,
`backend/prisma/migrations/20261128001000_report_schedules/migration.sql`
Pinned by: `backend/src/modules/report/schedule.test.ts`,
`backend/src/modules/report/report-schedule.test.ts`,
`backend/src/lib/smtp.test.ts`

```json
{
  "id": "scheduled-report-delivery",
  "date": "2026-11-28",
  "finding": "F-16",
  "schedule": {
    "granularity": "one row per tenant; a platform-wide schedule is refused with TENANT_REQUIRED",
    "timezone": "UTC",
    "cadences": ["daily", "weekly"],
    "hour": "0-23 UTC",
    "anchor": "lastRunAt, set when a schedule is enabled and after every attempt",
    "failure": "recorded as lastStatus=failed + lastError; the next attempt is the next cadence, not the next tick",
    "worker": "worker/report-scheduler.ts, 5 min tick, 20 schedules per pass"
  },
  "transport": {
    "provider": "smtp",
    "configuration": "encrypted integration registry (integration:smtp:*); environment fallback compatibility",
    "tls": "implicit on 465 or secure=true; STARTTLS when the relay advertises it",
    "auth": ["AUTH PLAIN"],
    "outOfScope": ["OAuth", "attachments", "per-tenant SMTP credentials", "open/click tracking"]
  },
  "deliveryClaim": {
    "delivered": "the relay accepted the message body with a 2xx (DATA reply)",
    "notConfigured": "409 SMTP_NOT_CONFIGURED; no schedule is advanced and nothing is recorded as sent",
    "failed": "502 with the classified code; lastStatus=failed, lastError set, audit report.scheduled_failed",
    "simulated": "none - there is no stub arm"
  },
  "content": {
    "periodContract": "docs/decisions/2026-09-25-report-period-contract.md",
    "body": "text + HTML alternative with stock and flow metrics; no attachment",
    "window": "server-owned, UTC, from<=observedAt<to"
  },
  "roles": ["SuperAdmin", "TenantAdmin"],
  "manualRun": "POST /reports/schedule/run sends the stored period now and advances lastRunAt"
}
```

**Chosen: one schedule per tenant, in UTC.** A platform-wide schedule would
email one tenant's numbers under another tenant's name; a schedule is tenant
data, and a caller without a resolved tenant is refused rather than given a
platform view. The cadence is anchored at `lastRunAt`, written on enable and
after every attempt, so a restart cannot double-send or skip a window.

**Chosen: SMTP through the encrypted integration registry.** The relay is an
operator secret like every other integration credential: `readIntegrationConfig('smtp')`
reads the vault first and the documented environment variables as a fallback.
A schedule is only marked `delivered` when the relay accepted the message body.
There is no simulated arm, so "sent" cannot mean "we skipped the network".

**Chosen: a failed delivery advances the anchor.** The alternative (retry every
five minutes) turns a dead relay into a hammer; the alternative (never advance)
re-sends an old report when the relay returns. A recorded failure that retries
at the next cadence is the honest middle, and the console can show
`lastStatus`/`lastError`.

**Rejected: attaching a PDF by default.** The report period contract governs the
metrics, not an artifact format; attachment generation and retention need their
own decision. The body is a text/HTML alternative.

**Out of scope:** OAuth/XOAUTH2 relays, per-tenant SMTP identities, attachments,
delivery receipts beyond the SMTP DATA reply, and changing the finding
lifecycle from a report.

## Check a change against this

- A change lets a platform-scoped caller read or write a schedule: **reject**
  (`TENANT_REQUIRED`).
- A change computes the next occurrence from `updatedAt`/`now` instead of
  `lastRunAt`: **reject** — it can double-send after a restart.
- A change marks a schedule sent without a 2xx from the relay, or adds a
  "simulated" delivery arm: **reject**.
- A change retries a failed delivery on every worker tick: **reject**; failures
  advance the anchor and are retried at the next cadence.
- A change allows a schedule with no recipients while enabled: **reject**.
- A change lets an Analyst/Operator configure or manually run a schedule:
  **reject** (SuperAdmin/TenantAdmin only).
- A change labels the email with a period other than the one the server
  computed: **reject** — the period contract owns the window.
