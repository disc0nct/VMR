# Host ID is a stable display label, not the device key

Date: 2026-11-26
Status: Accepted
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/lib/host-id.ts`,
`backend/src/modules/auth/routes.ts`,
`backend/src/modules/inventory/routes.ts`,
`backend/prisma/migrations/20261126214500_device_host_id/migration.sql`,
`agent/supervisor/hostid.go`, `agent/supervisor/main.go`
Pinned by: `backend/src/lib/host-id.test.ts`,
`backend/tests/host-id-migration.test.ts`,
`backend/src/modules/auth/enroll-online.test.ts`,
`backend/src/modules/scan/fleet.test.ts`,
`agent/supervisor/host_id_test.go`

```json
{
  "id": "host-display-id",
  "date": "2026-11-26",
  "deviceKey": {
    "field": "Device.id",
    "format": "Prisma cuid()",
    "role": "primary key, every URL, every foreign key, agent auth identity"
  },
  "hostId": {
    "field": "Device.hostId",
    "format": "HOST-<hostname-slug>-<last 8 of Device.id, uppercased>",
    "example": "HOST-debian-WYGM1Z1C",
    "slug": "lowercase [a-z0-9], non-alphanumerics collapse to '-', 24-char cap, 'host' fallback",
    "unique": true,
    "nullable": "only during migration; new writes always set it",
    "generatedAt": ["enrollment", "manual console create", "migration backfill"],
    "changesOnHostnameRename": false
  },
  "display": {
    "deviceDetail": "Host ID prominent; Device key kept as secondary support text",
    "deviceList": "Host ID under the hostname",
    "agentBanner": "Host ID plus Device key; old agents derive the same fallback until re-enrollment"
  },
  "security": {
    "acceptedAsAuth": false,
    "acceptedOnAgentPaths": false,
    "sessionOrCommandUse": false
  }
}
```

The device key remains the identity. It is the primary key, the value in every
URL and task/finding foreign key, and the value the agent uses to authenticate
heartbeats and results. The Host ID is a display label for people: it is stable
across hostname renames because it is written once, and it is unique so two
hosts with the same hostname can still be distinguished.

`POST /api/v1/auth/enroll` returns both `deviceId` and `hostId`; the agent
persists `hostId` in `config.json` for its startup banner. Older agent configs
that predate the field derive the same `HOST-<slug>-<8>` shape locally, and the
server is authoritative the next time the device enrolls. The migration
backfills every existing row before the unique index is created.

## Check a change against this

- A URL, task, finding, or agent auth path uses `hostId` instead of `id`:
  **reject**.
- A hostname rename changes an existing `hostId`: **reject**.
- An enrollment or manual create leaves `hostId` null: **reject**.
- A second row can be written with an existing `hostId`: **reject** (unique
  index).
- The agent treats `hostId` as proof of identity or sends it on an agent path:
  **reject**.

## Limits

- The 8-character suffix makes a collision unlikely but not impossible; the
  unique index makes a collision a failed write rather than a silent
  reassignment.
- The migration's SQL slug lowercases, replaces spaces/dots/underscores and one
  repeated dash, trims, caps at 24 characters, pads the suffix, and falls back
  to `host`; the migration test compares every fixture row to `deriveHostId`.
  The runtime still handles any non-alphanumeric character, so an exotic
  hostname outside the tested shapes can differ from the SQL backfill.
- The Host ID is not a secret and is safe to show in logs, screenshots, and
  support tickets. The device key remains the security-relevant identifier.
