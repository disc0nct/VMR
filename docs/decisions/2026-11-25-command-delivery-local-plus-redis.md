# Local long-poll delivery is authoritative, and Redis is the only second hop

Date: 2026-11-25
Status: Accepted
Finding: F-13 — `backend/src/worker/command-bus.ts`,
`backend/src/lib/realtime.ts`, `docker-compose.yml`, `setup-onprem.sh`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/worker/command-bus.ts`,
`backend/src/lib/realtime.ts`
Pinned by: `backend/src/worker/command-bus.test.ts`,
`backend/tests/command-bus.test.ts`,
`backend/src/worker/wk022_transport_verdict.test.ts`,
`scripts/compose-exposure.test.mjs`

```json
{
  "id": "command-delivery-local-plus-redis",
  "date": "2026-11-25",
  "authoritativeDelivery": "a local long-poll waiter resolved by realtime.pushCommands",
  "deliveredTrueSources": ["backend/src/lib/realtime.ts:pushCommands"],
  "outcomes": ["local-delivered", "local-queued"],
  "publicResponseKeys": ["delivered", "outcome"],
  "commandInput": {
    "accepted": "one signed CommandEnvelopeV1 or an array of them",
    "normalization": "a single envelope becomes a one-element array before pushCommands",
    "verification": "verifyCommandEnvelope against the active server public key before the local push"
  },
  "queuedMeaning": "no local waiter took the command; the durable command remains available to collectCommands on the next heartbeat",
  "redis": {
    "environment": "REDIS_URL",
    "role": "optional cross-instance realtime fan-out",
    "maySetDeliveredTrue": false,
    "absenceBehavior": "local in-process delivery is unchanged"
  },
  "rateLimiting": {
    "redisWhenConfigured": true,
    "configuration": "REDIS_URL",
    "fallback": "process-local in-memory limiting for a single instance"
  },
  "nats": {
    "status": "removed",
    "module": false,
    "npmDependency": false,
    "composeService": false,
    "composeEnvironment": false,
    "installerEnvironment": false,
    "upgradeCleanup": "docker compose up --remove-orphans, scoped to COMPOSE_PROJECT_NAME"
  }
}
```

## What was decided

**The local long-poll is the delivery.** An agent parks a waiter through
`waitForCommands`; `pushCommands` resolving that waiter is the only evidence the
command bus has that a device took the command. `publishCommand` returns exactly
`{delivered, outcome}`. `delivered:true` always pairs with `local-delivered`;
`delivered:false` always pairs with `local-queued`.

**Queued is not lost.** With no local waiter, the durable command remains
available to `collectCommands` on the next heartbeat. This distinction is
load-bearing for scans: `running` suppresses re-delivery for 30 minutes and
`scan.delivered` is a hashed audit event, so only a real waiter hand-off may set
either.

**Redis is a second hop, not an authority.** `pushCommands` still publishes the
same normalized command array to `vmr:cmd:{deviceId}` when Redis is configured.
That can wake a waiter on another API instance, but broker acceptance never sets
the publishing process's `delivered` verdict. The existing Redis fan-out code is
otherwise unchanged.

**NATS is removed, not reserved.** Its module, tests, npm dependency, Compose
service, environment variable, dependency edge, installer wiring, and bootstrap
side effect are gone. A stale `NATS_URL` has no effect. Acknowledged upgrades
rewrite both generated env files without the legacy key and run project-scoped
`docker compose up --remove-orphans`, so an old NATS container is removed too.

**Rate limiting already has its Redis path.** When `REDIS_URL` is set, the
existing limiter upgrades to Redis; without it, limiting remains process-local.
No second throttling subsystem is introduced by this decision.

## What was rejected

- Keeping an unused NATS service "for the future". It added deployment surface
  and repeated stale configuration without serving a runtime path.
- Treating any broker publish or acknowledgement as device delivery. Acceptance
  by a transport is not a long-poll hand-off and cannot justify `delivered:true`.
- Adding a second command-delivery mechanism alongside Redis. One optional
  second hop is enough; multiple additive transports make the authoritative
  path harder to reason about and test.
- Changing the command envelope or agent protocol. The bus still verifies and
  forwards the producer's signed envelope; it does not sign or rebuild one.

## Check a change against this

- A change lets anything except `pushCommands` return `delivered:true`:
  **reject**.
- A change adds a third key to the command-delivery verdict: **reject as a
  contract change**; the tested public keys are exactly `delivered` and
  `outcome`.
- A change returns an outcome other than `local-delivered` or `local-queued`:
  **reject** unless this decision and its tests are deliberately revised.
- A change nests a single command inside another array before delivery:
  **reject**; single-envelope input must normalize to a one-element array.
- A change lets Redis acknowledgement set `delivered:true`: **reject**.
- A change restores a NATS module, dependency, Compose service, `NATS_URL`
  wiring, installer argument, or leaves the legacy container running after an
  acknowledged upgrade: **reject**; the anti-reintroduction guard must fail.
- A change removes the no-waiter scan case or its positive waiter control:
  **reject as incomplete**; both sides prove the durable consequence.

## Out of scope

This decision does not promise cross-instance delivery when Redis is absent,
change heartbeat timing, add broker durability, or redesign rate-limit policy.
Those are separate availability and scaling choices. It settles only which
command-delivery signal is authoritative and which optional infrastructure may
assist it.
