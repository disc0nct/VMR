# The trivy DB seed is worker-owned, and scripts/sync-trivy.ps1 must never fetch one

```json
{
  "decision": "trivy-db-seed-is-worker-owned",
  "date": "2026-10-04",
  "supersedes": null,
  "ledger": null,
  "seedArtifact": "agent/dist/trivy/trivy-db.tar.gz",
  "writer": {
    "implementation": "backend/src/worker/trivy-release.ts :: refreshDbSeed",
    "mechanism": "runs the staged engine with `image --download-db-only`, checks <cacheDir>/db/trivy.db exists, tars the cache dir, verifies the archive with `tar -tzf`, publishes by one rename",
    "entrypoints": ["syncTrivyDbIfStale", "syncTrivyMirror (at the end of a successful engine run)"],
    "requires": ["a staged trivy-windows-amd64.exe", "trivy_auto_update_db=ON"],
    "refusesWithoutAMirrorClaim": true
  },
  "notAWriter": {
    "script": "scripts/sync-trivy.ps1",
    "may": ["download the three engine binaries", "write trivy-meta.json, last and atomically"],
    "mayNot": ["fetch any trivy-db artifact", "name any trivy-db URL", "write or overwrite trivy-db.tar.gz"],
    "why": "the tarball distribution it used is gone: github.com/aquasecurity/trivy-db/releases/latest/download/db.tar.gz is a hard 404 for EVERY version, that repo's newest release being v1-end-of-support (2023-02-09) with ZERO assets"
  },
  "distribution": {
    "is": "an OCI artifact whose tag is the engine's compiled-in schema version",
    "order": ["mirror.gcr.io/aquasec/trivy-db:<SchemaVersion>", "ghcr.io/aquasecurity/trivy-db:<SchemaVersion>"],
    "overridableBy": "TRIVY_DB_REPOSITORY",
    "consequence": "there is no URL a staging script could be pointed at, which is why the answer is a different writer and not an edited URL"
  },
  "schemaCompatibility": {
    "is": "structural, not incidental: the seed is produced by driving the engine that will read it",
    "dbSchemaVersionMeasured": 2,
    "engineSchemaVersionMeasured": 2,
    "wouldHaveBeen": "the same even had the pin dates differed, because pkg/db/db.go declares SchemaVersion = 2 in both trivy-db pins"
  }
}
```

## What was chosen

The vulnerability DB seed is produced by the **worker**, from the **staged engine**,
and published as `agent/dist/trivy/trivy-db.tar.gz` by a single writer
(`refreshDbSeed`). The operator-run staging script stages the three engine binaries
and the meta stamp, and nothing else.

## What was rejected, and why

**Rejected: repoint the script at a different tarball URL.** There is no such URL.
Aquasecurity dropped GitHub-release distribution for `trivy-db`; it is now an OCI
artifact tagged with the engine's compiled-in schema version
(`mirror.gcr.io/aquasec/trivy-db:2`, then `ghcr.io/aquasecurity/trivy-db:2`,
overridable by `TRIVY_DB_REPOSITORY`). Any attempt to make the script fetch the DB
means reimplementing an OCI pull — and, more importantly, losing the property below.

**Rejected: `trivy image --download-db-only` in the script, as an "equivalent".**
It is not equivalent. It populates `<cache-dir>/db/trivy.db` plus `metadata.json` as
UNPACKED files. The only documented route that yields a `db.tar.gz` is an `oras pull`
followed by a tar extraction — i.e. reimplementing what the worker already does.

**Rejected: a URL-liveness check on the seed.** It would be green on any day the
`trivy-db` repo happened to publish an asset again, and silent on every day it did
not. The property worth keeping is not "the URL works", it is "there is exactly one
writer and it is the worker".

## The boundaries

1. **One writer.** `refreshDbSeed` is the only thing that may create or replace
   `trivy-db.tar.gz`. It is the WK-023 shared writer, reached by both the DB entry
   point and the engine path.
2. **The seed is schema-matched by construction**, because the engine that will read
   it is the engine that fetched it. This is the reason seeding through the engine
   is preferred over any download, independent of the URL problem.
3. **`trivy-meta.json` is written last, atomically, and only on a full successful
   run.** A version stamp is a claim about a *finished* install. `WriteAllText`
   truncates before writing, so the stamp is written to a sibling `.tmp` and moved.
4. **A partial engine is never published.** Engines are published by writing
   `<name>.tmp` in the mirror and renaming over the final name. The server's only
   floor is `MIN_USABLE_TRIVY_ENGINE_BYTES` (1 MiB) and the manifest hashes whatever
   bytes it finds, so a 90 MB partial of a 176 MB engine would otherwise be
   advertised to an agent with a sha256 matching those partial bytes.

## Explicitly out of scope

- **The agent's public-fallback trivy pins are NOT this decision.** `main.go` pins
  `0.74.0` on the internet-download paths, and those pins cannot be moved here: the
  operator's signed manifest (`VMR_AGENT_PUBLIC_FALLBACK_MANIFEST`) approves an exact
  URL plus exact digests, and the repository ships no manifest and holds no signing
  key. Changing the literal without an operator re-sign converts a working fallback
  into a **refusal**. See the comments at those two sites.
- **`scripts/sync-trivy.ps1` performs no checksum verification**, unlike its
  siblings `sync-posture.ps1` and `sync-packages.ps1`. The worker path has checksum +
  signature verification (`2026-09-29-trivy-asset-signature-verification.md`); this
  operator-run path does not, and the worker never calls this script.

## Check a change against this

Take the proposed change and answer against this text alone.

| Question | Decides it |
|---|---|
| Does the change make `scripts/sync-trivy.ps1` fetch, name, or write any `trivy-db` artifact or URL? | **NO** — that is the decision. There is no tarball to fetch, and the worker is the writer. |
| Does the change add a second writer of `trivy-db.tar.gz`? | **NO** — one writer, `refreshDbSeed`. |
| Does the change let a `trivy-meta.json` write happen before every engine staged, or in place rather than by rename? | **NO** — the stamp is last, atomic, and success-only. |
| Does the change publish an engine by writing its final name directly? | **NO** — a partial write under a valid name is undetectable by a 1 MiB floor. |
| Does the change bump the agent's `0.74.0` public-fallback pin without an operator re-signing the manifest? | **NO** — that is a refusal, not an update. Out of scope here. |

## Known automation gaps

The behavioural guard is `scripts/sync-trivy.contract.test.ps1`, which runs the
SHIPPED script out of a disposable fake root in TEMP with the network call shadowed,
and asserts on which URLs it requested and what it left on disk — so a
differently-spelled DB URL still trips it, and it does not depend on any particular
implementation of the fix.

What it does **not** cover: it proves the script's behaviour, not that the seed
`refreshDbSeed` produces is one Trivy will accept. That is checked at runtime by
Trivy itself (`pkg/db/db.go` raises on a schema mismatch), and was measured on
2026-10-04 by loading the shipped seed with the shipped engine under
`--skip-db-update`.

Implemented by: `backend/src/worker/trivy-release.ts`, `scripts/sync-trivy.ps1`, `backend/src/modules/agent/routes.ts`
Pinned by: `scripts/sync-trivy.contract.test.ps1`, `backend/src/worker/trivy-mirror-ownership.test.ts`, `backend/src/modules/agent/mirror.test.ts`