# Supply-chain gates use scoped evidence, not one blended verdict

Date: 2026-11-29
Status: Accepted — Stage 1 gates plus Stage 2 compatible lockfile remediation
Implemented by: `.github/workflows/supply-chain.yml`, `scripts/security-audit.mjs`,
`scripts/govulncheck.mjs`, `scripts/sbom.mjs`, `scripts/scan-filesystem.mjs`,
`scripts/scan-images.mjs`, `scripts/lib/supply-chain.mjs`, `backend/Dockerfile`,
`frontend/Dockerfile`
Pinned by: `scripts/supply-chain.contract.test.mjs`, `scripts/documentation-contract.test.mjs`

```json
{
  "id": "supply-chain-gates",
  "date": "2026-11-29",
  "scope": ["npm production graph", "Go module", "source tree", "backend image", "frontend image"],
  "npm": { "gate": "critical", "command": "npm audit --omit=dev --audit-level=critical --package-lock-only --json", "evidence": "npm-audit.json" },
  "go": { "tool": "govulncheck@v1.10.0", "exit3": "reachable vulnerability", "exit1or2": "tool or database error" },
  "trivy": { "filesystem": "fixed CRITICAL fails", "image": "fixed CRITICAL OS package fails", "unfixed": "reported, not blocking" },
  "sbom": { "sources": ["npm", "trivy-fs", "backend-image", "frontend-image"], "merged": false },
  "baseImage": "node:22.23.5-alpine",
  "stage1": "no dependency graph change",
  "stage2": "non-major lockfile remediation only; zod v4 and multer v2 remain out of scope"
}
```

## Context

The application and deployment workflows already carry runtime and contract
gates. Supply-chain checks need registry/network access, produce large evidence
artifacts, and have different severity semantics. Adding them to those shared
workflows would make an audit outage look like an application regression and
would blur which inventory a result describes.

## Decision

1. **Production npm audit is a critical-only gate.** The executable command is
   `npm audit --omit=dev --audit-level=critical --package-lock-only --json`.
   The complete JSON is written and uploaded even when the step fails. HIGH,
   MODERATE and LOW counts remain in that artifact and in the security docs;
   none are suppressed to obtain a green result.
2. **The Go toolchain floor comes from `agent/supervisor/go.mod`.**
   `scripts/govulncheck.mjs` refuses an older local Go and runs
   `golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` from the Go module. A
   nonzero govulncheck verdict fails the job.
3. **SBOMs remain separate scoped inventories.** npm's built-in CycloneDX output
   covers the npm project/lock graph. Trivy filesystem and each Trivy image
   output cover what Trivy recognizes in those targets. The files are not
   merged, deduplicated, or presented as one complete fleet inventory.
4. **Trivy gates are fixed-finding gates.** Filesystem scanning fails on a
   CRITICAL vulnerability with a nonempty fixed version. Image scanning fails
   only when that fixed CRITICAL finding belongs to an OS package. HIGH findings
   and unfixed CRITICAL findings are still reported. Tool errors and malformed
   reports always fail; they cannot masquerade as a clean scan.
5. **The application images use `node:22.23.5-alpine`.** The root runtime floor
   remains `>=22.19.0`, derived from dependency requirements. The newer pinned
   image reduces known base-image exposure and gives the image gate a concrete
   artifact to scan; it does not lower the supported runtime floor.
6. **Stage 1 changes no dependency graph.** Workflow, scripts, docs, tests and
   image tags land first. Compatible non-major dependency remediation is a
   separate stage after concurrent implementers stop testing. Zod v4, Multer
   v2 and broad dependency overhauls are not routine audit fixes.

## Consequences

- A green npm job means zero **critical production** npm advisories, not zero
  advisories. The artifact is required to understand the remaining risk.
- A green image job means zero fixed critical **OS** findings in the scanned
  images. Language-package critical findings still appear and require triage.
- The workflow cannot run in an air-gapped environment without mirrored npm,
  Go and Trivy data plus registry access. That limitation is documented rather
  than hidden behind a skip.
- Separate SBOMs can contain duplicate components. Reconciliation is future
  work; pretending they are already reconciled would be false evidence.

## Guards

- `scripts/supply-chain.contract.test.mjs` executes the audit/SBOM/scan/Go
  functions against complete fixtures and fails if the gate semantics,
  artifact writing, command scope, or prerequisite handling changes.
- The same test parses `.github/workflows/supply-chain.yml` and fails if a
  trigger, required command, Go floor, image build, or `always()` upload is
  removed.
- `scripts/documentation-contract.test.mjs` derives the Node floor from the root
  lockfile and fails if either Dockerfile falls below it.
- The Stage 1 report records the before/after `package-lock.json` SHA-256 and
  audit counts. A changed lockfile during Stage 1 is a process violation, not a
  successful dependency update.

## Revisit when

- A policy owner explicitly accepts HIGH as a blocking npm severity.
- Trivy's JSON contract changes the meaning of `Class` or `FixedVersion`.
- The team adopts a signed, merged SBOM/provenance pipeline.
- An air-gapped deployment needs mirrored advisory databases and images.
