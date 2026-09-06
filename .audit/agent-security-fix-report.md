# Agent Security Fix Report — MSU hash, failover allowlist, streamed download

Date: 2026-09-06 · Branch: main · Scope: `agent/supervisor/`, `backend/src/modules/{agent,remediation}/`

## FIX 1 (High): MSU hash verification is now mandatory

**Agent** — `agent/supervisor/main.go` `downloadAndVerifyMsu`:
- `shaHex` is REQUIRED: empty (or whitespace-only) `msuSha256` returns
  `msuSha256 required for patch_install download` **before any network
  traffic** — no download, no `wusa`.
- Hash compared fail-closed; mismatch removes the temp file.

**Backend** — task-stamp time, `backend/src/modules/remediation/routes.ts`:
- Catalog entry present but missing `sha256` → `msuUrl` is NOT stamped
  (task falls back to the legacy install path) and
  `params.msuSkipped = "catalog entry missing sha256"` is recorded.
- `backend/src/modules/agent/routes.ts`: catalog contract documented and
  typed as required — `export interface MsuCatalogEntry { file: string; sha256: string }`
  (`loadMsuCatalog(): Record<string, MsuCatalogEntry>`).

**Tests**: `TestDownloadMsuRequiresSha` (no request hits the server when hash
missing; no temp file left); backend `routes.test.ts` "does NOT stamp msuUrl
when the catalog entry lacks sha256".

## FIX 2 (High): Failover list — URL allowlist + cap

**Agent** — `agent/supervisor/failover.go`:
- `validateServerURL()`: only `http://` / `https://` URLs that parse cleanly
  with a host are admitted (`file://`, `gopher://`, `ftp://`, `data:`,
  `javascript:`, scheme-less and host-less URLs rejected); each rejected
  advertised URL is logged.
- `merge()`: merged list capped at `maxServerURLs = 8`; original config
  order is kept first, extras dropped (logged). Full pool → no change, no
  persistence.

**Tests**: `TestValidateServerURL` (4 allowed / 8 rejected cases),
`TestMergeRejectsBadSchemes`, `TestMergeCapsList` (9-entry merge → 8 kept,
config order first, full-pool no-op).

## FIX 3 (Medium→High): Stream-hash MSU download + 2GB cap

**Agent** — `agent/supervisor/main.go`:
- New `downloadFileHashed(dst, url string, maxBytes int64) (shaHex string, err error)`:
  hashes WHILE downloading via `io.TeeReader` into `sha256.New()` (no
  whole-file RAM buffering), wrapped in `io.LimitReader(body, maxBytes+1)`;
  post-copy size re-check catches lying/absent `Content-Length`; rejects
  with "cap" errors and leaves nothing staged. `Content-Length > maxBytes`
  is rejected up front.
- `downloadAndVerifyMsu` uses it with `msuMaxDownloadBytes = 2GiB` and
  compares the streamed hash after download; rename-to-staged logic kept.
- `httpDownloadFile` untouched — still used by trivy/osquery downloads.

**Tests**: `TestDownloadFileHashedHashAndCap` (hash matches sha256 of body;
`maxBytes=10` rejects a larger body, nothing staged),
`TestDownloadFileHashedCapWithoutContentLength` (lying Content-Length cannot
bypass the cap).

## Verification

| Check | Result |
|---|---|
| `go vet ./...` (agent/supervisor) | clean |
| `go test ./...` (agent/supervisor) | ok `vmr-agent` |
| Modern artifact `agent/dist/vmr-agent-windows-amd64.exe` | rebuilt (default Go 1.27) |
| Win7 artifact `agent/dist/vmr-agent-windows-amd64-win7.exe` | rebuilt via Go 1.20 scratch-dir recipe (go.mod→`go 1.20`, x/sys→`v0.17.0`, `GOFLAGS=-mod=mod`) |
| `npx tsc --noEmit` (backend) | clean |
| `npx vitest run src/modules/agent/ src/modules/remediation/routes.test.ts` | 21 passed (2 files) |

Notes:
- Two initial test failures were test-expectation bugs (cap semantics on an
  already-full pool; Go client rejects the lying-Content-Length body as EOF
  before the size re-check) — production behavior was already fail-closed;
  tests corrected, all green.
- Unrelated pre-existing working-tree changes (backend main.ts/audit/scan/
  inventory, lib/cap.ts, heartbeat_backoff_test.go) belong to other sessions
  and were NOT staged in this commit.

Commit: one commit containing exactly the 7 files above + this report.
