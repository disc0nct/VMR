# Win7 / Server 2008 R2 legacy agent build

The modern agent module (`go 1.27`, `golang.org/x/sys v0.47.0`) **cannot run on
Windows 7**: Go >= 1.21 emits PE headers / uses syscalls that Win7 refuses to
load (the same physics that bricks modern trivy builds on Win7 — see the
`crashMarker` path in `main.go`).

The Win7 artifact is therefore built from the **same single module** with a
**pinned legacy toolchain**, rewritten at build time by `scripts/build-agents.ps1`
(never by hand-editing `go.mod`):

| Piece | Modern build | Win7 legacy build |
|---|---|---|
| Toolchain | Go 1.27 (CI `setup-go 1.27`) | `C:\tools\go-1.20.14` (last Go supporting Win7) |
| `go` directive | `go 1.27` | rewritten to `go 1.20` in a scratch copy |
| `golang.org/x/sys` | `v0.47.0` | rewritten to `v0.17.0` in the scratch copy |
| Build | `go build ./...` | `go build -trimpath -ldflags "-s -w"` with `GOOS=windows GOARCH=amd64` |
| Output | `vmr-agent-windows-amd64.exe` | `vmr-agent-windows-amd64-win7.exe` |

`scripts/build-agents.ps1` copies only `*.go` into a temp dir, applies the two
rewrites above, and builds there — the repo checkout is never modified.
**`run-windows.ps1` no longer implements any of this**: it delegates to
`build-agents.ps1`, which is the ONE implementation of "how an agent flavor is
built" for both entry points.

## The build is VERIFIED, and a decline is not a failure

`build-agents.ps1` does not trust an exit code. Each staged artifact is checked
for its **magic bytes**, its **size**, and its **embedded toolchain marker**, and
the expected marker is derived from the *installed* compiler rather than
hardcoded. That last part is the point: the launcher used to print
`Win7 agent OK (..., Go 1.20 build)` purely on a zero exit code, so pointing it
at a modern Go made it print that line **in green for a Go 1.27 binary** — which
Windows 7 cannot load, and which `agentBinaryFile()` would still hand to every
host below build 10240. A success message that cannot fail is worse than no
message.

Three outcomes are reported, and **none of them is gray**:

| Outcome | Meaning |
|---|---|
| `ok` | every flavor built, verified and staged |
| `declined` | the legacy toolchain is **absent**; nothing was attempted |
| `failed` | a build failed, **or a verification rejected an artifact** |

`build-agents.ps1` reports its verdict on a parseable
`VMR_AGENT_BUILD_STATUS: outcome=… staged=… exit=…` line as well as through its
exit status, because a script invoked with `&` from inside another script **does
not update the caller's `$LASTEXITCODE`** — an exit-status-only contract scores
every run as a failure. A missing or unparseable line is read as failure rather
than guessed at.

**What is enforced in code, not in prose:** a declined or failed Win7 build
**quarantines any stale `vmr-agent-windows-amd64-win7.exe`** to `*.stale`, so the
mirror can never keep serving a Windows 7 host a binary nobody just built. The
launcher itself still **continues the start** in all three cases — it cannot know
whether this operator has a Win7 fleet, and denying them their console over an
optional legacy flavor would break every operator without the legacy toolchain.

## Allowed `golang.org/x/sys` surface (legacy allowlist)

`x/sys v0.17.0` predates several wrappers the modern code could otherwise
reach for. The ONLY direct `golang.org/x/sys` imports permitted in
`agent/supervisor` are:

- `decode_windows.go` — `windows.NewLazySystemDLL` / `NewProc` / `Call`
  ONLY (kernel32 `GetConsoleOutputCP` + `MultiByteToWideChar` via `LazyProc`;
  UTF-16 decoded with stdlib `unicode/utf16`, never `windows.UTF16ToString`).
  Direct `windows.MultiByteToWideChar(` / `windows.UTF16ToString(` calls are
  FORBIDDEN (absent from x/sys v0.17.0 — the Win7 build caught this).
- `disk_windows.go` — `windows.UTF16PtrFromString` + `windows.GetDiskFreeSpaceEx`
  (both present since ancient x/sys).
- `service_windows.go` — `windows/svc`, `windows/svc/eventlog`, `windows/svc/mgr`
  (present in v0.17.0).

Rules for new code:

1. No NEW files importing `golang.org/x/sys` without extending this list AND
   verifying the symbol exists in v0.17.0 (check the v0.17.0 source, not the
   modern docs).
2. Prefer `LazyProc` kernel32 entrypoints over new x/sys wrappers on any
   Windows hot path (same pattern as `consoleOutputCP`).
3. No modern-only stdlib on hot paths either (`atomic.Bool`, `maps`, `slices`,
   `cmp` need Go >= 1.21 — use `sync.Mutex` + bool, plain loops).
4. `TestLegacySyscallAllowlist` (in `hardening_fixes_test.go`) enforces (1)
   and the `decode_windows.go` LazyProc rule in CI on every run.

## Verifying

- Modern (CI): `go vet ./...`, `go test ./... -count=1`,
  `GOOS=linux GOARCH=amd64 go build`, `GOOS=windows GOARCH=amd64 go build`.
- Legacy (needs `C:\tools\go-1.20.14` + network for the v0.17.0 module fetch):
  `powershell -ExecutionPolicy Bypass -File .\run-windows.ps1` (builds both, via
  `build-agents.ps1`), or invoke `scripts\build-agents.ps1` directly.
- The build's **verdicts** are covered by `scripts/build-agents.contract.test.ps1`
  (14 tests, Pester 3.4/4), which runs in CI's `e2e-contract` job. It needs **no
  Go toolchain and no port** — its fixtures are byte-forged artifacts and a stub
  toolchain — so it proves the checks and the decline/failure split, not the
  compile itself.

**No CI lane compiles the Win7 flavor.** The `agent` job builds linux-amd64 and
windows-amd64 with Go 1.27 on `ubuntu-latest`; the flavor needs Go 1.20.14 at a
Windows path. So a `x/sys` move that broke the Win7 compile would be caught by
`TestLegacySyscallAllowlist` only for the *already-allowlisted* symbols. Closing
this needs Go 1.20 in CI, or an explicit acceptance — see
`docs/decisions/README.md`.
