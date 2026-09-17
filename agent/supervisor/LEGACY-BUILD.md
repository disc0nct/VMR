# Win7 / Server 2008 R2 legacy agent build

The modern agent module (`go 1.27`, `golang.org/x/sys v0.47.0`) **cannot run on
Windows 7**: Go >= 1.21 emits PE headers / uses syscalls that Win7 refuses to
load (the same physics that bricks modern trivy builds on Win7 — see the
`crashMarker` path in `main.go`).

The Win7 artifact is therefore built from the **same single module** with a
**pinned legacy toolchain**, rewritten at build time by `run-windows.ps1`
(never by hand-editing `go.mod`):

| Piece | Modern build | Win7 legacy build |
|---|---|---|
| Toolchain | Go 1.27 (CI `setup-go 1.27`) | `C:\tools\go-1.20.14` (last Go supporting Win7) |
| `go` directive | `go 1.27` | rewritten to `go 1.20` in a scratch copy |
| `golang.org/x/sys` | `v0.47.0` | rewritten to `v0.17.0` in the scratch copy |
| Build | `go build ./...` | `go build -trimpath -ldflags "-s -w"` with `GOFLAGS=-mod=mod`, `GOOS=windows GOARCH=amd64` |
| Output | `vmr-agent-windows-amd64.exe` | `vmr-agent-windows-amd64-win7.exe` |

`run-windows.ps1` copies only `*.go` (+ `go.sum`) into a temp dir, applies the
two rewrites above, and builds there — the repo checkout is never modified.
Absence of `C:\tools\go-1.20.14` skips the Win7 artifact silently (modern
builds are unaffected).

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
  `powershell -ExecutionPolicy Bypass -File .\run-windows.ps1` (builds both),
  or manually replicate the scratch-copy rewrite from `run-windows.ps1`.
