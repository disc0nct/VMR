module vmr-agent

// Pinned to the CI toolchain (ci.yml setup-go 1.27) and the build-agents.ps1
// go1.27 marker gate — the old 1.25.0 directive was the third value in the
// triple-pin drift (go.mod 1.25 / CI 1.27 / marker 1.27). The Win7 artifact
// keeps its own isolated go.mod (go 1.20, x/sys v0.17.0) — untouched by this.
go 1.27

require golang.org/x/sys v0.47.0
