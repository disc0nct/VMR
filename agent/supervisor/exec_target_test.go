package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exec.Command resolves a RELATIVE program path against cmd.Dir, not against
// the process CWD. Pairing a relative binary path with a relative working
// directory therefore doubles the prefix: ("data/posture/lynis/lynis" with Dir
// "data/posture/lynis") starts "data/posture/lynis/data/posture/lynis/lynis".
// Live: the default dataDir "./data" made every Linux posture audit die with
// "start error: ... no such file or directory".
func TestResolveExecTargetAbsolutisesRelativePaths(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir, name := resolveExecTarget(filepath.Join("data", "posture", "lynis"), filepath.Join("data", "posture", "lynis", "lynis"))
	if !filepath.IsAbs(dir) || dir != filepath.Join(cwd, "data", "posture", "lynis") {
		t.Fatalf("dir not resolved against CWD: %q", dir)
	}
	// The binary is resolved against the PROCESS CWD, never against dir.
	if !filepath.IsAbs(name) || name != filepath.Join(cwd, "data", "posture", "lynis", "lynis") {
		t.Fatalf("name not resolved against CWD: %q", name)
	}
}

// A bare command name must stay bare so exec's PATH lookup still applies, and
// with no working directory there is nothing to resolve.
func TestResolveExecTargetLeavesBareNamesAndNoDirAlone(t *testing.T) {
	if dir, name := resolveExecTarget("", filepath.Join("data", "trivy")); dir != "" || name != filepath.Join("data", "trivy") {
		t.Fatalf("empty dir must be a no-op, got %q %q", dir, name)
	}
	for _, bare := range []string{"sh", "trivy", "cmd"} {
		dir, name := resolveExecTarget(filepath.Join("some", "dir"), bare)
		if name != bare {
			t.Fatalf("bare command %q was rewritten to %q", bare, name)
		}
		if !filepath.IsAbs(dir) {
			t.Fatalf("dir %q not absolutised for bare command", dir)
		}
	}
}

// The behavioural half: a real executable, addressed relative to the process
// CWD, must start when runCmdInDir also receives a relative working directory.
// The copied test binary is a portable executable; -test.run=^$ makes it run
// no tests and exit 0.
func TestRunCmdInDirStartsRelativeBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	tmp := t.TempDir()
	sub := filepath.Join(tmp, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read test binary: %v", err)
	}
	probe := filepath.Join(sub, "probe"+filepath.Ext(exe))
	if err := os.WriteFile(probe, data, 0o755); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	if err := os.Chmod(probe, 0o755); err != nil {
		t.Fatalf("chmod probe: %v", err)
	}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(cwd) })

	relDir := "sub"
	relBin := filepath.Join("sub", filepath.Base(probe))
	out, code := runCmdInDir(relDir, 60*time.Second, relBin, "-test.run=^$")
	if code != 0 {
		t.Fatalf("relative binary did not run (code=%d): %s", code, out)
	}
	if strings.Contains(out, "start error") {
		t.Fatalf("start failed: %s", out)
	}
}
