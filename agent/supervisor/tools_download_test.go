package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Pure-Go download + unzip is what pre-1803 Windows hosts (no curl.exe/tar.exe)
// depend on for trivy/osquery — pin it with a real HTTP + zip round-trip.
func TestHttpDownloadAndUnzip(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	fw, err := w.Create("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(fw, "trivy-placeholder")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	zipBytes := buf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing.zip" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Write(zipBytes)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "dl.zip")
	if err := httpDownloadFile(dst, srv.URL+"/dl.zip", 10*time.Second); err != nil {
		t.Fatalf("download: %v", err)
	}
	names, err := unzipFile(dst, dir)
	if err != nil {
		t.Fatalf("unzip: %v", err)
	}
	if len(names) != 1 {
		t.Fatalf("entries: %v", names)
	}
	got, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
	if err != nil || string(got) != "trivy-placeholder" {
		t.Fatalf("content: %q err=%v", got, err)
	}
	if err := httpDownloadFile(filepath.Join(dir, "x.zip"), srv.URL+"/missing.zip", 10*time.Second); err == nil {
		t.Fatal("expected 404 error")
	}
}

// --- AG-026: the argv a real package-manager process would receive ---
//
// trackb_fallback_test.go asserts the argv through a recording closure, which
// proves what THIS process built. This file asserts what a CHILD PROCESS
// received, by re-executing the test binary in place of dnf/yum and reading
// back what it was handed. That matters because the defect was never in the
// intent of the code: it was that a value computed here crossed a process
// boundary. Only an assertion on the far side of that boundary can fail if the
// operator token comes back.

const (
	fakePkgRecordEnv  = "VMR_T27_FAKE_PKG_RECORD"
	fakePkgProgramEnv = "VMR_T27_FAKE_PKG_PROGRAM"
	fakePkgExitEnv    = "VMR_T27_FAKE_PKG_EXIT"
)

// TestHelperProcess is not a test. With fakePkgRecordEnv set in its
// environment this binary IS the stand-in package manager: it records the
// program and argv it was invoked with, then exits with the requested code.
// Without the variable it is an ordinary, empty, passing test, so the name is
// safe to keep in the suite and `-test.run=^TestHelperProcess$` cannot
// recurse (the child only ever runs this one test).
//
// The success path RETURNS rather than calling os.Exit(0): `go test` runs the
// binary with -test.paniconexit0, which turns a test that exits 0 into a
// failure. Only the deliberate failure path calls os.Exit, with a non-zero
// code, which that flag leaves alone.
func TestHelperProcess(t *testing.T) {
	record := os.Getenv(fakePkgRecordEnv)
	if record == "" {
		return
	}
	payload, err := json.Marshal(map[string]interface{}{
		"program": os.Getenv(fakePkgProgramEnv),
		"argv":    flag.Args(),
	})
	if err != nil {
		os.Exit(97)
	}
	f, err := os.OpenFile(record, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		os.Exit(98)
	}
	if _, err := f.Write(append(payload, '\n')); err != nil {
		f.Close()
		os.Exit(98)
	}
	if err := f.Close(); err != nil {
		os.Exit(98)
	}
	if v := os.Getenv(fakePkgExitEnv); v != "" && v != "0" {
		code, cerr := strconv.Atoi(v)
		if cerr != nil {
			os.Exit(96)
		}
		os.Exit(code)
	}
}

// recordedPkgCall is one process the provisioner started.
type recordedPkgCall struct {
	Program string   `json:"program"`
	Argv    []string `json:"argv"`
}

// fakePackageManager returns a seam Run that executes THIS test binary in
// place of the package manager, appending one JSON line per process to
// recordPath. exitCode is what every fake process answers with.
func fakePackageManager(recordPath, exitCode string) func(string, ...string) error {
	return func(name string, args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		child := append([]string{"-test.run=^TestHelperProcess$", "--"}, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], child...)
		cmd.Env = append(os.Environ(),
			fakePkgRecordEnv+"="+recordPath,
			fakePkgProgramEnv+"="+name,
			fakePkgExitEnv+"="+exitCode,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, truncate(string(out), 200))
		}
		return nil
	}
}

func readRecordedPkgCalls(t *testing.T, recordPath string) []recordedPkgCall {
	t.Helper()
	b, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatalf("the package manager was never started: %v", err)
	}
	var calls []recordedPkgCall
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var c recordedPkgCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("record %d is not a recorded call: %q", i, line)
		}
		calls = append(calls, c)
	}
	return calls
}

func TestRedHatProvisioningReachesAProcessAsArgv(t *testing.T) {
	record := filepath.Join(t.TempDir(), "calls.jsonl")
	res, err := provisionTrivyRedHatWithExec(redHatProvisionEnv{
		Manager: "dnf",
		Run:     fakePackageManager(record, "0"),
		Verify:  func() (string, bool) { return "/usr/bin/trivy", true },
	})
	if err != nil || !res.Healthy {
		t.Fatalf("provisioning failed: err=%v res=%#v", err, res)
	}
	calls := readRecordedPkgCalls(t, record)
	if len(calls) != 2 {
		t.Fatalf("processes started=%d want 2: %+v", len(calls), calls)
	}
	// The operator is not merely absent from the happy path: it is absent from
	// the bytes a real process received, which is where it used to arrive.
	for i, c := range calls {
		if c.Program != "dnf" {
			t.Fatalf("process %d ran %q, not the detected manager", i, c.Program)
		}
		for _, a := range c.Argv {
			if a == "&&" || a == "||" || a == ";" || a == "|" || a == "&" {
				t.Fatalf("process %d received the literal shell operator %q: %q", i, a, c.Argv)
			}
		}
	}
	if got := strings.Join(calls[0].Argv, " "); got != "config-manager --add-repo "+trivyRepoURL {
		t.Fatalf("first process must configure the repository, got %q", got)
	}
	if got := strings.Join(calls[1].Argv, " "); got != "install -y trivy" {
		t.Fatalf("second process must install the package, got %q", got)
	}
}

func TestRedHatRepositoryFailureNeverStartsAnInstallProcess(t *testing.T) {
	// Every fake process fails, which is what a dnf that cannot reach the
	// repository does. The install must not be attempted AT ALL - and "not
	// attempted" is asserted on the process list, not on a return value.
	record := filepath.Join(t.TempDir(), "calls.jsonl")
	res, err := provisionTrivyRedHatWithExec(redHatProvisionEnv{
		Manager: "yum",
		Run:     fakePackageManager(record, "1"),
		Verify:  func() (string, bool) { return "/usr/bin/trivy", true },
	})
	if err == nil {
		t.Fatal("a failing repository step reported success")
	}
	calls := readRecordedPkgCalls(t, record)
	if len(calls) != 1 {
		t.Fatalf("processes started=%d want exactly the repository step: %+v", len(calls), calls)
	}
	if got := strings.Join(calls[0].Argv, " "); got != "config-manager --add-repo "+trivyRepoURL {
		t.Fatalf("the one process must be the repository step, got %q", got)
	}
	if res.Healthy {
		t.Fatalf("a failing repository step reported a healthy scanner: %#v", res)
	}
}
