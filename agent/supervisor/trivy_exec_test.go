package main

// #4: a provisioned scanner must be EXECUTABLE.
//
// The shared download core stages every artifact 0600 (private until its hash
// is verified) and that mode survives the rename. `ensureTrivyFromServer`'s
// "already present" fast path returned before any mode repair, so on Linux the
// agent reported trivy ready while the kernel refused to exec it: every scan
// died with permission denied, and a reboot never healed it because the file
// kept answering "present".

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsureTrivyFastPathRepairsNonExecutableStagedBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no exec bit; ensureExecutable is a no-op there")
	}
	dir := t.TempDir()
	staged := filepath.Join(dir, "trivy")
	if err := os.WriteFile(staged, []byte("#!/bin/sh\nexit 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm()&0111 != 0 {
		t.Fatalf("fixture is already executable (%v) - it cannot prove the repair", before.Mode())
	}

	// A server URL that cannot answer: the fast path must return before any
	// network call, so an unreachable mirror is part of the fixture rather than
	// an accident.
	cfg := Config{DataDir: dir, ServerURL: "http://127.0.0.1:1"}
	source, ok := ensureTrivyFromServer(cfg)
	if !ok || source != "present" {
		t.Fatalf("fast path rejected a repairable binary: source=%q ok=%v", source, ok)
	}

	after, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm()&0111 == 0 {
		t.Fatalf("staged trivy is still not executable: %v", after.Mode())
	}
}
