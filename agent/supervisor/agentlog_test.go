package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// withTestLogger isolates the process-wide logger per test: points it at a
// temp-dir file and restores the prior state on cleanup.
func withTestLogger(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		agentLogGuard.Lock()
		if agentLogState.file != nil {
			_ = agentLogState.file.Close()
			agentLogState.file = nil
		}
		log.SetOutput(os.Stderr)
		agentLogGuard.Unlock()
	})
	if err := openLogFile(dir, false); err != nil {
		t.Fatalf("openLogFile: %v", err)
	}
	return dir
}

func TestOpenLogFileWrites(t *testing.T) {
	dir := withTestLogger(t)
	log.Printf("hello from the log test")
	log.Printf("second line")
	got, err := os.ReadFile(logFilePath(dir))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if !strings.Contains(string(got), "hello from the log test") {
		t.Fatalf("log file missing entry:\n%s", got)
	}
	if !strings.Contains(string(got), "second line") {
		t.Fatalf("log file missing second entry:\n%s", got)
	}
}

func TestOpenLogFileIdempotent(t *testing.T) {
	dir := withTestLogger(t)
	before := currentLogPath()
	if err := openLogFile(dir, false); err != nil {
		t.Fatalf("second openLogFile: %v", err)
	}
	if currentLogPath() != before {
		t.Fatalf("path changed on re-open: %q -> %q", before, currentLogPath())
	}
}

func TestRotateLogFileIfDue(t *testing.T) {
	dir := withTestLogger(t)
	p := logFilePath(dir)
	// Overwrite the cap so rotation triggers without writing 5MB.
	agentLogGuard.Lock()
	agentLogState.testRotateHook = nil
	agentLogGuard.Unlock()
	defer func() {
		agentLogGuard.Lock()
		agentLogState.testRotateHook = nil
		agentLogGuard.Unlock()
	}()
	// Fill the active file past maxLogBytes via direct write (fast).
	agentLogGuard.Lock()
	f := agentLogState.file
	if _, err := f.WriteString(strings.Repeat("x", maxLogBytes+1024)); err != nil {
		agentLogGuard.Unlock()
		t.Fatalf("fill: %v", err)
	}
	agentLogGuard.Unlock()
	if err := rotateLogFileIfDue(); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := os.Stat(p + ".old"); err != nil {
		t.Fatalf("no .old after rotation: %v", err)
	}
	// New active file exists and logging still works.
	log.Printf("post-rotation entry")
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read post-rotation log: %v", err)
	}
	if strings.Contains(string(got), strings.Repeat("x", 1024)) {
		t.Fatalf("fresh log should not contain old payload:\n%s", got[:min(len(got), 200)])
	}
	if !strings.Contains(string(got), "post-rotation entry") {
		t.Fatalf("fresh log missing post-rotation entry:\n%s", got)
	}
}

func TestRotateLogFileNotDueWhenSmall(t *testing.T) {
	dir := withTestLogger(t)
	log.Printf("small entry")
	if err := rotateLogFileIfDue(); err != nil {
		t.Fatalf("rotate on small file: %v", err)
	}
	if _, err := os.Stat(logFilePath(dir) + ".old"); !os.IsNotExist(err) {
		t.Fatalf(".old exists but file was under cap")
	}
}

func TestRotationTickerStops(t *testing.T) {
	withTestLogger(t)
	stop := startLogRotationTicker(10 * time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	stop() // must not panic or leak
}

func TestLogFilePath(t *testing.T) {
	got := logFilePath("C:\\ProgramData\\VMR")
	if !strings.HasSuffix(got, filepath.Join("VMR", "vmr-agent.log")) {
		t.Fatalf("unexpected path: %q", got)
	}
}

// min helper for older Go versions used by the Win7 toolchain build.
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

