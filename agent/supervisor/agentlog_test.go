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

// One oversized record must not reach the file whole. Rotation bounds the
// FILE, not the record: a single log.Printf of a multi-megabyte command output
// (or an untrusted param) is written in full before rotation is ever consulted,
// and its tail is the part most likely to hold a secret.
func TestAgentLogBoundsOversizedRecord(t *testing.T) {
	dir := withTestLogger(t)
	// A secret planted only in the TAIL of the payload: a head-keeping bound
	// is what makes this safe.
	tail := "TAIL-SENTINEL-" + strings.Repeat("s3cr3t", 64)
	log.Printf("%s%s", strings.Repeat("A", 64*1024), tail)
	got, err := os.ReadFile(logFilePath(dir))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if len(got) > maxLogRecordBytes+512 {
		t.Fatalf("one record wrote %d bytes, want <= %d", len(got), maxLogRecordBytes+512)
	}
	if !strings.Contains(string(got), strings.Repeat("A", 64)) {
		t.Fatalf("the head of the record must survive:\n%s", truncateForLog(string(got)))
	}
	if strings.Contains(string(got), "TAIL-SENTINEL") || strings.Contains(string(got), "s3cr3t") {
		t.Fatalf("the tail of an oversized record reached the log:\n%s", truncateForLog(string(got)))
	}
	if !strings.Contains(string(got), "log record truncated") {
		t.Fatalf("a bounded record must say it was bounded:\n%s", truncateForLog(string(got)))
	}
	// An ordinary record is untouched, and a later one still lands: the bound
	// truncates a record, it never breaks the stream.
	log.Printf("after the flood")
	got2, err := os.ReadFile(logFilePath(dir))
	if err != nil {
		t.Fatalf("re-read log: %v", err)
	}
	if !strings.Contains(string(got2), "after the flood") {
		t.Fatalf("logging stopped after an oversized record:\n%s", truncateForLog(string(got2)))
	}
}

// No-follow: an existing non-regular entry at the log path is a refusal, not a
// target. os.OpenFile(O_CREATE|O_WRONLY|O_APPEND) follows a symlink, which
// would aim every line the agent ever writes at another file.
func TestAgentLogRefusesNonRegularLogPath(t *testing.T) {
	dir := t.TempDir()
	p := logFilePath(dir)
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatalf("seed a directory at the log path: %v", err)
	}
	t.Cleanup(func() {
		agentLogGuard.Lock()
		if agentLogState.file != nil {
			_ = agentLogState.file.Close()
			agentLogState.file = nil
		}
		log.SetOutput(os.Stderr)
		agentLogGuard.Unlock()
	})
	err := openLogFile(dir, false)
	if err == nil {
		t.Fatal("a non-regular log path must be refused")
	}
	// The refusal must be OURS. The OS also refuses to open a directory for
	// writing, so asserting only "an error happened" would pass with the
	// no-follow check removed - which is exactly the kind of test that ships
	// green over a live bug.
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("want the no-follow refusal, got %v", err)
	}
	if currentLogPath() != "" {
		t.Fatalf("a refused open must not leave a logger behind: %q", currentLogPath())
	}
}

// The symlink case, when the host allows creating one (Windows without
// developer mode refuses, and a skipped check is not a green one).
func TestAgentLogRefusesSymlinkedLogPath(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim.conf")
	if err := os.WriteFile(victim, []byte("original\n"), 0600); err != nil {
		t.Fatalf("seed victim: %v", err)
	}
	if err := os.Symlink(victim, logFilePath(dir)); err != nil {
		t.Skipf("symlink creation unavailable on this host: %v", err)
	}
	t.Cleanup(func() {
		agentLogGuard.Lock()
		if agentLogState.file != nil {
			_ = agentLogState.file.Close()
			agentLogState.file = nil
		}
		log.SetOutput(os.Stderr)
		agentLogGuard.Unlock()
	})
	if err := openLogFile(dir, false); err == nil {
		t.Fatal("a symlinked log path must be refused")
	}
	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("read victim: %v", err)
	}
	if string(got) != "original\n" {
		t.Fatalf("the log wrote THROUGH the symlink: %q", got)
	}
}

func truncateForLog(s string) string {
	if len(s) <= 400 {
		return s
	}
	return s[:200] + "…" + s[len(s)-200:]
}

// min helper for older Go versions used by the Win7 toolchain build.
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

