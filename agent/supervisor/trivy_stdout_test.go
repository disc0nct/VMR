package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// trivy writes its report as JSON on stdout and its progress/diagnostics on
// stderr. The old capture combined both streams before json.Unmarshal, so one
// stderr line beginning with 'v' ("vulnerability ...") made a whole scan
// unparseable and silently dropped every finding. The positive control below
// asserts the combined form really is unparseable; the split form must stay
// clean.
func jsonAndStderrCommand(t *testing.T) (string, []string) {
	if runtime.GOOS == "windows" {
		// A .bat avoids CreateProcess argument quoting (cmd /C echo "..." turns
		// the quotes into literal backslashes) and needs no powershell on PATH.
		path := filepath.Join(t.TempDir(), "probe.bat")
		script := "@echo off\r\necho {\"ok\":true}\r\necho vprogress 1>&2\r\n"
		if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		return "cmd", []string{"/C", path}
	}
	return "sh", []string{"-c", `printf '{"ok":true}\n'; printf 'vprogress\n' >&2`}
}

func TestRunCmdToFileReportsTimeoutOnTheStderrSlot(t *testing.T) {
	var name string
	var args []string
	if runtime.GOOS == "windows" {
		path := filepath.Join(t.TempDir(), "slow.bat")
		if err := os.WriteFile(path, []byte("@echo off\r\nping -n 3 127.0.0.1 >nul\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		name, args = "cmd", []string{"/C", path}
	} else {
		name, args = "sh", []string{"-c", "sleep 2"}
	}
	report := filepath.Join(t.TempDir(), "report.json")
	stderr, code, _ := runCmdToFile(150*time.Millisecond, report, name, args...)
	if code != 124 {
		t.Fatalf("expected timeout exit 124, got %d (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, "timeout after") {
		t.Fatalf("abnormal-exit diagnostics were lost from the split-mode stderr slot: %q", stderr)
	}
}

func TestBoundedFileWriterRecordsWriteErrors(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "closed-*.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	w := &boundedFileWriter{file: file, limit: 100}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("writing to a closed file must return an error")
	}
	_, writeErr := w.status()
	if writeErr == nil {
		t.Fatal("the first write error was not recorded for the caller to refuse a partial report")
	}
}

func TestRunCmdToFileKeepsStructuredStdoutComplete(t *testing.T) {
	name, args := jsonAndStderrCommand(t)
	path := filepath.Join(t.TempDir(), "report.json")
	stderr, code, exceeded := runCmdToFile(30*time.Second, path, name, args...)
	if code != 0 || exceeded {
		t.Fatalf("probe exited %d (oversized=%v)", code, exceeded)
	}
	if !strings.Contains(stderr, "vprogress") {
		t.Fatalf("stderr not captured separately: %q", stderr)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("stdout not streamed to file: %v", err)
	}
	var doc map[string]bool
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("report file must be a clean JSON document, got %q: %v", raw, err)
	}
	if doc["ok"] != true {
		t.Fatalf("unexpected report: %q", raw)
	}
}

func TestBoundedFileWriterRefusesToGrowPastTheCeiling(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "bound-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	w := &boundedFileWriter{file: file, limit: 10}
	first := []byte("012345")
	if n, err := w.Write(first); err != nil || n != len(first) {
		t.Fatalf("first write: n=%d err=%v", n, err)
	}
	// The second write crosses the ceiling: keep only the room left, mark the
	// document incomplete, and drain the rest so the child never blocks.
	second := []byte("6789EXTRA")
	if n, err := w.Write(second); err != nil || n != len(second) {
		t.Fatalf("second write: n=%d err=%v", n, err)
	}
	exceeded, _ := w.status()
	if !exceeded {
		t.Fatal("oversized stream was not marked incomplete")
	}
	raw, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "0123456789" {
		t.Fatalf("kept bytes wrong: %q", raw)
	}
	if n, _ := w.Write([]byte("MORE")); n != 4 {
		t.Fatalf("drain path must accept bytes without writing them, n=%d", n)
	}
}

func TestRunCmdSeparateKeepsStderrOutOfStructuredStdout(t *testing.T) {
	name, args := jsonAndStderrCommand(t)

	stdout, stderr, code := runCmdSeparate(30*time.Second, name, args...)
	if code != 0 {
		t.Fatalf("probe exited %d", code)
	}
	if !strings.Contains(stderr, "vprogress") {
		t.Fatalf("stderr not captured: %q", stderr)
	}
	var doc map[string]bool
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout must be a clean JSON document, got %q: %v", stdout, err)
	}
	if doc["ok"] != true {
		t.Fatalf("stdout payload wrong: %q", stdout)
	}

	// Negative control: the historical combined capture really would have
	// broken the parse, so this test is not passing for an unrelated reason.
	combined, combinedCode := runCmdNoCoerce(30*time.Second, name, args...)
	if combinedCode != 0 {
		t.Fatalf("combined probe exited %d", combinedCode)
	}
	if !strings.Contains(combined, "vprogress") {
		t.Fatalf("combined capture lost stderr: %q", combined)
	}
	var ignored map[string]bool
	if err := json.Unmarshal([]byte(combined), &ignored); err == nil {
		t.Fatalf("combined output unexpectedly parsed as JSON (%q) - the regression this test guards is no longer reproduced", combined)
	}
}
