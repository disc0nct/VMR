package main

// Rolling log file for the VMR agent: stderr alone is invisible when the
// agent runs as a Windows service (SCM discards it) and Event Viewer only
// sees start/stop/failures. Writing to <dataDir>/vmr-agent.log gives
// operators a realtime view: Get-Content .\vmr-agent.log -Wait -Tail 50
//
// Rotation is size-based and bounded: when the active file exceeds
// maxLogBytes it is renamed to .old (overwriting any previous .old) and a
// fresh file is created. Two files max on disk = hard cap of
// 2*maxLogBytes (default 5MB*2), so a chatty agent can never fill the
// data dir. Rotation happens on the next write after the cap is hit —
// and via a heartbeat-driven check so a quiet agent still rotates.
//
// Console mode mirrors to stderr too; service mode writes to the file
// only (SCM discards stderr anyway, and doubling every line through the
// eventlog would be noise).

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	maxLogBytes  = 5 * 1024 * 1024 // 5MB per file; .old + current = 10MB cap
	logFlushNote = "vmr-agent.log (Get-Content -Wait -Tail 50 for realtime)"

	// maxLogRecordBytes bounds ONE log record. Rotation bounds the FILE, not
	// the record: a single log.Printf of a multi-megabyte command output (or a
	// multi-megabyte untrusted param) writes all of it before rotation is ever
	// consulted, and the tail of such a payload is the part most likely to hold
	// a secret. Records keep their head and a marker instead.
	maxLogRecordBytes = 8 * 1024
)

// boundedLogWriter caps a single log record at maxLogRecordBytes. It reports
// the FULL length back to log.Logger (which ignores it) so no caller can
// mistake a deliberately shortened record for a failed write.
type boundedLogWriter struct {
	w   io.Writer
	max int
}

func (b boundedLogWriter) Write(p []byte) (int, error) {
	if len(p) <= b.max {
		return b.w.Write(p)
	}
	if _, err := b.w.Write(p[:b.max]); err != nil {
		return len(p), err
	}
	_, err := io.WriteString(b.w, fmt.Sprintf("\n[vmr] log record truncated at %d bytes (%d dropped)\n", b.max, len(p)-b.max))
	return len(p), err
}

// agentLogGuard serializes (re)configuration of the process-wide logger.
// log.SetOutput swaps the destination for ALL future log calls; without a
// mutex a racing heartbeat rotation could interleave with a startup call.
var agentLogGuard sync.Mutex

var agentLogState = struct {
	file *os.File
	size int64
	// rotation hook injected for tests; nil in production.
	testRotateHook func()
}{}

// logFilePath returns the active log path for the given data dir.
func logFilePath(dataDir string) string {
	return filepath.Join(dataDir, "vmr-agent.log")
}

// openLogFile switches the process logger to <dataDir>/vmr-agent.log.
// Stderr keeps receiving output too when toStderr is set (console mode).
// Idempotent: calling it twice with the same dataDir is a no-op.
func openLogFile(dataDir string, toStderr bool) error {
	agentLogGuard.Lock()
	defer agentLogGuard.Unlock()
	return openLogFileLocked(dataDir, toStderr)
}

func openLogFileLocked(dataDir string, toStderr bool) error {
	p := logFilePath(dataDir)
	if agentLogState.file != nil {
		if filepath.Clean(p) == filepath.Clean(currentLogPath()) {
			return nil // already logging there
		}
		_ = agentLogState.file.Close()
		agentLogState.file = nil
	}
	// No-follow: an existing entry at the log path must be a regular file we
	// own. os.OpenFile(O_CREATE|O_WRONLY|O_APPEND) FOLLOWS a symlink, so a
	// planted link would aim the agent's log - and every log line it ever
	// writes - at an arbitrary file.
	if fi, lerr := os.Lstat(p); lerr == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to log to %s: not a regular file (mode %s)", p, fi.Mode().String())
	} else if lerr != nil && !os.IsNotExist(lerr) {
		return fmt.Errorf("refusing to log to %s: %w", p, lerr)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	var w io.Writer = boundedLogWriter{w: f, max: maxLogRecordBytes}
	if toStderr {
		// stderr keeps the console view; it is bounded through the same
		// writer so a huge record cannot be mirrored unbounded either.
		w = io.MultiWriter(w, boundedLogWriter{w: os.Stderr, max: maxLogRecordBytes})
	}
	log.SetOutput(w)
	// Local system time (LstdFlags default): journald, Event Viewer and the
	// file all show the same wall-clock the operator sees. An earlier build
	// used LUTC here, which produced a confusing 1h+ mismatch against
	// journald/Event Viewer timestamps on non-UTC hosts.
	log.SetFlags(log.LstdFlags)
	agentLogState.file = f
	agentLogState.size = st.Size()
	log.Printf("agent logging to %s (%s)", p, logFlushNote)
	return nil
}

// currentLogPath reports the active log file ("" when file logging is off).
func currentLogPath() string {
	if agentLogState.file == nil {
		return ""
	}
	return agentLogState.file.Name()
}

// rotateLogFileIfDue swaps the active file to .old once it exceeds
// maxLogBytes. Safe to call from any goroutine (heartbeat ticker, tests).
// The swap is: close current -> rename to .old -> reopen fresh. A crash
// between rename and reopen just means the next call reopens the file.
func rotateLogFileIfDue() error {
	agentLogGuard.Lock()
	defer agentLogGuard.Unlock()
	if agentLogState.testRotateHook != nil {
		agentLogState.testRotateHook()
		return nil
	}
	if agentLogState.file == nil {
		return nil
	}
	p := agentLogState.file.Name()
	st, err := os.Stat(p)
	if err != nil {
		return nil // file vanished (admin cleaned it up): next write recreates via O_CREATE
	}
	if st.Size() <= maxLogBytes {
		agentLogState.size = st.Size()
		return nil
	}
	if err := agentLogState.file.Close(); err != nil {
		return fmt.Errorf("close for rotation: %w", err)
	}
	old := p + ".old"
	_ = os.Remove(old)
	if err := os.Rename(p, old); err != nil {
		// Reopen the original so logging continues even if rename failed.
		if f, ferr := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); ferr == nil {
			agentLogState.file = f
			// The reopened file must keep the property the first open
			// established: bounded records.
			log.SetOutput(boundedLogWriter{w: f, max: maxLogRecordBytes})
		}
		return fmt.Errorf("rotate: %w", err)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("reopen after rotation: %w", err)
	}
	log.SetOutput(boundedLogWriter{w: f, max: maxLogRecordBytes})
	agentLogState.file = f
	agentLogState.size = 0
	log.Printf("log rotated (%s archived as %s)", p, old)
	return nil
}

// startLogRotationTicker rotates the log at a low cadence (every 10
// minutes) so a quiet-but-over-cap file still rotates without waiting for
// traffic. Returns a stop func for tests; production runs it forever.
func startLogRotationTicker(interval time.Duration) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				_ = rotateLogFileIfDue()
			case <-done:
				return
			}
		}
	}()
	return func() { close(done) }
}
