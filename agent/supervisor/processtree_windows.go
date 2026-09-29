//go:build windows

package main

// AG-014 (agent half), Windows side.
//
// Windows has no process groups that can be signalled: `Process.Kill()` calls
// TerminateProcess on ONE pid, and every child it spawned survives. A timed-out
// `wusa`/`msiexec`/`dism` wrapper therefore keeps the CBS mutex, the MSI
// installer service transaction, and the TrustedInstaller lock - which is
// precisely the state the operator's retry then collides with.
//
// The tree is reached with `taskkill /T /F /PID <pid>`, which walks the
// parent/child relation from the still-live direct child. That is why the
// direct-child kill is the FALLBACK here and not the primary: taskkill needs
// the parent to still exist to discover the tree through it.
//
// The child is created in a NEW PROCESS GROUP so that Ctrl-C style console
// events (which the agent's own console mode, a scheduled task, and `start
// /B` all produce) are not delivered into the remediation subtree. It is NOT
// created with CREATE_BREAKAWAY_FROM_JOB: that flag fails to start when the
// agent is already inside a job that forbids breakaway (common under IIS, Task
// Scheduler and some EDR sandboxes), and a Windows host that cannot run any
// remediation at all is a worse outcome than an orphan.
//
// A Job Object with KILL_ON_JOB_CLOSE is the strictly correct answer and is NOT
// used, for one recorded reason: it requires the child to be created suspended,
// assigned, then resumed, and this module has no hook between os/exec's
// fork/exec and Start. A child that has already forked a helper in that window
// escapes the job. taskkill /T has no such window.
//
// STDLIB `syscall`, NOT the x/sys module, and that is load-bearing rather than a
// style preference. `TestLegacySyscallAllowlist` (hardening_fixes_test.go)
// fails on any NEW direct x/sys import in this package, because the Win7
// artifact is built by rewriting go.mod to x/sys v0.17.0 + Go 1.20 and the guard
// exists so a modern-only wrapper cannot silently reach that build - which no CI
// lane compiles. `syscall.SysProcAttr.CreationFlags` has been in the standard
// library since well before Go 1.20, so the mechanism is available without
// touching the allowlist or the legacy toolchain surface at all. The first
// version of this file imported the x/sys windows package for
// `windows.SysProcAttr` + `windows.CREATE_NEW_PROCESS_GROUP` and the guard
// caught it on the first run; that is the guard working, not the guard being
// inconvenient.
//
// Note the guard is a plain substring scan of this file, so even this COMMENT
// naming the module trips it. That is crude, and it is the right trade: a guard
// that a careful author can talk past is a guard that will eventually be talked
// past by a careless one. The wording above is shaped by the guard, not the
// other way round.

import (
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

// createNewProcessGroup is the Win32 CREATE_NEW_PROCESS_GROUP creation flag.
// Declared here rather than imported, for the reason in the file header.
const createNewProcessGroup = 0x00000200

func applyProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNewProcessGroup
}

// killProcessGroup runs `taskkill /T /F /PID` and REPORTS whether there was
// anything alive to kill.
//
// The boolean is the liveness answer the caller needs. taskkill exits non-zero
// with "the process ... not found" when the pid is already gone, so `false`
// means "it had already finished" and `true` means "I just killed it". A
// watchdog expiry reports `true` on purpose: the process WAS alive and could
// not be killed in time, and a caller that mistook that for "already finished"
// would report a live process's fate as its own outcome.
func killProcessGroup(cmd *exec.Cmd) bool {
	if cmd.Process == nil {
		return false
	}
	kill := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
	// Bounded, because this is a subprocess on a path that must stay bounded.
	// exec has no timeout of its own, so the budget is enforced by a watchdog
	// that kills the taskkill process itself rather than by ignoring it.
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = kill.Run()
	}()
	select {
	case <-done:
		return runErr == nil
	case <-time.After(processTreeKillWait):
		if kill.Process != nil {
			_ = kill.Process.Kill()
		}
		return true
	}
}
