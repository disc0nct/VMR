//go:build !windows

package main

// AG-014 (agent half), Unix side.
//
// Every command this agent starts is put in its OWN PROCESS GROUP
// (`Setpgid: true`). That is the only thing that makes the tree reachable: with
// the default inherited group, a `kill -pgid` would signal the AGENT itself and
// every unrelated child it happened to share a group with.
//
// The kill is `SIGKILL` to the negated group id, which is the one signal that
// cannot be caught, ignored, or trapped by a wrapper that installs a handler -
// apt/dpkg and msiexec are exactly the kind of programs that do. A graceful
// first step is deliberately NOT taken: the timeout has already declared the
// work aborted, and a TERM that a wedged package manager ignores would leave
// the lock held, which is the whole defect.

import (
	"os/exec"
	"syscall"
)

func applyProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// killProcessGroup signals the whole group and REPORTS whether there was
// anything alive to signal.
//
// The boolean is the liveness answer the caller needs: Getpgid fails with
// ESRCH once the direct child is gone, so `false` here means "it had already
// finished" and `true` means "I just killed it". Getting that backwards is how
// a command that genuinely completed gets reported as one that was cancelled.
func killProcessGroup(cmd *exec.Cmd) bool {
	if cmd.Process == nil {
		return false
	}
	pgid, err := syscall.Getpgid(cmd.Process.Pid)
	if err != nil || pgid <= 0 {
		// The child is already gone (or reaped). Nothing to signal, and a
		// non-positive pgid would make Kill(-pgid) a broadcast hazard.
		return false
	}
	// SIGKILL to a group is a delivery request, not a blocking operation, and
	// processTreeKillWait is not consumed here on purpose: the wait budget
	// exists for the Windows tree-kill, which shells out to taskkill.exe.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	return true
}
