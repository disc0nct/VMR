package main

// AG-014 (agent half): a timeout must terminate the COMPLETE PROCESS TREE, not
// the direct child.
//
// The defect this file exists to close: `runCmdFullEnv` called
// `cmd.Process.Kill()` and nothing else. On Unix the kernel reparents every
// grandchild to init, so a killed `sh -c "dpkg ..."` leaves the dpkg child
// RUNNING, still holding the dpkg/apt package lock. On Windows the same holds:
// `Process.Kill()` terminates one process, and a `cmd /C` that launched a
// helper, an msiexec, a wusa or a DISM step leaves those helpers running with
// the same lock files open. The agent then reports exit 124 and the operator
// retries, and the retry collides with the orphan that is still installing.
// `linuxArgvRunner` had the identical pattern and is the same fix.
//
// The two platform helpers are deliberately SEPARATE FILES. A process-group
// kill and a Windows tree kill share no syscall, and the previous comment in
// runCmdFullEnv ("No process-group changes: cross-platform risk") was the
// record of that risk never being taken. It is taken here, in the file where
// the platform's mechanism can be read on its own.
//
// Contract, in the order terminateProcessTree performs it:
//
//  1. ask the platform to kill the TREE (process group / taskkill /T),
//  2. fall back to killing the direct child,
//  3. fall back to the process's own Kill.
//
// Step 1 is best-effort and never errors the call: a timeout already has a
// verdict (124) and must not have it replaced by a kill error. The observable
// for "the tree is gone" is process existence, which the AG-014 test measures by
// having a grandchild write a sentinel file after the parent has been killed.

import (
	"os/exec"
	"time"
)

// processTreeKillWait bounds how long terminateProcessTree spends waiting for
// the platform tree-kill to return. `taskkill` on a large tree can take a
// moment; a hang here would convert a bounded timeout into an unbounded one,
// which is the opposite of the fix.
const processTreeKillWait = 10 * time.Second

// configureProcessTree places the child into a containment unit BEFORE it is
// started, so every descendant it creates is reachable afterwards. It must be
// called before cmd.Start(): on Unix the process-group id is assigned by
// fork/exec, and on Windows the creation flag is read at process creation.
// Calling it after Start leaves a window in which the child has already spawned
// work that the later kill cannot see.
func configureProcessTree(cmd *exec.Cmd) {
	applyProcessGroup(cmd)
}

// terminateProcessTree kills cmd and everything it started. Safe to call with
// a cmd that has already exited, and safe to call more than once.
//
// IT REPORTS WHETHER IT FOUND ANYTHING ALIVE, and that return value is not
// cosmetic. A caller has to be able to tell "I killed the process" from "the
// process was already gone", because the two produce completely different
// verdicts: the first means the exit status is a CONSEQUENCE of the kill and
// must not be reported as the command's outcome, and the second means the exit
// status is the truth and must be reported as it. AG-028 needed that
// distinction, and guessed it wrong twice before measuring it.
func terminateProcessTree(cmd *exec.Cmd) bool {
	if cmd == nil || cmd.Process == nil {
		return false
	}
	found := killProcessGroup(cmd)
	// Backstops, in order of decreasing certainty. The direct-child kill is
	// what the pre-fix code did and is retained so a platform tree-kill that is
	// unavailable (no taskkill.exe, no permission to signal the group) can
	// never make the outcome WORSE than the defect being fixed.
	_ = cmd.Process.Kill()
	return found
}
