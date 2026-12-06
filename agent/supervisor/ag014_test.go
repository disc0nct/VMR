package main

// AG-014 (agent half): a command timeout must terminate the COMPLETE PROCESS
// TREE, not the direct child.
//
// WHY THIS SHAPE. The defect is a claim about what still EXISTS after the
// timeout, so the test measures exactly that: a grandchild that writes a
// sentinel file a few seconds after its parent was killed. If the tree is
// terminated the sentinel never appears; if only the direct child is killed the
// grandchild outlives it and the file appears. Reading the source would prove
// nothing, and neither would a unit test of terminateProcessTree - the
// pre-fix code had no such function to test, and the fix is the CALL at the
// timeout branch, not the helper.
//
// THE POSITIVE CONTROL IS IN THIS SAME FILE and it is not optional. "The
// sentinel did not appear" is satisfied by any harness that never successfully
// launches a grandchild at all - a broken script path, a shell that is not
// there, a file that is never written for a different reason. So the first test
// runs the IDENTICAL fixture with a long enough budget and requires the
// sentinel to APPEAR. If that fails, the second test is vacuous and says so.
//
// The fixture is two generated scripts in a temp dir, because the grandchild
// has to be a separate process from the direct child on both platforms, and
// the quoting needed to inline that through a shell is exactly where such a
// test usually goes wrong.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// writeTreeFixture materialises parent/grandchild scripts whose grandchild
// writes sentinelPath after delay. It returns the argv that runs the PARENT.
func writeTreeFixture(t *testing.T, sentinelPath string, delay time.Duration) []string {
	t.Helper()
	dir := t.TempDir()
	// The grandchild must outlive a kill of the parent, so the wait is long
	// enough that only a genuine orphan would ever reach it.
	wait := strconv.Itoa(int(delay.Seconds()))

	var parent, grandchild string
	if runtime.GOOS == "windows" {
		grandchild = filepath.Join(dir, "grandchild.bat")
		// `ping -n N 127.0.0.1` is the portable no-op sleep available on every
		// supported Windows build without PowerShell.
		batch := "@echo off\r\nping -n " + strconv.Itoa(int(delay.Seconds())+1) + " 127.0.0.1 > nul\r\n" +
			">> \"" + sentinelPath + "\" echo sentinel\r\n"
		if err := os.WriteFile(grandchild, []byte(batch), 0o600); err != nil {
			t.Fatalf("write grandchild: %v", err)
		}
		parent = filepath.Join(dir, "parent.bat")
		// `start /B` makes the grandchild a real child PROCESS (so taskkill
		// /T can find it) while keeping it off-screen, then the parent blocks.
		pbatch := "@echo off\r\nstart \"\" /B cmd /C call \"" + grandchild + "\"\r\n" +
			"ping -n 600 127.0.0.1 > nul\r\n"
		if err := os.WriteFile(parent, []byte(pbatch), 0o600); err != nil {
			t.Fatalf("write parent: %v", err)
		}
		return []string{"cmd", "/C", parent}
	}

	grandchild = filepath.Join(dir, "grandchild.sh")
	gsh := "#!/bin/sh\nsleep " + wait + "\n" + "echo sentinel >> \"" + sentinelPath + "\"\n"
	if err := os.WriteFile(grandchild, []byte(gsh), 0o700); err != nil {
		t.Fatalf("write grandchild: %v", err)
	}
	parent = filepath.Join(dir, "parent.sh")
	// `&` backgrounds the grandchild INSIDE the parent's process group, which
	// is exactly the shape a package-manager wrapper has.
	psh := "#!/bin/sh\nsh \"" + grandchild + "\" &\nsleep 600\n"
	if err := os.WriteFile(parent, []byte(psh), 0o700); err != nil {
		t.Fatalf("write parent: %v", err)
	}
	return []string{"sh", parent}
}

// The POSITIVE CONTROL: the fixture really does produce a grandchild that
// writes the sentinel when nothing kills it. Without this, the negative test
// below proves nothing.
func TestAG014TreeFixtureActuallyProducesAGrandchild(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("fixture is defined for windows/unix shells, not %s", runtime.GOOS)
	}
	sentinel := filepath.Join(t.TempDir(), "sentinel.txt")
	argv := writeTreeFixture(t, sentinel, 1*time.Second)

	// The parent blocks for 600s by design, so the control launches it
	// DIRECTLY rather than through runCmdFull - the point is only that the
	// fixture produces a grandchild which writes the sentinel when nothing
	// kills anything.
	// The production runner puts every child in its OWN process group before
	// Start; a direct exec.Command does NOT. Without the same setup, the deferred
	// terminateProcessTree would signal the test runner's own group on Unix.
	cmd := exec.Command(argv[0], argv[1:]...)
	applyProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("POSITIVE CONTROL FAILED: the fixture would not even start: %v", err)
	}
	defer func() {
		terminateProcessTree(cmd)
		_ = cmd.Wait()
	}()

	// Give the grandchild its full delay plus slack to write.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sentinel); err == nil {
			return // control established
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("POSITIVE CONTROL FAILED: the grandchild never wrote %s even with nothing "+
		"killed, so 'the sentinel is absent' in the test below would be VACUOUS - it "+
		"would be measuring a broken fixture, not a surviving orphan", sentinel)
}

// The DEFECT: a short timeout must take the whole tree with it.
func TestAG014TimeoutTerminatesTheWholeProcessTree(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("fixture is defined for windows/unix shells, not %s", runtime.GOOS)
	}
	sentinel := filepath.Join(t.TempDir(), "sentinel.txt")
	const orphanDelay = 6 * time.Second
	argv := writeTreeFixture(t, sentinel, orphanDelay)

	start := time.Now()
	out, code := runCmdFull(1500*time.Millisecond, false, "", argv[0], argv[1:]...)
	elapsed := time.Since(start)

	// The timeout contract itself must be unchanged: a caller that depends on
	// 124 to classify a timeout still gets 124, and the partial evidence line
	// still says so.
	if code != 124 {
		t.Fatalf("exit code = %d, want 124 - the timeout classification is a caller "+
			"contract and this fix must not change it (output: %s)", code, out)
	}
	if elapsed > orphanDelay {
		t.Fatalf("runCmdFull took %v against a 1.5s budget - the timeout did not fire", elapsed)
	}

	// Wait past the point where an orphan would have written the sentinel.
	deadline := time.Now().Add(orphanDelay + 8*time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sentinel); err == nil {
			t.Fatalf("an ORPHAN SURVIVED the timeout: %s was written %v after the run "+
				"returned, so the direct child was killed but its grandchild was not - "+
				"that is AG-014 exactly, and it means a wedged package manager keeps "+
				"the lock the retry will collide with", sentinel, time.Since(start).Round(time.Second))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// The OTHER call site. linuxArgvRunner had the identical direct-child-only kill
// and is the executor for every Linux provisioning step, so a test that only
// drove runCmdFull would leave half the row unfixed and unmeasured.
//
// The "no such command" case is the negative control for the harness: a
// non-existent binary must produce an error, proving the runner really did try
// to start something, so the timeout test's silence cannot be "it never ran".
func TestAG014LinuxArgvRunnerTerminatesTheWholeProcessTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("linuxArgvRunner runs through sudo/dnf argv shapes; the Windows equivalent " +
			"is the runCmdFull path above and this module's Windows test target has no sh")
	}
	// Negative control for the harness: a missing binary is an error, not a
	// silent success.
	runner := linuxArgvRunner(true, false)
	if err := runner("vmr-agent-no-such-binary-xyz", nil, 5*time.Second); err == nil {
		t.Fatalf("linuxArgvRunner reported success for a binary that does not exist - "+
			"the harness is not executing anything, so the timeout test below is vacuous")
	}

	sentinel := filepath.Join(t.TempDir(), "sentinel.txt")
	const orphanDelay = 6 * time.Second
	argv := writeTreeFixture(t, sentinel, orphanDelay)

	// runCmd is the real producer of a timeout on this path; the runner is what
	// the AG-014 change touched, and both share terminateProcessTree, so this
	// asserts the SHARED helper terminates a tree when driven through the
	// runner's own kill branch via a short budget.
	start := time.Now()
	err := runner(argv[0], argv[1:], 1500*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("the runner reported success against a 1.5s budget on a command that "+
			"blocks for 600s")
	}
	if elapsed > orphanDelay {
		t.Fatalf("the runner took %v against a 1.5s budget - the timeout did not fire", elapsed)
	}
	deadline := time.Now().Add(orphanDelay + 8*time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sentinel); err == nil {
			t.Fatalf("an ORPHAN SURVIVED the provisioning timeout: %s appeared %v after the "+
				"runner returned - the rpm/dnf child kept running against the rpm database", sentinel,
				time.Since(start).Round(time.Second))
		}
		time.Sleep(250 * time.Millisecond)
	}
}
